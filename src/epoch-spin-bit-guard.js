
/**
 * EpochSpinBitGuard — opt-in, unwired, default off, no
 * timers, no clock, no RNG.
 *
 * Latency spin bit discipline for the epoch plane, in the
 * spirit of RFC 9000 section 17.4. The queued guards own
 * heartbeat/liveness, delivery-rate and congestion-window
 * accounting, ECN validation, packet-number truncation and
 * frame-type x encryption-level admission — but none owns
 * the one header bit whose whole job is passive RTT
 * measurability: which value we put on outgoing 1-RTT
 * packets, how a peer's value may change ours, or what a
 * peer flipping the bit on (nearly) every packet means.
 * Without that owner an implementation bug (flipping per
 * packet instead of per RTT, or letting a reordered packet
 * flip the value back) silently destroys the signal for
 * every on-path observer, and a hostile peer can spray
 * edges far faster than any RTT to poison passive latency
 * measurement of the epoch plane.
 *
 * Semantics:
 * - Outgoing value (spinMode 'spin', the default): a server
 *   echoes the last accepted peer value; a client inverts
 *   it. Before any peer packet is accepted the outgoing
 *   value is initialSpinBit (default 0; a client caller
 *   should supply a random initial bit, per RFC 9000
 *   17.4 — the guard itself holds no RNG).
 * - spinMode 'zero' disables measurability by always
 *   sending 0; spinMode 'random' disables it by sending a
 *   caller-supplied randomBit on every nextOutgoing() call
 *   (required in that mode, forbidden in the others, so a
 *   wiring bug cannot silently mix modes). Incoming
 *   accounting runs the same in every mode.
 * - observeIncoming() accepts only a packet whose
 *   packetNumber is larger than every previously accepted
 *   one; a stale/reordered packet is ignored
 *   ('stale-packet', not a violation, unmutated) so
 *   reordering can never flip the outgoing value back.
 *   The first accepted packet sets the peer baseline and
 *   is never an edge; later, an edge is an accepted packet
 *   whose spinBit differs from the previous accepted one.
 * - Edge flood bound: over the last edgeWindowPackets
 *   accepted incoming packets (default 64), at most
 *   maxEdgesInWindow edges (default 56) are tolerated. A
 *   conforming peer flips at most once per RTT, and even a
 *   peer that disabled its spin bit with random values
 *   flips only ~half the time; a peer flipping on nearly
 *   every packet is forging edges. Crossing the bound is
 *   a 'spin-edge-flood' violation, unmutated (the packet
 *   is not accepted, so its packet number and value do
 *   not move the baseline). Setting maxEdgesInWindow
 *   equal to edgeWindowPackets disables the bound.
 * - Violations reaching maxViolations (default 8) latch
 *   'failed'; every later call is denied 'guard-failed'
 *   until reset(). The guard never decides to close: the
 *   caller maps 'failed' to its own close path.
 * - Disabled (default) holds no state: every call returns
 *   status 'disabled', reset() throws, default behavior
 *   and wire are unchanged. Inputs are exact-keys
 *   validated; invalid shape throws unmutated. snapshot()
 *   exposes counts/flags only — no packet numbers, no IDs.
 *
 * This guard parses no headers (the caller extracts the
 * decoded spin bit and full packet number of 1-RTT packets
 * only), measures no RTT itself (that is the observer's
 * job; heartbeat/delivery-rate keep active measurement),
 * sends nothing, schedules nothing. One instance per
 * connection.
 */

const DEFAULTS = Object.freeze({
  enabled: false,
  localRole: 'client',
  spinMode: 'spin',
  initialSpinBit: 0,
  edgeWindowPackets: 64,
  maxEdgesInWindow: 56,
  maxViolations: 8,
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedInt(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function bit(value, name) {
  if (value !== 0 && value !== 1) {
    throw new TypeError(`${name} must be 0 or 1`);
  }
  return value;
}

class EpochSpinBitGuard {
  #enabled;
  #localRole;
  #spinMode;
  #initialSpinBit;
  #edgeWindowPackets;
  #maxEdgesInWindow;
  #maxViolations;

  #outgoingSpinBit;
  #peerSpinBit = null; // null until the first accepted packet
  #largestPacketNumber = -1;
  // Ring of edge flags for the last accepted incoming
  // packets, oldest first; #edgesInWindow is its sum.
  #window = [];
  #edgesInWindow = 0;
  #lastSentSpinBit = null;
  #failed = false;

  #incomingAccepted = 0;
  #incomingStale = 0;
  #incomingEdges = 0;
  #outgoingPackets = 0;
  #outgoingEdges = 0;
  #violations = 0;
  #guardFailedDenied = 0;
  #edgeFlood = 0;

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    const allowed = Object.keys(DEFAULTS);
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const opts = { ...DEFAULTS, ...options };
    if (typeof opts.enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (opts.localRole !== 'client' && opts.localRole !== 'server') {
      throw new TypeError("localRole must be 'client' or 'server'");
    }
    if (opts.spinMode !== 'spin' && opts.spinMode !== 'zero' && opts.spinMode !== 'random') {
      throw new TypeError("spinMode must be 'spin', 'zero' or 'random'");
    }
    this.#enabled = opts.enabled;
    this.#localRole = opts.localRole;
    this.#spinMode = opts.spinMode;
    this.#initialSpinBit = bit(opts.initialSpinBit, 'initialSpinBit');
    this.#edgeWindowPackets = boundedInt(
      opts.edgeWindowPackets, 1, 1000000, 'edgeWindowPackets');
    this.#maxEdgesInWindow = boundedInt(
      opts.maxEdgesInWindow, 0, 1000000, 'maxEdgesInWindow');
    if (this.#maxEdgesInWindow > this.#edgeWindowPackets) {
      throw new TypeError('maxEdgesInWindow must not exceed edgeWindowPackets');
    }
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
    this.#outgoingSpinBit = this.#spinMode === 'zero' ? 0 : this.#initialSpinBit;
  }

  #violateEdgeFlood() {
    this.#violations += 1;
    this.#edgeFlood += 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason: 'spin-edge-flood' };
  }

  observeIncoming(input) {
    if (!this.#enabled) return { status: 'disabled' };
    if (!isPlainObject(input)) throw new TypeError('observeIncoming input must be an object');
    const keys = Object.keys(input).sort();
    if (keys.length !== 2 || keys[0] !== 'packetNumber' || keys[1] !== 'spinBit') {
      throw new TypeError(
        'observeIncoming input must have exactly the keys: spinBit, packetNumber');
    }
    const spinBit = bit(input.spinBit, 'spinBit');
    const packetNumber = boundedInt(
      input.packetNumber, 0, Number.MAX_SAFE_INTEGER, 'packetNumber');
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    if (packetNumber <= this.#largestPacketNumber) {
      this.#incomingStale += 1;
      return { status: 'ignored', reason: 'stale-packet' };
    }
    const isEdge = this.#peerSpinBit !== null && spinBit !== this.#peerSpinBit;
    // Edges the window would hold after accepting this
    // packet, accounting for the flag about to fall out.
    let edgesAfter = this.#edgesInWindow + (isEdge ? 1 : 0);
    if (this.#window.length === this.#edgeWindowPackets && this.#window[0]) {
      edgesAfter -= 1;
    }
    if (isEdge && edgesAfter > this.#maxEdgesInWindow) {
      return this.#violateEdgeFlood();
    }
    this.#window.push(isEdge);
    if (this.#window.length > this.#edgeWindowPackets) this.#window.shift();
    this.#edgesInWindow = edgesAfter;
    this.#peerSpinBit = spinBit;
    this.#largestPacketNumber = packetNumber;
    this.#incomingAccepted += 1;
    if (isEdge) this.#incomingEdges += 1;
    if (this.#spinMode === 'spin') {
      this.#outgoingSpinBit = this.#localRole === 'server' ? spinBit : 1 - spinBit;
    }
    return { status: 'accepted', edge: isEdge };
  }

  nextOutgoing(input = {}) {
    if (!this.#enabled) return { status: 'disabled' };
    if (!isPlainObject(input)) throw new TypeError('nextOutgoing input must be an object');
    const keys = Object.keys(input);
    let randomBit = null;
    if (this.#spinMode === 'random') {
      if (keys.length !== 1 || keys[0] !== 'randomBit') {
        throw new TypeError('nextOutgoing input must have exactly the keys: randomBit');
      }
      randomBit = bit(input.randomBit, 'randomBit');
    } else if (keys.length !== 0) {
      throw new TypeError('nextOutgoing input must have no keys in this spinMode');
    }
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    const spinBit = this.#spinMode === 'random' ? randomBit
      : this.#spinMode === 'zero' ? 0
        : this.#outgoingSpinBit;
    const edge = this.#lastSentSpinBit !== null && spinBit !== this.#lastSentSpinBit;
    this.#lastSentSpinBit = spinBit;
    this.#outgoingPackets += 1;
    if (edge) this.#outgoingEdges += 1;
    return { status: 'ok', spinBit, edge };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled EpochSpinBitGuard');
    this.#outgoingSpinBit = this.#spinMode === 'zero' ? 0 : this.#initialSpinBit;
    this.#peerSpinBit = null;
    this.#largestPacketNumber = -1;
    this.#window = [];
    this.#edgesInWindow = 0;
    this.#lastSentSpinBit = null;
    this.#failed = false;
    this.#incomingAccepted = 0;
    this.#incomingStale = 0;
    this.#incomingEdges = 0;
    this.#outgoingPackets = 0;
    this.#outgoingEdges = 0;
    this.#violations = 0;
    this.#guardFailedDenied = 0;
    this.#edgeFlood = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      hasPeerSpin: this.#peerSpinBit !== null,
      outgoingSpinBit: this.#spinMode === 'zero' ? 0 : this.#outgoingSpinBit,
      incomingAccepted: this.#incomingAccepted,
      incomingStale: this.#incomingStale,
      incomingEdges: this.#incomingEdges,
      edgesInWindow: this.#edgesInWindow,
      outgoingPackets: this.#outgoingPackets,
      outgoingEdges: this.#outgoingEdges,
      violations: this.#violations,
      guardFailedDenied: this.#guardFailedDenied,
      edgeFlood: this.#edgeFlood,
    };
  }
}

export { EpochSpinBitGuard };
