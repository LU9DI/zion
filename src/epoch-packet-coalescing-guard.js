
/**
 * EpochPacketCoalescingGuard — opt-in, unwired, default
 * off, no timers, no clock, no RNG.
 *
 * Datagram packet-composition discipline for the epoch
 * plane, in the spirit of RFC 9000 section 12.2 (packet
 * coalescing). The queued guards own the neighbouring
 * pieces — frame admission owns frame-type x encryption
 * level, padding owns cell-size normalization, packet
 * number owns truncated encode/decode, Retry owns client
 * Retry acceptance, negotiation owns version/capability
 * agreement, the ACK/NACK coalescers own feedback
 * batching — but none owns which packets may share one
 * datagram, or in which order. Without that owner a
 * wiring or peer bug can coalesce a Retry or Version
 * Negotiation packet with others (both must travel
 * alone), place a short-header 1-RTT packet anywhere but
 * last (it has no length field, so it consumes the rest
 * of the datagram and everything after it is silently
 * misparsed), mix 0-RTT with Handshake, repeat a packet
 * kind, invert encryption-level order, or keep sending
 * Initial/Handshake packets after the handshake is
 * complete and their keys are discarded.
 *
 * Semantics (one instance per connection, direction
 * neutral — the caller feeds each datagram it is about
 * to send or has just split, as an ordered packet list):
 * - observeDatagram({ packets: [{ kind, bytes }, ...] })
 *   with kind one of 'initial', 'zero-rtt', 'handshake',
 *   'one-rtt', 'retry', 'version-negotiation'. Accepted
 *   only if: 1..maxPacketsPerDatagram packets (default
 *   8); total bytes <= maxDatagramBytes (default 65535);
 *   'retry' / 'version-negotiation' are the sole packet;
 *   no kind repeats; 'zero-rtt' and 'handshake' do not
 *   coexist; 'one-rtt' is last; kinds are in
 *   non-decreasing encryption-level order (initial <
 *   zero-rtt = handshake < one-rtt); and, once
 *   noteHandshakeComplete() has moved the guard to
 *   'established', only 'one-rtt' packets appear.
 *   Each breach is a named violation and mutates nothing
 *   but the violation counters. At most one violation is
 *   charged per datagram, in a fixed check order (empty,
 *   too-many, too-large, uncoalescable, duplicate,
 *   incompatible, one-rtt-not-last, order, phase), so
 *   accounting is deterministic. Duplicate-kind and
 *   zero-rtt+handshake bans are stricter than RFC 9000,
 *   which leaves some of these compositions merely
 *   useless; on this plane they are counted, by design.
 * - noteHandshakeComplete() moves 'handshaking' ->
 *   'established' and is idempotent. It is the caller's
 *   assertion (handshake confirmation itself is owned
 *   elsewhere); the guard only enforces the composition
 *   consequences.
 * - Violations reaching maxViolations (default 8) latch
 *   'failed'; every later call is denied 'guard-failed'
 *   until reset() starts a fresh connection. The guard
 *   never decides to close: the caller maps 'failed' to
 *   its own close path.
 * - Disabled (default) holds no state: every call
 *   returns status 'disabled', reset() throws, default
 *   behavior and wire are unchanged. Inputs are
 *   exact-keys validated; invalid shape (unknown kind,
 *   non-positive or non-integer bytes, extra keys)
 *   throws unmutated — that is a caller extraction bug,
 *   not peer behaviour. snapshot() exposes counts/flags
 *   only — no addresses, no connection IDs, no payload.
 *
 * This guard parses no packets and splits no datagram
 * itself (the caller extracts kinds and lengths), owns
 * no Retry or Version Negotiation semantics beyond
 * sole-packet composition, and schedules nothing.
 */

const DEFAULTS = Object.freeze({
  enabled: false,
  maxPacketsPerDatagram: 8,
  maxDatagramBytes: 65535,
  maxViolations: 8,
});

const KIND_RANK = Object.freeze({
  initial: 0,
  'zero-rtt': 1,
  handshake: 1,
  'one-rtt': 2,
  retry: 0,
  'version-negotiation': 0,
});

const UNCOALESCABLE = Object.freeze(['retry', 'version-negotiation']);
const PRE_ESTABLISHED_ONLY = Object.freeze([
  'initial', 'zero-rtt', 'handshake', 'retry', 'version-negotiation',
]);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedInt(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function exactKeys(input, expected, what) {
  if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
  const keys = Object.keys(input).sort();
  const want = [...expected].sort();
  if (keys.length !== want.length || keys.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} input must have exactly the keys: ${expected.join(', ')}`);
  }
}

function validatePackets(packets) {
  if (!Array.isArray(packets)) {
    throw new TypeError('observeDatagram packets must be an array');
  }
  for (const packet of packets) {
    exactKeys(packet, ['kind', 'bytes'], 'observeDatagram packet');
    if (!Object.hasOwn(KIND_RANK, packet.kind)) {
      throw new TypeError(
        `kind must be one of: ${Object.keys(KIND_RANK).join(', ')}`);
    }
    if (!Number.isSafeInteger(packet.bytes) || packet.bytes < 1) {
      throw new TypeError('packet bytes must be a positive integer');
    }
  }
  return packets;
}

class EpochPacketCoalescingGuard {
  #enabled;
  #maxPacketsPerDatagram;
  #maxDatagramBytes;
  #maxViolations;

  #phase = 'handshaking';
  #failed = false;

  #datagramsAccepted = 0;
  #coalescedDatagrams = 0;
  #packetsAccepted = 0;
  #bytesAccepted = 0;
  #maxPacketsSeen = 0;
  #packetsByKind = {
    initial: 0, 'zero-rtt': 0, handshake: 0,
    'one-rtt': 0, retry: 0, 'version-negotiation': 0,
  };
  #handshakeCompletions = 0;
  #violations = 0;
  #violationsByReason = {};
  #guardFailedDenied = 0;

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    const allowed = Object.keys(DEFAULTS);
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const opts = { ...DEFAULTS, ...options };
    if (typeof opts.enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    this.#enabled = opts.enabled;
    this.#maxPacketsPerDatagram = boundedInt(
      opts.maxPacketsPerDatagram, 1, 64, 'maxPacketsPerDatagram');
    this.#maxDatagramBytes = boundedInt(
      opts.maxDatagramBytes, 64, 65535, 'maxDatagramBytes');
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
  }

  #violate(reason) {
    this.#violations += 1;
    this.#violationsByReason[reason] =
      (this.#violationsByReason[reason] || 0) + 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason };
  }

  #guardFailed() {
    this.#guardFailedDenied += 1;
    return { status: 'denied', reason: 'guard-failed' };
  }

  observeDatagram(input) {
    if (!this.#enabled) return { status: 'disabled' };
    exactKeys(input, ['packets'], 'observeDatagram');
    const packets = validatePackets(input.packets);
    if (this.#failed) return this.#guardFailed();

    const kinds = packets.map((p) => p.kind);
    const totalBytes = packets.reduce((sum, p) => sum + p.bytes, 0);

    if (packets.length === 0) return this.#violate('empty-datagram');
    if (packets.length > this.#maxPacketsPerDatagram) {
      return this.#violate('too-many-packets');
    }
    if (totalBytes > this.#maxDatagramBytes) {
      return this.#violate('datagram-too-large');
    }
    if (packets.length > 1 && kinds.some((k) => UNCOALESCABLE.includes(k))) {
      return this.#violate('uncoalescable-packet');
    }
    if (new Set(kinds).size !== kinds.length) {
      return this.#violate('duplicate-packet-kind');
    }
    if (kinds.includes('zero-rtt') && kinds.includes('handshake')) {
      return this.#violate('incompatible-packet-kinds');
    }
    const oneRttAt = kinds.indexOf('one-rtt');
    if (oneRttAt !== -1 && oneRttAt !== kinds.length - 1) {
      return this.#violate('one-rtt-not-last');
    }
    for (let i = 1; i < kinds.length; i += 1) {
      if (KIND_RANK[kinds[i]] < KIND_RANK[kinds[i - 1]]) {
        return this.#violate('packet-order');
      }
    }
    if (this.#phase === 'established' &&
        kinds.some((k) => PRE_ESTABLISHED_ONLY.includes(k))) {
      return this.#violate('packet-after-established');
    }

    this.#datagramsAccepted += 1;
    if (packets.length > 1) this.#coalescedDatagrams += 1;
    this.#packetsAccepted += packets.length;
    this.#bytesAccepted += totalBytes;
    if (packets.length > this.#maxPacketsSeen) {
      this.#maxPacketsSeen = packets.length;
    }
    for (const kind of kinds) this.#packetsByKind[kind] += 1;
    return {
      status: 'accepted',
      packets: packets.length,
      bytes: totalBytes,
      coalesced: packets.length > 1,
      phase: this.#phase,
    };
  }

  noteHandshakeComplete() {
    if (!this.#enabled) return { status: 'disabled' };
    if (this.#failed) return this.#guardFailed();
    const alreadyEstablished = this.#phase === 'established';
    if (!alreadyEstablished) {
      this.#phase = 'established';
      this.#handshakeCompletions += 1;
    }
    return { status: 'ok', phase: this.#phase, alreadyEstablished };
  }

  reset() {
    if (!this.#enabled) {
      throw new Error('reset() on a disabled EpochPacketCoalescingGuard');
    }
    this.#phase = 'handshaking';
    this.#failed = false;
    this.#datagramsAccepted = 0;
    this.#coalescedDatagrams = 0;
    this.#packetsAccepted = 0;
    this.#bytesAccepted = 0;
    this.#maxPacketsSeen = 0;
    for (const kind of Object.keys(this.#packetsByKind)) {
      this.#packetsByKind[kind] = 0;
    }
    this.#handshakeCompletions = 0;
    this.#violations = 0;
    this.#violationsByReason = {};
    this.#guardFailedDenied = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      phase: this.#phase,
      datagramsAccepted: this.#datagramsAccepted,
      coalescedDatagrams: this.#coalescedDatagrams,
      packetsAccepted: this.#packetsAccepted,
      bytesAccepted: this.#bytesAccepted,
      maxPacketsSeen: this.#maxPacketsSeen,
      packetsByKind: { ...this.#packetsByKind },
      handshakeCompletions: this.#handshakeCompletions,
      violations: this.#violations,
      violationsByReason: { ...this.#violationsByReason },
      guardFailedDenied: this.#guardFailedDenied,
    };
  }
}

export { EpochPacketCoalescingGuard };
