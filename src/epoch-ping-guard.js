
/**
 * EpochPingGuard — opt-in, unwired, default off.
 *
 * PING discipline for the epoch plane, in the spirit of
 * RFC 9000 section 19.2: a PING is ack-eliciting and carries no
 * data, so it exists to elicit an ACK (liveness / RTT / path
 * probing) — and exactly that makes it abusable in both
 * directions. Queued neighbours own the adjacent disciplines —
 * heartbeat (night25) decides per-peer liveness and when a
 * probe is due, frame admission (night60) only knows PING is
 * legal at all encryption levels, ack-frequency (night59)
 * admits peer-requested ACK parameters, the ack coalescer
 * (night29) times cumulative ACKs, pacing/egress bound bytes,
 * anti-amplification bounds pre-validation bytes, zero-window
 * probing is flow-control specific — but none owns the PING
 * signal itself. Without that owner a sender can mint
 * unbounded outstanding ack-eliciting probes (each forcing
 * peer ACK work and loss-detection state, none ever expiring),
 * reuse a probe identity so an ACK is attributed to the wrong
 * probe, or a peer can flood inbound PINGs to force an ACK per
 * packet (ACK/CPU amplification with zero data).
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the caller keeps its legacy path and
 * default behavior / wire format are unchanged):
 * - One instance per connection. No timers, no clock, no RNG:
 *   the caller supplies monotonic millisecond timestamps,
 *   non-decreasing across all calls.
 * - trySendPing({atMs, pingId}): pingId is a caller-chosen
 *   non-negative safe integer identifying the probe (e.g. its
 *   packet number). Admitted only if no outstanding ping
 *   already uses that id ('duplicate-outstanding'), fewer than
 *   maxOutstandingPings (default 4) are outstanding
 *   ('outstanding-full'), and at least minPingIntervalMs
 *   (default 250) elapsed since the last admitted send
 *   ('too-soon', with retryAfterMs). Checks run in that order;
 *   denials mutate no ping state (only the denial counter).
 * - Outstanding pings expire lazily: at the start of every
 *   timed enabled call, pings with age >= pingTimeoutMs
 *   (default 30000) are dropped and counted as expirations, so
 *   a black-holed peer cannot wedge the outstanding budget
 *   forever. expirePings({atMs}) runs only that step and
 *   reports how many expired (count only, never ids).
 * - notePingAcked({atMs, pingId}): an ACK naming an
 *   outstanding ping retires it and reports rttMs
 *   (atMs - sentAtMs) for the caller's estimators; an unknown,
 *   duplicate or already-expired id is denied
 *   ('unknown-ping') and counted, never resurrecting state.
 *   A pingId may be reused once retired/expired.
 * - receivePing({atMs}): inbound PINGs are admitted up to
 *   maxInboundPingsPerWindow (default 16) per fixed
 *   inboundWindowMs (default 1000) window anchored at the
 *   first admitted ping of the window; excess is denied
 *   ('inbound-rate', with retryAfterMs) and creates no ACK
 *   obligation. An admitted ping sets ackOwed; further
 *   admitted pings while an ACK is already owed are counted
 *   as coalesced — one ACK discharges them all.
 * - noteAckSent({atMs}): discharges ackOwed; with none owed
 *   it is denied ('no-ack-owed') and counted, so spurious ACK
 *   accounting cannot mask a missing obligation.
 * - Inputs are exact-keys validated; invalid shape, range or
 *   timestamp ordering throws unmutated (expiry included).
 *   reset() zeroes all state (and throws when disabled).
 *   snapshot() exposes counts and boolean flags only — no
 *   timestamps, no ping ids, no peer IDs, no payload.
 *
 * Caller contract: route every PING send/receipt and every
 * ACK that retires a ping (or discharges a ping obligation)
 * through the guard, feed only decrypted/authenticated frames,
 * and act on denials by not sending / not acking for that
 * ping. The guard authenticates nothing and measures no RTT
 * for its own decisions.
 *
 * Non-claims: not liveness (heartbeat), not frame admission,
 * not ACK scheduling or loss detection, no WAN/NAT/public-
 * network claim (all evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call).
 */

const DEFAULTS = {
  enabled: false,
  maxOutstandingPings: 4,
  minPingIntervalMs: 250,
  pingTimeoutMs: 30000,
  maxInboundPingsPerWindow: 16,
  inboundWindowMs: 1000,
};

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be an object`);
  }
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly keys: ${want.join(', ')}`);
  }
}

function checkAtMs(atMs) {
  if (!Number.isSafeInteger(atMs) || atMs < 0) {
    throw new RangeError('atMs must be a non-negative safe integer');
  }
}

function checkPingId(pingId) {
  if (!Number.isSafeInteger(pingId) || pingId < 0) {
    throw new RangeError('pingId must be a non-negative safe integer');
  }
}

class EpochPingGuard {
  #enabled; #maxOutstanding; #minIntervalMs; #timeoutMs;
  #maxInbound; #windowMs;
  #outstanding; // Map pingId -> sentAtMs
  #lastSendAtMs; #lastAtMs;
  #windowStartMs; #windowCount; #ackOwed;
  #sends; #sendDenials; #acks; #unknownAcks; #expirations;
  #inboundAdmitted; #inboundDenied; #ackCoalesced;
  #acksSent; #ackSentDenials;

  constructor(options = {}) {
    if (options === null || typeof options !== 'object' ||
        Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    const opts = { ...DEFAULTS, ...options };
    if (typeof opts.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    const range = (v, lo, hi, name) => {
      if (!Number.isSafeInteger(v) || v < lo || v > hi) {
        throw new RangeError(`${name} must be an integer in ${lo}..${hi}`);
      }
    };
    range(opts.maxOutstandingPings, 1, 1024, 'maxOutstandingPings');
    range(opts.minPingIntervalMs, 0, 3600000, 'minPingIntervalMs');
    range(opts.pingTimeoutMs, 1, 3600000, 'pingTimeoutMs');
    range(opts.maxInboundPingsPerWindow, 1, 65536,
      'maxInboundPingsPerWindow');
    range(opts.inboundWindowMs, 1, 3600000, 'inboundWindowMs');
    this.#enabled = opts.enabled;
    this.#maxOutstanding = opts.maxOutstandingPings;
    this.#minIntervalMs = opts.minPingIntervalMs;
    this.#timeoutMs = opts.pingTimeoutMs;
    this.#maxInbound = opts.maxInboundPingsPerWindow;
    this.#windowMs = opts.inboundWindowMs;
    this.#zero();
  }

  #zero() {
    this.#outstanding = new Map();
    this.#lastSendAtMs = null;
    this.#lastAtMs = null;
    this.#windowStartMs = null;
    this.#windowCount = 0;
    this.#ackOwed = false;
    this.#sends = 0; this.#sendDenials = 0;
    this.#acks = 0; this.#unknownAcks = 0; this.#expirations = 0;
    this.#inboundAdmitted = 0; this.#inboundDenied = 0;
    this.#ackCoalesced = 0;
    this.#acksSent = 0; this.#ackSentDenials = 0;
  }

  // Validate shape/clock, then advance clock and lazily expire.
  // Throws leave every field untouched.
  #enter(input, keys, what) {
    exactKeys(input, keys, what);
    checkAtMs(input.atMs);
    if (keys.includes('pingId')) checkPingId(input.pingId);
    if (this.#lastAtMs !== null && input.atMs < this.#lastAtMs) {
      throw new RangeError('atMs must be non-decreasing');
    }
    this.#lastAtMs = input.atMs;
    let expired = 0;
    for (const [id, sentAtMs] of this.#outstanding) {
      if (input.atMs - sentAtMs >= this.#timeoutMs) {
        this.#outstanding.delete(id);
        expired += 1;
      }
    }
    this.#expirations += expired;
    return expired;
  }

  trySendPing(input) {
    if (!this.#enabled) return { admitted: true, reason: 'disabled' };
    this.#enter(input, ['atMs', 'pingId'], 'trySendPing input');
    const deny = (reason, extra) => {
      this.#sendDenials += 1;
      return { admitted: false, reason, ...extra };
    };
    if (this.#outstanding.has(input.pingId)) {
      return deny('duplicate-outstanding');
    }
    if (this.#outstanding.size >= this.#maxOutstanding) {
      return deny('outstanding-full');
    }
    if (this.#lastSendAtMs !== null &&
        input.atMs - this.#lastSendAtMs < this.#minIntervalMs) {
      return deny('too-soon', {
        retryAfterMs:
          this.#minIntervalMs - (input.atMs - this.#lastSendAtMs),
      });
    }
    this.#outstanding.set(input.pingId, input.atMs);
    this.#lastSendAtMs = input.atMs;
    this.#sends += 1;
    return { admitted: true, reason: null };
  }

  notePingAcked(input) {
    if (!this.#enabled) return { admitted: true, reason: 'disabled' };
    this.#enter(input, ['atMs', 'pingId'], 'notePingAcked input');
    const sentAtMs = this.#outstanding.get(input.pingId);
    if (sentAtMs === undefined) {
      this.#unknownAcks += 1;
      return { admitted: false, reason: 'unknown-ping' };
    }
    this.#outstanding.delete(input.pingId);
    this.#acks += 1;
    return { admitted: true, reason: null, rttMs: input.atMs - sentAtMs };
  }

  expirePings(input) {
    if (!this.#enabled) {
      return { admitted: true, reason: 'disabled', expired: 0 };
    }
    const expired = this.#enter(input, ['atMs'], 'expirePings input');
    return { admitted: true, reason: null, expired };
  }

  receivePing(input) {
    if (!this.#enabled) return { admitted: true, reason: 'disabled' };
    this.#enter(input, ['atMs'], 'receivePing input');
    if (this.#windowStartMs === null ||
        input.atMs - this.#windowStartMs >= this.#windowMs) {
      this.#windowStartMs = input.atMs;
      this.#windowCount = 0;
    }
    if (this.#windowCount >= this.#maxInbound) {
      this.#inboundDenied += 1;
      return {
        admitted: false,
        reason: 'inbound-rate',
        retryAfterMs: this.#windowMs - (input.atMs - this.#windowStartMs),
      };
    }
    this.#windowCount += 1;
    this.#inboundAdmitted += 1;
    if (this.#ackOwed) this.#ackCoalesced += 1;
    this.#ackOwed = true;
    return { admitted: true, reason: null, ackOwed: true };
  }

  noteAckSent(input) {
    if (!this.#enabled) return { admitted: true, reason: 'disabled' };
    this.#enter(input, ['atMs'], 'noteAckSent input');
    if (!this.#ackOwed) {
      this.#ackSentDenials += 1;
      return { admitted: false, reason: 'no-ack-owed' };
    }
    this.#ackOwed = false;
    this.#acksSent += 1;
    return { admitted: true, reason: null };
  }

  reset() {
    if (!this.#enabled) {
      throw new Error('reset() requires an enabled guard');
    }
    this.#zero();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      outstanding: this.#outstanding.size,
      ackOwed: this.#ackOwed,
      sends: this.#sends,
      sendDenials: this.#sendDenials,
      acks: this.#acks,
      unknownAcks: this.#unknownAcks,
      expirations: this.#expirations,
      inboundAdmitted: this.#inboundAdmitted,
      inboundDenied: this.#inboundDenied,
      ackCoalesced: this.#ackCoalesced,
      acksSent: this.#acksSent,
      ackSentDenials: this.#ackSentDenials,
    };
  }
}

export { EpochPingGuard };
