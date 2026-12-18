
/**
 * EpochHandshakeDoneGuard — opt-in, unwired, default off.
 *
 * HANDSHAKE_DONE semantics for the epoch plane, in the spirit of
 * RFC 9000 section 19.20 and RFC 9001 section 4.9.2. Queued
 * neighbours own the adjacent disciplines — frame admission
 * (night60) only knows HANDSHAKE_DONE is a 1-RTT frame type,
 * pending-handshake (night40) bounds attempts before a session
 * exists, negotiation (night42) agrees version/capabilities, key
 * usage/update own key budgets and rotation — but none owns the
 * confirmation signal itself: only the server may send it, only
 * after its handshake completes; it is ack-eliciting, so it may
 * be retransmitted until acknowledged and never after; the
 * client treats first receipt as handshake confirmation (the
 * moment it may discard handshake keys), duplicates are
 * harmless retransmissions that must not re-trigger anything;
 * a server receiving one is a protocol violation. Without that
 * owner a peer can confirm a handshake that never completed,
 * force early handshake-key discard (wedging retransmission of
 * handshake flights), or keep a completed handshake's keys and
 * state alive indefinitely by replaying the signal.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the caller keeps its legacy path and
 * default behavior / wire format are unchanged):
 * - One instance per connection, configured with the local
 *   `role` ('server' default, or 'client'). No timers, no
 *   clock, no RNG: the caller supplies monotonic millisecond
 *   timestamps, non-decreasing across all calls.
 * - noteHandshakeComplete({atMs}) records local handshake
 *   completion; repeats are counted idempotent duplicates.
 * - trySendHandshakeDone({atMs}) is server-only, requires
 *   completion, and is bounded by maxDoneSends (default 16,
 *   first send plus retransmissions while unacknowledged);
 *   after noteHandshakeDoneAcked({atMs}) further sends are
 *   denied. Denials return {admitted:false, reason} and mutate
 *   no phase state.
 * - receiveHandshakeDone({atMs}) is client-only: first receipt
 *   confirms the handshake (even before a local completion
 *   note, matching RFC 9001: receipt is the client's
 *   confirmation), duplicates are admitted, counted, and
 *   change nothing. A server receiving one latches a violation
 *   and returns closeCode 'PROTOCOL_VIOLATION'; every later
 *   call is denied fail-closed until reset().
 * - canDiscardHandshakeKeys() / noteKeysDiscarded({atMs}):
 *   the server may discard once its handshake completes, the
 *   client only after HANDSHAKE_DONE is received; earlier
 *   discard is denied, repeats are counted duplicates. The
 *   guard discards nothing itself — key material stays with
 *   the caller/crypto layer.
 * - Inputs are exact-keys validated; invalid shape, range or
 *   timestamp ordering throws unmutated. reset() zeroes all
 *   state (and throws when disabled). snapshot() exposes
 *   counts and boolean flags only — no timestamps, no peer
 *   IDs, no payload, no key material.
 *
 * Caller contract: feed completion from the authenticated
 * handshake, route every HANDSHAKE_DONE send/receipt/ack
 * through the guard, and act on a violation verdict by closing
 * with PROTOCOL_VIOLATION. The guard authenticates nothing:
 * frames must already be decrypted/authenticated by the caller.
 *
 * Non-claims: not a handshake, not frame admission, not key
 * management, no WAN/NAT/public-network claim (all evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const DEFAULTS = { enabled: false, role: 'server', maxDoneSends: 16 };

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

class EpochHandshakeDoneGuard {
  #enabled; #role; #maxDoneSends;
  #phase; // handshaking|complete|done-sent|done-acked|done-received|violated
  #keysDiscarded; #complete; #lastAtMs;
  #completions; #duplicateCompletions; #sends; #sendDenials;
  #acks; #duplicateAcks; #receives; #duplicateReceives;
  #violations; #discards; #duplicateDiscards; #discardDenials;
  #denials;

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
    if (opts.role !== 'server' && opts.role !== 'client') {
      throw new TypeError("role must be 'server' or 'client'");
    }
    if (!Number.isInteger(opts.maxDoneSends) ||
        opts.maxDoneSends < 1 || opts.maxDoneSends > 1024) {
      throw new RangeError('maxDoneSends must be an integer in 1..1024');
    }
    this.#enabled = opts.enabled;
    this.#role = opts.role;
    this.#maxDoneSends = opts.maxDoneSends;
    this.#zero();
  }

  #zero() {
    this.#phase = 'handshaking';
    this.#keysDiscarded = false;
    this.#complete = false;
    this.#lastAtMs = null;
    this.#completions = 0; this.#duplicateCompletions = 0;
    this.#sends = 0; this.#sendDenials = 0;
    this.#acks = 0; this.#duplicateAcks = 0;
    this.#receives = 0; this.#duplicateReceives = 0;
    this.#violations = 0; this.#discards = 0;
    this.#duplicateDiscards = 0; this.#discardDenials = 0;
    this.#denials = 0;
  }

  // Validate shape/range/ordering; returns false when disabled
  // (caller then admits untracked). Throws unmutated on bad input.
  #admit(input, what) {
    exactKeys(input, ['atMs'], what);
    if (typeof input.atMs !== 'number' || !Number.isFinite(input.atMs)) {
      throw new TypeError('atMs must be a finite number');
    }
    if (input.atMs < 0) throw new RangeError('atMs must be >= 0');
    if (!this.#enabled) return false;
    if (this.#lastAtMs !== null && input.atMs < this.#lastAtMs) {
      throw new RangeError('atMs must be non-decreasing');
    }
    this.#lastAtMs = input.atMs;
    return true;
  }

  #deny(reason, extra = {}) {
    this.#denials += 1;
    return { admitted: false, reason, ...extra };
  }

  noteHandshakeComplete(input) {
    if (!this.#admit(input, 'noteHandshakeComplete input')) {
      return { admitted: true, tracked: false, duplicate: false };
    }
    if (this.#phase === 'violated') return this.#deny('violated');
    if (this.#phase !== 'handshaking') {
      this.#duplicateCompletions += 1;
      return { admitted: true, tracked: true, duplicate: true };
    }
    this.#phase = 'complete';
    this.#complete = true;
    this.#completions += 1;
    return { admitted: true, tracked: true, duplicate: false };
  }

  trySendHandshakeDone(input) {
    if (!this.#admit(input, 'trySendHandshakeDone input')) {
      return { admitted: true, tracked: false, sendCount: 0, retransmit: false };
    }
    const deny = (reason) => {
      this.#sendDenials += 1;
      return this.#deny(reason);
    };
    if (this.#phase === 'violated') return deny('violated');
    if (this.#role !== 'server') return deny('client-must-not-send');
    if (this.#phase === 'handshaking') return deny('handshake-incomplete');
    if (this.#phase === 'done-acked') return deny('already-acknowledged');
    if (this.#sends >= this.#maxDoneSends) {
      return deny('send-budget-exhausted');
    }
    this.#sends += 1;
    this.#phase = 'done-sent';
    return {
      admitted: true, tracked: true,
      sendCount: this.#sends, retransmit: this.#sends > 1,
    };
  }

  noteHandshakeDoneAcked(input) {
    if (!this.#admit(input, 'noteHandshakeDoneAcked input')) {
      return { admitted: true, tracked: false, duplicate: false };
    }
    if (this.#phase === 'violated') return this.#deny('violated');
    if (this.#role !== 'server') return this.#deny('client-must-not-send');
    if (this.#phase === 'done-acked') {
      this.#duplicateAcks += 1;
      return { admitted: true, tracked: true, duplicate: true };
    }
    if (this.#phase !== 'done-sent') return this.#deny('not-sent');
    this.#phase = 'done-acked';
    this.#acks += 1;
    return { admitted: true, tracked: true, duplicate: false };
  }

  receiveHandshakeDone(input) {
    if (!this.#admit(input, 'receiveHandshakeDone input')) {
      return { admitted: true, tracked: false, newlyConfirmed: false, duplicate: false };
    }
    if (this.#phase === 'violated') return this.#deny('violated');
    if (this.#role === 'server') {
      this.#phase = 'violated';
      this.#violations += 1;
      return this.#deny('server-received-handshake-done',
        { closeCode: 'PROTOCOL_VIOLATION' });
    }
    if (this.#phase === 'done-received') {
      this.#duplicateReceives += 1;
      return { admitted: true, tracked: true, newlyConfirmed: false, duplicate: true };
    }
    this.#phase = 'done-received';
    this.#complete = true;
    this.#receives += 1;
    return { admitted: true, tracked: true, newlyConfirmed: true, duplicate: false };
  }

  canDiscardHandshakeKeys() {
    if (!this.#enabled) return true;
    if (this.#keysDiscarded || this.#phase === 'violated') return false;
    if (this.#role === 'server') {
      return this.#phase === 'complete' || this.#phase === 'done-sent' ||
        this.#phase === 'done-acked';
    }
    return this.#phase === 'done-received';
  }

  noteKeysDiscarded(input) {
    if (!this.#admit(input, 'noteKeysDiscarded input')) {
      return { admitted: true, tracked: false, duplicate: false };
    }
    if (this.#keysDiscarded && this.#phase !== 'violated') {
      this.#duplicateDiscards += 1;
      return { admitted: true, tracked: true, duplicate: true };
    }
    if (!this.canDiscardHandshakeKeys()) {
      this.#discardDenials += 1;
      return this.#deny(
        this.#phase === 'violated' ? 'violated' : 'keys-not-discardable-yet');
    }
    this.#keysDiscarded = true;
    this.#discards += 1;
    return { admitted: true, tracked: true, duplicate: false };
  }

  reset() {
    if (!this.#enabled) {
      throw new Error('reset() on a disabled EpochHandshakeDoneGuard');
    }
    this.#zero();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      handshakeComplete: this.#complete,
      doneSent: this.#sends > 0,
      doneAcked: this.#phase === 'done-acked',
      doneReceived: this.#receives > 0,
      keysDiscarded: this.#keysDiscarded,
      violated: this.#phase === 'violated',
      canDiscardHandshakeKeys: this.canDiscardHandshakeKeys(),
      completions: this.#completions,
      duplicateCompletions: this.#duplicateCompletions,
      sends: this.#sends,
      retransmits: Math.max(0, this.#sends - 1),
      sendDenials: this.#sendDenials,
      acks: this.#acks,
      duplicateAcks: this.#duplicateAcks,
      receives: this.#receives,
      duplicateReceives: this.#duplicateReceives,
      violations: this.#violations,
      discards: this.#discards,
      duplicateDiscards: this.#duplicateDiscards,
      discardDenials: this.#discardDenials,
      denials: this.#denials,
    };
  }
}

export { EpochHandshakeDoneGuard };
