
/**
 * EpochAntiAmplificationGuard — opt-in, unwired, default off, no timers.
 *
 * Byte-budget anti-amplification for the epoch plane, RFC 9000 §8.1
 * style. The queued slices prove reachability before allocating
 * state (return-routability cookie, night41), bound pending
 * handshakes (night40), cap reflection toward a migration candidate
 * of an already-established peer (path validation, night33) and
 * budget NACK frames (nights 7/19) — but nothing owns the classic
 * pre-validation rule itself: before a peer's address is validated,
 * total bytes sent to it must not exceed a small multiple (default
 * 3x) of total bytes received from it. Without a single owner, a
 * spoofed-source handshake or epoch-end burst can turn this node
 * into a reflector toward a victim that never sent anything, and
 * each sender improvises its own cap.
 *
 * Semantics (one instance per unvalidated peer/address; the caller
 * owns peer identity, address validation itself and any timer):
 * - Disabled (default) holds no state: recordReceived/trySend/
 *   markValidated return status 'disabled' and allow nothing to be
 *   accounted, so default behavior and wire are unchanged. The
 *   caller must treat 'disabled' as "guard not in force", exactly
 *   as today. reset() throws while disabled.
 * - recordReceived(bytes): credits bytes actually received from the
 *   unvalidated address. Credit is capped (maxCreditBytes, default
 *   1 MiB): a flood cannot bank unbounded send allowance for a later
 *   burst; excess is counted as dropped credit, never credited.
 *   After validation, received bytes are counted but grant nothing
 *   (the budget no longer applies).
 * - trySend(bytes): while unvalidated, admitted only if
 *   sentBytes + bytes <= factor * creditedReceivedBytes (factor
 *   default 3, RFC 9000 recommendation). Zero received means zero
 *   allowance — fail-closed, no initial grant. A blocked send
 *   mutates no budget (only the blocked counter) and reports the
 *   remaining allowance so the caller can wait for more received
 *   bytes or for validation; partial sends are never admitted
 *   implicitly. Once validated, every send is admitted and counted.
 * - markValidated(): one-way transition (idempotent, repeats
 *   counted). There is deliberately no un-validate: if the address
 *   changes, the caller creates a fresh instance, so a validated
 *   budget can never be silently re-armed against a new address.
 * - reset(): clears all state back to unvalidated with zero credit.
 *   Intended for tests / instance reuse by the caller only.
 * - All byte counts are safe integers in 1..maxDatagramBytes
 *   (default 16 MiB) per call; invalid input throws, mutating
 *   nothing. Cumulative totals saturate-check against
 *   Number.MAX_SAFE_INTEGER and throw rather than wrap.
 * - snapshot() is counts only: event/byte aggregates and the
 *   validated flag; no peer identifiers (the instance holds none),
 *   no timestamps, no addresses.
 *
 * Non-claims: accounts bytes, sends nothing, parses no wire,
 * validates no address, authenticates nobody, and makes no
 * WAN/NAT/public-network claim. The 3x factor is the RFC 9000
 * default, not a measurement from any real path; whether epoch
 * traffic needs a different factor is a canary question, and the
 * external 72h canary remains Lucas's gate (hosts/cost/CA/genesis/
 * TTL). Relay-first and the opt-in, fail-closed public profile are
 * untouched: unwired and off by default, this changes no default
 * behavior.
 */

const DEFAULT_FACTOR = 3;
const DEFAULT_MAX_CREDIT_BYTES = 1024 * 1024;
const DEFAULT_MAX_DATAGRAM_BYTES = 16 * 1024 * 1024;

class EpochAntiAmplificationGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const allowed = new Set(['enabled', 'factor', 'maxCreditBytes', 'maxDatagramBytes']);
    for (const key of Object.keys(options)) {
      if (!allowed.has(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const {
      enabled = false,
      factor = DEFAULT_FACTOR,
      maxCreditBytes = DEFAULT_MAX_CREDIT_BYTES,
      maxDatagramBytes = DEFAULT_MAX_DATAGRAM_BYTES,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!Number.isSafeInteger(factor) || factor < 1 || factor > 10) {
      throw new RangeError('factor must be an integer in 1..10');
    }
    if (!Number.isSafeInteger(maxCreditBytes) || maxCreditBytes < 1 || maxCreditBytes > 1073741824) {
      throw new RangeError('maxCreditBytes must be an integer in 1..1073741824');
    }
    if (!Number.isSafeInteger(maxDatagramBytes) || maxDatagramBytes < 1 || maxDatagramBytes > 1073741824) {
      throw new RangeError('maxDatagramBytes must be an integer in 1..1073741824');
    }
    // factor * creditedReceivedBytes must stay a safe integer.
    if (factor * maxCreditBytes > Number.MAX_SAFE_INTEGER) {
      throw new RangeError('factor * maxCreditBytes must be a safe integer');
    }
    this.enabled = enabled;
    this.factor = factor;
    this.maxCreditBytes = maxCreditBytes;
    this.maxDatagramBytes = maxDatagramBytes;
    this._validated = false;
    this._creditedReceivedBytes = 0;
    this._sentBytes = 0; // unvalidated-phase sends only (budget accounting)
    this._counts = {
      receivedEvents: 0,
      receivedBytes: 0,
      creditedBytes: 0,
      droppedCreditBytes: 0,
      sentEvents: 0,
      sentBytesTotal: 0,
      blockedSends: 0,
      blockedBytes: 0,
      validations: 0,
      repeatValidations: 0,
    };
  }

  _checkBytes(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > this.maxDatagramBytes) {
      throw new RangeError(`bytes must be an integer in 1..${this.maxDatagramBytes}`);
    }
  }

  _addChecked(total, bytes, what) {
    if (total > Number.MAX_SAFE_INTEGER - bytes) {
      throw new RangeError(`${what} would overflow safe integer range`);
    }
    return total + bytes;
  }

  allowanceBytes() {
    if (!this.enabled) return null;
    if (this._validated) return Infinity;
    return this.factor * this._creditedReceivedBytes - this._sentBytes;
  }

  recordReceived(bytes) {
    if (!this.enabled) return { status: 'disabled' };
    this._checkBytes(bytes);
    const newReceivedBytes = this._addChecked(this._counts.receivedBytes, bytes, 'receivedBytes');
    let credited = 0;
    let dropped = 0;
    if (!this._validated) {
      credited = Math.min(bytes, this.maxCreditBytes - this._creditedReceivedBytes);
      dropped = bytes - credited;
    }
    this._counts.receivedEvents += 1;
    this._counts.receivedBytes = newReceivedBytes;
    this._creditedReceivedBytes += credited;
    this._counts.creditedBytes += credited;
    this._counts.droppedCreditBytes += dropped;
    return {
      status: 'recorded',
      creditedBytes: credited,
      droppedCreditBytes: dropped,
      allowanceBytes: this.allowanceBytes(),
    };
  }

  trySend(bytes) {
    if (!this.enabled) return { status: 'disabled' };
    this._checkBytes(bytes);
    if (!this._validated && bytes > this.allowanceBytes()) {
      const newBlockedBytes = this._addChecked(this._counts.blockedBytes, bytes, 'blockedBytes');
      this._counts.blockedSends += 1;
      this._counts.blockedBytes = newBlockedBytes;
      return { status: 'blocked', allowanceBytes: this.allowanceBytes() };
    }
    const newSentTotal = this._addChecked(this._counts.sentBytesTotal, bytes, 'sentBytesTotal');
    if (!this._validated) this._sentBytes += bytes;
    this._counts.sentEvents += 1;
    this._counts.sentBytesTotal = newSentTotal;
    return { status: 'allowed', allowanceBytes: this.allowanceBytes() };
  }

  markValidated() {
    if (!this.enabled) return { status: 'disabled' };
    if (this._validated) {
      this._counts.repeatValidations += 1;
      return { status: 'already-validated' };
    }
    this._validated = true;
    this._counts.validations += 1;
    return { status: 'validated' };
  }

  reset() {
    if (!this.enabled) throw new Error('reset() while disabled');
    this._validated = false;
    this._creditedReceivedBytes = 0;
    this._sentBytes = 0;
    for (const key of Object.keys(this._counts)) this._counts[key] = 0;
    return { status: 'reset' };
  }

  snapshot() {
    return {
      enabled: this.enabled,
      validated: this._validated,
      factor: this.factor,
      allowanceBytes: this.enabled && !this._validated ? this.allowanceBytes() : null,
      ...this._counts,
    };
  }
}

export { EpochAntiAmplificationGuard };
