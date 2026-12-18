
/**
 * EpochPathValidationGuard — opt-in, unwired, default off,
 * no timers.
 *
 * Endpoint-migration / path-validation guard for the epoch
 * plane. Queued guards bound volume, order, timing and epoch
 * acceptance for a peer, and the NACK wire has its own
 * anti-amplification budget — but nothing decides what may be
 * sent to a peer whose endpoint (address/port, relay route)
 * suddenly changes. Two failure modes meet there: trusting the
 * new endpoint immediately lets a spoofed source redirect the
 * full epoch stream (egress/cwnd/pacing budgets all spent
 * toward a victim who never asked — reflection/amplification),
 * while refusing every change breaks honest migration (NAT
 * rebinding, network switch, relay failover) and wedges the
 * session until idle expiry. This slice owns only that
 * decision, QUIC-style: the previously validated endpoint stays
 * fully usable, a candidate endpoint may receive at most
 * amplificationFactor (default 3) times the bytes actually
 * received from it — enough for a challenge/response, never a
 * stream — until the caller confirms an authenticated
 * challenge response from that endpoint, which promotes it.
 * It sends nothing, parses no wire frames, performs no
 * cryptography, and starts no timers: challenge generation and
 * verification stay with the caller, who feeds only endpoints
 * it observed and confirms only on authenticated proof.
 *
 * Semantics:
 * - Disabled (default) never withholds: trySend() allows with
 *   reason 'disabled' and holds no state, so default behavior
 *   and wire are unchanged. State calls (register,
 *   beginValidation, noteReceived, confirmValidation,
 *   failValidation, expire, unregister, abandon) throw while
 *   disabled, so no state accumulates behind the flag.
 * - Enabled: register(peerId, endpointId, nowMs) pins the
 *   endpoint validated by the authenticated handshake.
 *   endpointId is an opaque caller-chosen string (e.g. a hash
 *   of address:port or relay route); it is never exposed by
 *   snapshot(). Sends to the validated endpoint are allowed
 *   without a byte budget here (egress/fair-share/flow-credit/
 *   cwnd/pacing still bound them).
 * - beginValidation() opens at most one candidate per peer
 *   with a challenge deadline (challengeTtlMs, default 10000,
 *   deadline exclusive). Re-beginning the same candidate is a
 *   counted no-op that resets nothing — a flap cannot mint a
 *   fresh send budget. A different candidate while one is
 *   pending is refused unmutated; the pending candidate must
 *   confirm, fail, or expire first. Beginning validation for
 *   the already-validated endpoint is a no-op.
 * - noteReceived() credits bytes received from the candidate
 *   endpoint, capped at maxReceivedCreditBytes (default
 *   262144; excess is counted uncredited, never banked).
 *   Bytes from the validated endpoint need no credit; bytes
 *   from an unknown endpoint credit nothing and create no
 *   state. trySend() to the candidate is allowed whole-batch
 *   only while sent + bytes <= min(amplificationFactor *
 *   creditedReceived, maxUnvalidatedBytes default 786432);
 *   over-budget sends are denied whole with the exact
 *   remaining budget, mutating nothing. Sends to an unknown
 *   endpoint are denied fail-closed. Before any byte is
 *   received from the candidate the budget is zero, so the
 *   challenge itself is paid for by the packet that triggered
 *   migration — exactly the anti-reflection property.
 * - confirmValidation() is the caller's assertion that an
 *   authenticated challenge response arrived from the
 *   candidate before its deadline; it promotes the candidate
 *   to validated and discards the old endpoint (at most one
 *   validated + one candidate ever). Confirming a mismatched,
 *   absent, or expired candidate throws unmutated (an expired
 *   candidate is expired and counted, never promoted).
 *   failValidation() is the explicit counted discard of a
 *   candidate; expire() is the timer-free poll that clears a
 *   candidate at/past its deadline. Expiry is also applied
 *   lazily by noteReceived/trySend/confirmValidation, counted
 *   exactly once.
 * - Bounds fail closed: peer table maxPeers (default 256)
 *   with no eviction, per-call bytes bounded by
 *   maxBytesPerCall (default 65536), unknown peer throws
 *   creating nothing, duplicate register throws, per-peer
 *   clock regression throws unmutated, deadline overflow
 *   throws unmutated.
 * - unregister() throws while a candidate is pending (the
 *   migration decision must not silently vanish); abandon()
 *   is the explicit, counted discard.
 * - snapshot() counts only — no peer IDs, no endpoint IDs.
 *
 * Caller contract: register only the handshake-validated
 * endpoint; on an authenticated-claim packet from a new
 * endpoint, beginValidation + noteReceived its byte count,
 * send the challenge only if trySend allows it, and
 * confirmValidation only on an authenticated response bound
 * to that challenge and endpoint. This guard is permission
 * about WHERE, never about how much in aggregate: every other
 * queued guard still bounds the send.
 *
 * Non-claims: not authentication, challenge cryptography, NAT
 * traversal, address discovery, relay selection, congestion/
 * flow control, a sender, timer, or wire format; not
 * persistence (restart forgets candidates, fail-closed to the
 * handshake endpoint). The 3x bound limits reflection to a
 * spoofed candidate; it does not prove the candidate is the
 * peer — only the caller's authenticated challenge does. No
 * WAN/NAT/public-network claim; local evidence only, the
 * external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_AMPLIFICATION_FACTOR = 3;
const DEFAULT_CHALLENGE_TTL_MS = 10000;
const DEFAULT_MAX_RECEIVED_CREDIT_BYTES = 262144;
const DEFAULT_MAX_UNVALIDATED_BYTES = 786432;
const DEFAULT_MAX_BYTES_PER_CALL = 65536;
const MAX_ID_LENGTH = 128;

function validateId(name, value) {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > MAX_ID_LENGTH) {
    throw new TypeError(name + ' must be a non-empty string <= 128 chars');
  }
}

function validateInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(
      name + ' must be a safe integer in [' + min + ', ' + max + ']');
  }
}

function validateNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochPathValidationGuard {
  constructor(options) {
    const opts = options || {};
    if (typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = opts.enabled === undefined ? false : opts.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.maxPeers = opts.maxPeers === undefined
      ? DEFAULT_MAX_PEERS : opts.maxPeers;
    this.amplificationFactor = opts.amplificationFactor === undefined
      ? DEFAULT_AMPLIFICATION_FACTOR : opts.amplificationFactor;
    this.challengeTtlMs = opts.challengeTtlMs === undefined
      ? DEFAULT_CHALLENGE_TTL_MS : opts.challengeTtlMs;
    this.maxReceivedCreditBytes = opts.maxReceivedCreditBytes === undefined
      ? DEFAULT_MAX_RECEIVED_CREDIT_BYTES : opts.maxReceivedCreditBytes;
    this.maxUnvalidatedBytes = opts.maxUnvalidatedBytes === undefined
      ? DEFAULT_MAX_UNVALIDATED_BYTES : opts.maxUnvalidatedBytes;
    this.maxBytesPerCall = opts.maxBytesPerCall === undefined
      ? DEFAULT_MAX_BYTES_PER_CALL : opts.maxBytesPerCall;
    validateInt('maxPeers', this.maxPeers, 1, 65536);
    validateInt('amplificationFactor', this.amplificationFactor, 1, 10);
    validateInt('challengeTtlMs', this.challengeTtlMs, 1, 3600000);
    validateInt('maxReceivedCreditBytes',
      this.maxReceivedCreditBytes, 1, 16777216);
    validateInt('maxUnvalidatedBytes',
      this.maxUnvalidatedBytes, 1, 16777216);
    validateInt('maxBytesPerCall', this.maxBytesPerCall, 1, 1048576);
    this.peers = new Map();
    this.counters = {
      registered: 0, challengesStarted: 0, challengesConfirmed: 0,
      challengesFailed: 0, challengesExpired: 0,
      candidateRebegins: 0, candidateRefused: 0,
      creditedReceivedBytes: 0, uncreditedReceivedBytes: 0,
      candidateSentBytes: 0, validatedSends: 0, candidateSends: 0,
      deniedBudget: 0, deniedUnknownEndpoint: 0, deniedBytes: 0,
      abandoned: 0, unregistered: 0,
    };
  }

  _requireEnabled(op) {
    if (!this.enabled) {
      throw new Error('EpochPathValidationGuard disabled: ' + op);
    }
  }

  _peer(peerId, nowMs) {
    validateId('peerId', peerId);
    validateNow(nowMs);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (nowMs < peer.lastNowMs) {
      throw new Error('clock regression');
    }
    return peer;
  }

  // Expire a due candidate exactly once. Returns true if expired.
  _expireIfDue(peer, nowMs) {
    if (peer.candidate && nowMs >= peer.candidate.deadlineMs) {
      peer.candidate = null;
      this.counters.challengesExpired += 1;
      return true;
    }
    return false;
  }

  _budgetBytes(candidate) {
    // creditedReceived <= 16777216 and factor <= 10: safe integer.
    return Math.min(
      this.amplificationFactor * candidate.creditedReceivedBytes,
      this.maxUnvalidatedBytes);
  }

  register(peerId, endpointId, nowMs) {
    this._requireEnabled('register');
    validateId('peerId', peerId);
    validateId('endpointId', endpointId);
    validateNow(nowMs);
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) {
      throw new Error('peer table full');
    }
    this.peers.set(peerId, {
      validatedEndpointId: endpointId, candidate: null,
      lastNowMs: nowMs,
    });
    this.counters.registered += 1;
    return { registered: true };
  }

  beginValidation(peerId, endpointId, nowMs) {
    this._requireEnabled('beginValidation');
    validateId('endpointId', endpointId);
    const peer = this._peer(peerId, nowMs);
    if (!Number.isSafeInteger(nowMs + this.challengeTtlMs)) {
      throw new Error('challenge deadline overflow');
    }
    const expired = this._expireIfDue(peer, nowMs);
    if (endpointId === peer.validatedEndpointId) {
      peer.lastNowMs = nowMs;
      return { started: false, reason: 'already-validated', expired };
    }
    if (peer.candidate) {
      peer.lastNowMs = nowMs;
      if (endpointId === peer.candidate.endpointId) {
        this.counters.candidateRebegins += 1;
        return { started: false, reason: 'already-pending', expired,
          remainingBudgetBytes: this._budgetBytes(peer.candidate) -
            peer.candidate.sentBytes };
      }
      this.counters.candidateRefused += 1;
      return { started: false, reason: 'candidate-pending', expired };
    }
    const deadlineMs = nowMs + this.challengeTtlMs;
    peer.candidate = {
      endpointId, creditedReceivedBytes: 0, sentBytes: 0,
      startedMs: nowMs, deadlineMs,
    };
    peer.lastNowMs = nowMs;
    this.counters.challengesStarted += 1;
    return { started: true, reason: 'challenge-started', expired,
      deadlineMs, remainingBudgetBytes: 0 };
  }

  noteReceived(peerId, endpointId, bytes, nowMs) {
    this._requireEnabled('noteReceived');
    validateId('endpointId', endpointId);
    validateInt('bytes', bytes, 1, this.maxBytesPerCall);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    if (endpointId === peer.validatedEndpointId) {
      return { creditedBytes: 0, reason: 'validated-endpoint', expired,
        remainingBudgetBytes: null };
    }
    if (!peer.candidate || endpointId !== peer.candidate.endpointId) {
      this.counters.uncreditedReceivedBytes += bytes;
      return { creditedBytes: 0, reason: 'unknown-endpoint', expired,
        remainingBudgetBytes: 0 };
    }
    const room = this.maxReceivedCreditBytes -
      peer.candidate.creditedReceivedBytes;
    const credited = Math.min(bytes, room);
    peer.candidate.creditedReceivedBytes += credited;
    this.counters.creditedReceivedBytes += credited;
    this.counters.uncreditedReceivedBytes += bytes - credited;
    return { creditedBytes: credited,
      reason: credited === bytes ? 'credited' : 'credit-capped',
      expired,
      remainingBudgetBytes: this._budgetBytes(peer.candidate) -
        peer.candidate.sentBytes };
  }

  trySend(peerId, endpointId, bytes, nowMs) {
    if (!this.enabled) {
      return { allowed: true, reason: 'disabled',
        remainingBudgetBytes: null };
    }
    validateId('endpointId', endpointId);
    validateInt('bytes', bytes, 1, this.maxBytesPerCall);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    if (endpointId === peer.validatedEndpointId) {
      this.counters.validatedSends += 1;
      return { allowed: true, reason: 'validated-endpoint', expired,
        remainingBudgetBytes: null };
    }
    if (!peer.candidate || endpointId !== peer.candidate.endpointId) {
      this.counters.deniedUnknownEndpoint += 1;
      this.counters.deniedBytes += bytes;
      return { allowed: false,
        reason: expired ? 'candidate-expired' : 'unknown-endpoint',
        expired, remainingBudgetBytes: 0 };
    }
    const remaining = this._budgetBytes(peer.candidate) -
      peer.candidate.sentBytes;
    if (bytes > remaining) {
      this.counters.deniedBudget += 1;
      this.counters.deniedBytes += bytes;
      return { allowed: false, reason: 'amplification-budget',
        expired, remainingBudgetBytes: remaining };
    }
    peer.candidate.sentBytes += bytes;
    this.counters.candidateSentBytes += bytes;
    this.counters.candidateSends += 1;
    return { allowed: true, reason: 'candidate-budget', expired,
      remainingBudgetBytes: remaining - bytes };
  }

  confirmValidation(peerId, endpointId, nowMs) {
    this._requireEnabled('confirmValidation');
    validateId('endpointId', endpointId);
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    if (!peer.candidate || endpointId !== peer.candidate.endpointId) {
      throw new Error(expired
        ? 'candidate expired before confirmation'
        : 'no such candidate endpoint');
    }
    peer.validatedEndpointId = peer.candidate.endpointId;
    peer.candidate = null;
    peer.lastNowMs = nowMs;
    this.counters.challengesConfirmed += 1;
    return { confirmed: true, reason: 'endpoint-promoted' };
  }

  failValidation(peerId, endpointId, nowMs) {
    this._requireEnabled('failValidation');
    validateId('endpointId', endpointId);
    const peer = this._peer(peerId, nowMs);
    this._expireIfDue(peer, nowMs);
    if (!peer.candidate || endpointId !== peer.candidate.endpointId) {
      throw new Error('no such candidate endpoint');
    }
    peer.candidate = null;
    peer.lastNowMs = nowMs;
    this.counters.challengesFailed += 1;
    return { failed: true, reason: 'candidate-discarded' };
  }

  expire(peerId, nowMs) {
    this._requireEnabled('expire');
    const peer = this._peer(peerId, nowMs);
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    return { expired, candidatePending: peer.candidate !== null };
  }

  status(peerId, endpointId, nowMs) {
    if (!this.enabled) {
      return { state: 'disabled', remainingBudgetBytes: null };
    }
    validateId('endpointId', endpointId);
    const peer = this._peer(peerId, nowMs);
    // Read-only apart from lazy expiry accounting.
    const expired = this._expireIfDue(peer, nowMs);
    peer.lastNowMs = nowMs;
    if (endpointId === peer.validatedEndpointId) {
      return { state: 'validated', expired,
        remainingBudgetBytes: null };
    }
    if (peer.candidate && endpointId === peer.candidate.endpointId) {
      return { state: 'candidate', expired,
        remainingBudgetBytes: this._budgetBytes(peer.candidate) -
          peer.candidate.sentBytes,
        deadlineMs: peer.candidate.deadlineMs };
    }
    return { state: 'unknown-endpoint', expired,
      remainingBudgetBytes: 0 };
  }

  unregister(peerId) {
    this._requireEnabled('unregister');
    validateId('peerId', peerId);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (peer.candidate) {
      throw new Error('candidate pending; confirm, fail, or abandon');
    }
    this.peers.delete(peerId);
    this.counters.unregistered += 1;
    return { unregistered: true };
  }

  abandon(peerId) {
    this._requireEnabled('abandon');
    validateId('peerId', peerId);
    if (!this.peers.delete(peerId)) throw new Error('unknown peer');
    this.counters.abandoned += 1;
    return { abandoned: true };
  }

  snapshot() {
    let peersWithCandidate = 0;
    let candidateRemainingBudgetBytes = 0;
    for (const peer of this.peers.values()) {
      if (peer.candidate) {
        peersWithCandidate += 1;
        candidateRemainingBudgetBytes +=
          this._budgetBytes(peer.candidate) - peer.candidate.sentBytes;
      }
    }
    return {
      enabled: this.enabled,
      peers: this.peers.size,
      peersWithCandidate,
      candidateRemainingBudgetBytes,
      ...this.counters,
    };
  }
}

export { EpochPathValidationGuard };
