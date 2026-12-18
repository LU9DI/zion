
/**
 * EpochSessionTicketGuard — opt-in, unwired, default off, no timers.
 *
 * Single-use, expiring session-resumption tickets for the epoch
 * plane. The queued guards register live sessions, sweep idle ones,
 * damp join flaps and revoke peers, but nothing owns the credential
 * a returning peer presents to resume instead of re-joining from
 * scratch. The naive version is a replay surface: a ticket accepted
 * twice, accepted forever, accepted for a different peer, or
 * accepted many epochs after issue turns one captured value into a
 * permanent session. Unbounded issuance is also a memory surface.
 * This slice owns only the ticket lifecycle decision and its bounds.
 * It generates no randomness (the caller supplies a high-entropy
 * ticketId from its own CSPRNG and transports it over the already
 * authenticated channel), parses no wire frames, authenticates
 * nobody by itself, sends nothing and starts no timers; the caller
 * polls prune() to reclaim expired tickets.
 *
 * Semantics:
 * - Disabled (default) never withholds: issue()/consume() return
 *   status 'disabled' and hold no state, so default behavior and
 *   wire are unchanged. State calls (revokePeer, revokeTicket,
 *   prune) throw while disabled, so nothing accumulates behind the
 *   flag.
 * - Enabled: issue(peerId, ticketId, epoch, nowMs) records a ticket
 *   bound to exactly that peer and epoch. ticketId must be a string
 *   of 16..128 chars (a floor against guessable tickets; entropy
 *   itself is the caller's job). A ticketId already live for ANY
 *   peer is 'duplicate' and mutates nothing — silently rebinding it
 *   would let one peer steal or burn another's ticket. Expired
 *   tickets are swept (counted) before bounds are checked, so a
 *   table full of corpses does not deny fresh issuance.
 * - Bounds fail closed, never evict: at most maxPeers peers holding
 *   tickets, maxTicketsPerPeer per peer, maxTicketsGlobal overall.
 *   Crossing any bound denies whole ('table-full',
 *   'peer-ticket-limit', 'global-ticket-limit'); evicting a live
 *   ticket to make room would let issuance floods flush other
 *   peers' resumption rights.
 * - consume(peerId, ticketId, epoch, nowMs) is single-use: success
 *   ('consumed') removes the ticket, so the same value can never
 *   resume twice. Unknown ticket: 'unknown'. Ticket bound to a
 *   different peer: 'peer-mismatch', NOT consumed — a wrong-peer
 *   presentation must not burn the rightful owner's ticket.
 *   Epoch outside [issuedEpoch, issuedEpoch + maxEpochAdvance]:
 *   'epoch-mismatch', not consumed (a ticket minted just before
 *   rollover may still resume just after it, within the advance
 *   bound; it may never resume in an earlier epoch). Expiry is
 *   absolute: valid while nowMs < issuedAtMs + ticketTtlMs, at or
 *   after that 'expired' and the ticket is dropped (counted).
 *   Nothing extends a ticket's life.
 * - revokePeer/revokeTicket are explicit counted discards (e.g. on
 *   revocation or key rotation upstream). prune(nowMs) drops every
 *   expired ticket and returns how many.
 * - Clock regression and invalid inputs throw, mutating nothing.
 *   snapshot() is counts only: no peer or ticket IDs.
 */

const DEFAULTS = {
  enabled: false,
  maxPeers: 64,
  maxTicketsPerPeer: 4,
  maxTicketsGlobal: 256,
  ticketTtlMs: 300000,
  maxEpochAdvance: 1,
};

function validateOptions(o) {
  if (typeof o.enabled !== 'boolean') throw new TypeError('enabled must be boolean');
  const intIn = (name, min, max) => {
    if (!Number.isInteger(o[name]) || o[name] < min || o[name] > max) {
      throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
    }
  };
  intIn('maxPeers', 1, 65536);
  intIn('maxTicketsPerPeer', 1, 1024);
  intIn('maxTicketsGlobal', 1, 1048576);
  intIn('ticketTtlMs', 1, 86400000);
  intIn('maxEpochAdvance', 0, 1024);
  // maxTicketsGlobal may legitimately be tighter than
  // maxPeers * maxTicketsPerPeer; whichever bound hits first denies.
}

function checkPeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 || peerId.length > 128) {
    throw new TypeError('peerId must be a string of 1..128 chars');
  }
}
function checkTicketId(ticketId) {
  if (typeof ticketId !== 'string' || ticketId.length < 16 || ticketId.length > 128) {
    throw new TypeError('ticketId must be a string of 16..128 chars');
  }
}
function checkEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new TypeError('epoch must be a non-negative safe integer');
  }
}
function checkNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochSessionTicketGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    this._o = { ...DEFAULTS, ...options };
    validateOptions(this._o);
    // ticketId -> { peerId, epoch, issuedAtMs }
    this._tickets = new Map();
    // peerId -> Set(ticketId)
    this._byPeer = new Map();
    this._lastNowMs = null;
    this._counts = {
      issued: 0, consumed: 0, denied: 0, duplicate: 0,
      unknown: 0, peerMismatch: 0, epochMismatch: 0,
      expired: 0, revoked: 0,
    };
  }

  _advanceClock(nowMs) {
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
    this._lastNowMs = nowMs;
  }

  _isExpired(t, nowMs) {
    return nowMs >= t.issuedAtMs + this._o.ticketTtlMs;
  }

  _drop(ticketId) {
    const t = this._tickets.get(ticketId);
    if (!t) return false;
    this._tickets.delete(ticketId);
    const set = this._byPeer.get(t.peerId);
    if (set) {
      set.delete(ticketId);
      if (set.size === 0) this._byPeer.delete(t.peerId);
    }
    return true;
  }

  _sweepExpired(nowMs) {
    let n = 0;
    for (const [ticketId, t] of this._tickets) {
      if (this._isExpired(t, nowMs)) {
        this._drop(ticketId);
        n++;
      }
    }
    this._counts.expired += n;
    return n;
  }

  issue(peerId, ticketId, epoch, nowMs) {
    checkPeerId(peerId);
    checkTicketId(ticketId);
    checkEpoch(epoch);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    this._sweepExpired(nowMs);
    if (this._tickets.has(ticketId)) {
      this._counts.duplicate++;
      this._counts.denied++;
      return { status: 'duplicate' };
    }
    const set = this._byPeer.get(peerId);
    if (!set && this._byPeer.size >= this._o.maxPeers) {
      this._counts.denied++;
      return { status: 'table-full' };
    }
    if (set && set.size >= this._o.maxTicketsPerPeer) {
      this._counts.denied++;
      return { status: 'peer-ticket-limit' };
    }
    if (this._tickets.size >= this._o.maxTicketsGlobal) {
      this._counts.denied++;
      return { status: 'global-ticket-limit' };
    }
    this._tickets.set(ticketId, { peerId, epoch, issuedAtMs: nowMs });
    if (set) set.add(ticketId);
    else this._byPeer.set(peerId, new Set([ticketId]));
    this._counts.issued++;
    return { status: 'issued', expiresAtMs: nowMs + this._o.ticketTtlMs };
  }

  consume(peerId, ticketId, epoch, nowMs) {
    checkPeerId(peerId);
    checkTicketId(ticketId);
    checkEpoch(epoch);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    const t = this._tickets.get(ticketId);
    if (!t) {
      this._counts.unknown++;
      this._counts.denied++;
      return { status: 'unknown' };
    }
    if (this._isExpired(t, nowMs)) {
      this._drop(ticketId);
      this._counts.expired++;
      this._counts.denied++;
      return { status: 'expired' };
    }
    if (t.peerId !== peerId) {
      this._counts.peerMismatch++;
      this._counts.denied++;
      return { status: 'peer-mismatch' };
    }
    if (epoch < t.epoch || epoch > t.epoch + this._o.maxEpochAdvance) {
      this._counts.epochMismatch++;
      this._counts.denied++;
      return { status: 'epoch-mismatch' };
    }
    this._drop(ticketId);
    this._counts.consumed++;
    return { status: 'consumed', issuedEpoch: t.epoch };
  }

  revokeTicket(peerId, ticketId) {
    checkPeerId(peerId);
    checkTicketId(ticketId);
    if (!this._o.enabled) throw new Error('revokeTicket while disabled');
    const t = this._tickets.get(ticketId);
    if (!t || t.peerId !== peerId) return false;
    this._drop(ticketId);
    this._counts.revoked++;
    return true;
  }

  revokePeer(peerId) {
    checkPeerId(peerId);
    if (!this._o.enabled) throw new Error('revokePeer while disabled');
    const set = this._byPeer.get(peerId);
    if (!set) return 0;
    const ids = [...set];
    for (const id of ids) this._drop(id);
    this._counts.revoked += ids.length;
    return ids.length;
  }

  prune(nowMs) {
    checkNow(nowMs);
    if (!this._o.enabled) throw new Error('prune while disabled');
    this._advanceClock(nowMs);
    return this._sweepExpired(nowMs);
  }

  snapshot() {
    return {
      enabled: this._o.enabled,
      peers: this._byPeer.size,
      tickets: this._tickets.size,
      ...this._counts,
    };
  }
}

export { EpochSessionTicketGuard };
