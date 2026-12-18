
/**
 * EpochHopLimitGuard — opt-in, unwired, default off, no timers.
 *
 * Relay forwarding-loop / hop-budget guard for the epoch plane.
 * Queued guards bound volume, order, timing, trust, epoch
 * acceptance, datagram size and key usage, and the duplicate
 * suppressor remembers delivered (peer, seq) pairs — but nothing
 * bounds how many times one cell may be FORWARDED. A routing
 * loop (or a relay that re-originates a captured cell with a
 * fresh hop budget) turns one cell into unbounded relay work:
 * every lap spends egress/fair-share/cwnd budget at every relay
 * on the loop, and duplicate suppression at the final receiver
 * does not stop the amplification in between. This slice owns
 * only that decision: a per-cell hop budget that must strictly
 * decrease at every forward this node performs, a cap on the
 * budget a cell may start with, and a bounded memory of cells
 * already seen so a budget reset is recognised as a loop. It
 * routes nothing, parses no wire frames, authenticates nobody
 * and starts no timers.
 *
 * Semantics:
 * - Disabled (default) never withholds: admitOrigin() and
 *   admitForward() allow with reason 'disabled', echo the
 *   caller's hop value unchanged and hold no state, so default
 *   behavior and wire are unchanged. State calls
 *   (noteDelivered, forget, prune) throw while disabled, so no
 *   state accumulates behind the flag.
 * - Enabled: a cell is identified by (peerId, epoch, seq) —
 *   the same identity the sequence allocator makes unique and
 *   the duplicate suppressor keys on. hopsRemaining counts
 *   forwards still permitted INCLUDING the one being asked
 *   about: admitForward(..., 1, ...) admits the last forward
 *   and returns nextHopsRemaining 0 (the next node may deliver
 *   but must not forward); admitForward(..., 0, ...) denies
 *   'hop-budget-exhausted'.
 * - admitOrigin(peerId, epoch, seq, requestedHops, nowMs) is
 *   the local-origination check: requestedHops defaults to
 *   maxHops (default 8) and anything above maxHops denies
 *   'hop-limit-exceeds-max' unmutated (never silently clamped,
 *   so a misconfigured sender is visible). Originating a cell
 *   identity already tracked denies 'cell-already-tracked':
 *   seq reuse inside an epoch is the allocator's invariant to
 *   prevent, and this guard refuses to re-mint a fresh budget
 *   for a known cell.
 * - admitForward(peerId, epoch, seq, hopsRemaining, nowMs):
 *   hopsRemaining above maxHops denies
 *   'hop-limit-exceeds-max' (a peer cannot inject a cell with
 *   an inflated budget). Against a tracked cell, a
 *   hopsRemaining GREATER than the lowest value previously
 *   admitted for that cell denies 'hop-budget-reset' — the
 *   budget only ever decreases, so an increase is a loop lap
 *   with a refreshed budget or a replay. The same value again
 *   is a retransmit re-forward: admitted up to
 *   maxForwardsPerLevel (default 3) times per level, then
 *   denied 'forward-attempts-exceeded', so one cell cannot be
 *   fanned out repeatedly at one relay. A strictly smaller
 *   value is the normal next lap and resets the attempt count.
 *   A first sighting at any value 1..maxHops admits (this node
 *   need not be the origin) and starts tracking.
 * - noteDelivered(peerId, epoch, seq, hopsRemaining, nowMs)
 *   records terminal delivery (hopsRemaining may be 0) and
 *   tombstones the cell: any later admitForward for it denies
 *   'already-delivered', and a delivery claim with a budget
 *   higher than previously admitted denies
 *   'hop-budget-reset' unmutated. Delivering an untracked cell
 *   is allowed and tracked, so a later forward of the same
 *   identity is still refused.
 * - Memory is bounded and fail-closed: at most maxTracked
 *   cells (default 4096), never evicted to make room (evicting
 *   would forget a loop). Entries expire lazily after
 *   entryTtlMs (default 60 s) from last admission; expiry is
 *   the only way a slot frees besides forget(). A new cell
 *   arriving at a full table (after lazy expiry) denies
 *   'tracking-full' unmutated. forget(peerId, epoch, seq) is
 *   the explicit, counted discard (e.g. session teardown);
 *   prune(nowMs) expires stale entries and returns the count.
 * - Clock: nowMs must be finite and non-decreasing across
 *   calls; a regression throws mutating nothing (time never
 *   rewinds an entry back inside its TTL). Invalid inputs
 *   throw mutating nothing. Denials mutate nothing except
 *   their own counter.
 * - snapshot() counts only — no peer IDs, epochs or seqs.
 *
 * Caller contract: ask admitOrigin before first sending a
 * locally originated cell and stamp exactly the returned
 * hopsRemaining; at a relay, ask admitForward with the budget
 * the cell arrived with and forward only on allowed, stamping
 * exactly nextHopsRemaining; noteDelivered at terminal
 * delivery. The budget must travel inside authenticated cell
 * metadata for the reset detection to mean anything against a
 * malicious relay — unauthenticated, this guard still bounds
 * honest loops and local fan-out, which is the claim here.
 * Pairs with the duplicate suppressor (receiver replay), the
 * sequence allocator (seq uniqueness) and relay health aging
 * (which relays are worth using) at wiring time.
 */

const DEFAULTS = {
  enabled: false,
  maxHops: 8,
  maxForwardsPerLevel: 3,
  maxTracked: 4096,
  entryTtlMs: 60000,
};
const MAX_PEER_ID_LENGTH = 128;
const UINT32_MAX = 4294967295;

function isUint32(v) {
  return Number.isInteger(v) && v >= 0 && v <= UINT32_MAX;
}

class EpochHopLimitGuard {
  constructor(options) {
    const opts = { ...DEFAULTS, ...(options || {}) };
    if (typeof opts.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    for (const key of ['maxHops', 'maxForwardsPerLevel', 'maxTracked']) {
      if (!Number.isInteger(opts[key]) || opts[key] < 1) {
        throw new RangeError(`${key} must be a positive integer`);
      }
    }
    if (opts.maxHops > 255) {
      throw new RangeError('maxHops must be <= 255');
    }
    if (!Number.isFinite(opts.entryTtlMs) || opts.entryTtlMs <= 0) {
      throw new RangeError('entryTtlMs must be a positive finite number');
    }
    this.enabled = opts.enabled;
    this.maxHops = opts.maxHops;
    this.maxForwardsPerLevel = opts.maxForwardsPerLevel;
    this.maxTracked = opts.maxTracked;
    this.entryTtlMs = opts.entryTtlMs;
    this._cells = new Map(); // key -> {lowest, attempts, delivered, lastMs}
    this._lastNowMs = null;
    this._stats = {
      originated: 0, forwarded: 0, delivered: 0, forgotten: 0,
      expired: 0, deniedExhausted: 0, deniedExceedsMax: 0,
      deniedReset: 0, deniedAttempts: 0, deniedDelivered: 0,
      deniedTracked: 0, deniedFull: 0,
    };
  }

  _validateCell(peerId, epoch, seq) {
    if (typeof peerId !== 'string' || peerId.length === 0 ||
        peerId.length > MAX_PEER_ID_LENGTH) {
      throw new TypeError('peerId must be a non-empty string <= 128 chars');
    }
    if (!isUint32(epoch)) throw new RangeError('epoch must be uint32');
    if (!isUint32(seq)) throw new RangeError('seq must be uint32');
    return `${peerId}\u0000${epoch}\u0000${seq}`;
  }

  _validateHops(hops, allowZero) {
    const min = allowZero ? 0 : 1;
    if (!Number.isInteger(hops) || hops < min || hops > 255) {
      throw new RangeError(`hops must be an integer ${min}..255`);
    }
  }

  // Validates and advances the monotonic clock; throws unmutated
  // on regression. Returns nothing.
  _tick(nowMs) {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      throw new RangeError('nowMs must be a finite number >= 0');
    }
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
    this._lastNowMs = nowMs;
  }

  _expire(nowMs) {
    let removed = 0;
    for (const [key, entry] of this._cells) {
      if (nowMs - entry.lastMs >= this.entryTtlMs) {
        this._cells.delete(key);
        removed += 1;
      }
    }
    this._stats.expired += removed;
    return removed;
  }

  _deny(counter, reason, hopsRemaining) {
    this._stats[counter] += 1;
    return { allowed: false, reason, hopsRemaining, nextHopsRemaining: null };
  }

  admitOrigin(peerId, epoch, seq, requestedHops, nowMs) {
    if (!this.enabled) {
      const hops = requestedHops === undefined ? null : requestedHops;
      return { allowed: true, reason: 'disabled',
        hopsRemaining: hops, nextHopsRemaining: hops };
    }
    const key = this._validateCell(peerId, epoch, seq);
    const hops = requestedHops === undefined ? this.maxHops : requestedHops;
    this._validateHops(hops, false);
    this._tick(nowMs);
    this._expire(nowMs);
    if (hops > this.maxHops) {
      return this._deny('deniedExceedsMax', 'hop-limit-exceeds-max', hops);
    }
    if (this._cells.has(key)) {
      return this._deny('deniedTracked', 'cell-already-tracked', hops);
    }
    if (this._cells.size >= this.maxTracked) {
      return this._deny('deniedFull', 'tracking-full', hops);
    }
    this._cells.set(key, { lowest: hops, attempts: 0,
      delivered: false, lastMs: nowMs });
    this._stats.originated += 1;
    return { allowed: true, reason: 'originated',
      hopsRemaining: hops, nextHopsRemaining: hops };
  }

  admitForward(peerId, epoch, seq, hopsRemaining, nowMs) {
    if (!this.enabled) {
      return { allowed: true, reason: 'disabled',
        hopsRemaining, nextHopsRemaining: hopsRemaining };
    }
    const key = this._validateCell(peerId, epoch, seq);
    this._validateHops(hopsRemaining, true);
    this._tick(nowMs);
    this._expire(nowMs);
    if (hopsRemaining > this.maxHops) {
      return this._deny('deniedExceedsMax', 'hop-limit-exceeds-max',
        hopsRemaining);
    }
    const entry = this._cells.get(key);
    if (entry && entry.delivered) {
      return this._deny('deniedDelivered', 'already-delivered',
        hopsRemaining);
    }
    if (hopsRemaining === 0) {
      // Record/refresh the tombstone so a later lap of the same
      // cell with a refreshed budget is caught as a reset, even
      // if this node never forwarded it.
      if (entry) {
        entry.lowest = Math.min(entry.lowest, 0);
        entry.lastMs = nowMs;
      } else if (this._cells.size < this.maxTracked) {
        this._cells.set(key, { lowest: 0, attempts: 0,
          delivered: false, lastMs: nowMs });
      }
      return this._deny('deniedExhausted', 'hop-budget-exhausted', 0);
    }
    if (!entry) {
      if (this._cells.size >= this.maxTracked) {
        return this._deny('deniedFull', 'tracking-full', hopsRemaining);
      }
      this._cells.set(key, { lowest: hopsRemaining, attempts: 1,
        delivered: false, lastMs: nowMs });
    } else if (hopsRemaining > entry.lowest) {
      return this._deny('deniedReset', 'hop-budget-reset', hopsRemaining);
    } else if (hopsRemaining === entry.lowest) {
      if (entry.attempts >= this.maxForwardsPerLevel) {
        return this._deny('deniedAttempts', 'forward-attempts-exceeded',
          hopsRemaining);
      }
      entry.attempts += 1;
      entry.lastMs = nowMs;
    } else {
      entry.lowest = hopsRemaining;
      entry.attempts = 1;
      entry.lastMs = nowMs;
    }
    this._stats.forwarded += 1;
    return { allowed: true, reason: 'forwarded', hopsRemaining,
      nextHopsRemaining: hopsRemaining - 1 };
  }

  noteDelivered(peerId, epoch, seq, hopsRemaining, nowMs) {
    if (!this.enabled) throw new Error('disabled');
    const key = this._validateCell(peerId, epoch, seq);
    this._validateHops(hopsRemaining, true);
    this._tick(nowMs);
    this._expire(nowMs);
    if (hopsRemaining > this.maxHops) {
      return this._deny('deniedExceedsMax', 'hop-limit-exceeds-max',
        hopsRemaining);
    }
    const entry = this._cells.get(key);
    if (entry && entry.delivered) {
      return this._deny('deniedDelivered', 'already-delivered',
        hopsRemaining);
    }
    if (entry && hopsRemaining > entry.lowest) {
      return this._deny('deniedReset', 'hop-budget-reset', hopsRemaining);
    }
    if (!entry) {
      if (this._cells.size >= this.maxTracked) {
        return this._deny('deniedFull', 'tracking-full', hopsRemaining);
      }
      this._cells.set(key, { lowest: hopsRemaining, attempts: 0,
        delivered: true, lastMs: nowMs });
    } else {
      entry.lowest = Math.min(entry.lowest, hopsRemaining);
      entry.delivered = true;
      entry.lastMs = nowMs;
    }
    this._stats.delivered += 1;
    return { allowed: true, reason: 'delivered', hopsRemaining,
      nextHopsRemaining: null };
  }

  forget(peerId, epoch, seq) {
    if (!this.enabled) throw new Error('disabled');
    const key = this._validateCell(peerId, epoch, seq);
    const existed = this._cells.delete(key);
    if (existed) this._stats.forgotten += 1;
    return { forgotten: existed };
  }

  prune(nowMs) {
    if (!this.enabled) throw new Error('disabled');
    this._tick(nowMs);
    return { expired: this._expire(nowMs), tracked: this._cells.size };
  }

  snapshot() {
    let deliveredCells = 0;
    for (const entry of this._cells.values()) {
      if (entry.delivered) deliveredCells += 1;
    }
    return {
      enabled: this.enabled,
      tracked: this._cells.size,
      deliveredCells,
      maxHops: this.maxHops,
      maxTracked: this.maxTracked,
      ...this._stats,
    };
  }
}

export { EpochHopLimitGuard };
