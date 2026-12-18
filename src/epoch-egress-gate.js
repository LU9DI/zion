// Egress admission for epoch cells (opt-in, fail-closed, unwired;
// docs/epoch-egress-gate.md). Composition gap after #233 and the
// queued epoch slices: every inbound epoch plane is window-bounded
// (EPOCH_CELL 8192 cells/60 s per peer in epoch-cell-wire.js, plus
// queued aggregate/fair-share/circuit-breaker layers), but outbound
// is not bounded at all. EpochCellWire.sendCells() accepts an
// unbounded batch, base64-encodes all of it, retains data cells and
// writes every frame; with the queued multi-peer registries that is
// 32 peers x unbounded 4096 B cells driven by local callers, and
// retransmissions triggered by peer NACKs compete with new data and
// cover for the same uplink. A local bug or a retransmit storm can
// saturate egress, destroy the shaping cadence the cells exist for,
// and starve the very retransmissions that close tail loss. The
// generic AdaptiveTransferScheduler does not cover this: it queues
// bytes submitted through it (epoch sends go straight to
// transport.send), has no per-peer or per-class accounting, and
// queueing delay is the wrong tool for burst-cadence cells.
//
// This gate is the missing sender-side admission layer a composer
// calls immediately before sendCells():
//
// - tryAcquire(peerNodeId, cells, kind) admits a whole batch
//   atomically or not at all (kind: 'data' | 'retransmit' |
//   'cover'), so a rejected batch sends nothing and consumes
//   nothing; the caller splits the batch or waits retryAfterMs.
//   Batches are capped (default 64 cells, mirroring the NACK cap),
//   so one call cannot encode/write an unbounded array either.
// - Per-peer window cap (default 8192 cells/60 s, mirroring the
//   inbound EPOCH_CELL budget) and an aggregate window cap across
//   all peers (default 32768 cells/60 s, ~128 MiB/min). Neither
//   has an off value.
// - Retransmit reserve: 'data' and 'cover' may only spend up to
//   aggregate - retransmitReserveCells (default reserve 4096);
//   only 'retransmit' may spend the reserve, so new-data/cover
//   floods cannot crowd out tail-loss recovery. Cover additionally
//   has its own aggregate sub-cap (default 8192/60 s), so cover
//   generation gone wrong cannot crowd out data either.
// - No refunds: acquired cells stay spent even if the downstream
//   send then fails, because sendCells may already have written
//   earlier cells of the batch; refunding would allow double-spend
//   of the window. Churn cannot refund either: unregister() keeps
//   the peer's spent count as a tombstone until the window rolls,
//   and re-registering in the same window inherits it.
//
// Attribution safety: local-only entry points, called with the
// transport-authenticated (genesis-bound) peer id, exactly as the
// queued registries require; there is no wire parser, so a remote
// peer cannot create state -- tryAcquire for an unknown or
// unregistered peer rejects and records nothing. The table is
// bounded (maxTracked, active peers capped by maxPeers) and fails
// closed instead of evicting a live tombstone. A backwards clock
// never reopens a window or shortens retryAfterMs. snapshot()
// exposes counts only, no peer IDs.
//
// This is not the queued fair-share gate (inbound aggregate
// starvation), not the queued NACK registry (inbound-triggered
// retransmit budget; this gate additionally bounds the sender's
// total egress across data/cover/retransmit and all peers), and
// not a pacer/scheduler: it admits or rejects, never queues or
// delays. Disabled is not a passthrough: tryAcquire rejects and
// register/unregister throw, mirroring the epoch wires. No default
// or wire change; nothing is wired into bootstrap-join.
const HASH = /^[a-f0-9]{64}$/;
const KINDS = ['data', 'retransmit', 'cover'];
const KNOWN = ['enabled', 'maxPeers', 'maxTracked',
  'perPeerCellsPerWindow', 'aggregateCellsPerWindow',
  'retransmitReserveCells', 'coverCellsPerWindow', 'maxBatchCells',
  'windowMs', 'now'];

export class EpochEgressGate {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch egress-gate option');
    }
    const { enabled = false, maxPeers = 32, maxTracked = 1024,
      perPeerCellsPerWindow = 8192,
      aggregateCellsPerWindow = 32768,
      retransmitReserveCells = 4096, coverCellsPerWindow = 8192,
      maxBatchCells = 64, windowMs = 60000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch egress gate: enabled must be boolean');
    }
    const intIn = (v, lo, hi) =>
      Number.isInteger(v) && v >= lo && v <= hi;
    if (!intIn(maxPeers, 1, 1024) ||
        !intIn(maxTracked, 1, 65536) || maxTracked < maxPeers ||
        !intIn(perPeerCellsPerWindow, 1, 1048576) ||
        !intIn(aggregateCellsPerWindow, 1, 4194304) ||
        !intIn(retransmitReserveCells, 0, 4194304) ||
        retransmitReserveCells >= aggregateCellsPerWindow ||
        !intIn(coverCellsPerWindow, 1, 4194304) ||
        coverCellsPerWindow > aggregateCellsPerWindow ||
        !intIn(maxBatchCells, 1, 4096) ||
        // A maximal data batch must be admittable in an empty
        // window, or every such batch would reject forever.
        maxBatchCells > perPeerCellsPerWindow ||
        maxBatchCells >
          aggregateCellsPerWindow - retransmitReserveCells ||
        !intIn(windowMs, 1000, 3600000) ||
        typeof now !== 'function') {
      throw new TypeError(
        'epoch egress gate: invalid cap/budget/window/now');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxTracked = maxTracked;
    this.perPeerCellsPerWindow = perPeerCellsPerWindow;
    this.aggregateCellsPerWindow = aggregateCellsPerWindow;
    this.retransmitReserveCells = retransmitReserveCells;
    this.coverCellsPerWindow = coverCellsPerWindow;
    this.maxBatchCells = maxBatchCells;
    this.windowMs = windowMs;
    this.now = now;
    // peerNodeId -> {active, spent} ; inactive entries are spent
    // tombstones kept until the window rolls (churn no-refund).
    this.peers = new Map();
    this.windowStart = null;
    this.aggregateSpent = 0;
    this.coverSpent = 0;
    this.lastSeenAt = null;
    this.stats = { acceptedBatches: 0, acceptedCells: 0,
      dataCells: 0, retransmitCells: 0, coverCells: 0,
      rejectedDisabled: 0, rejectedUnknownPeer: 0,
      rejectedBatchTooLarge: 0, rejectedPerPeer: 0,
      rejectedCoverCap: 0, rejectedReserve: 0,
      rejectedAggregate: 0, rejectedInvalidClock: 0 };
  }

  #clock() {
    const at = this.now();
    if (!Number.isFinite(at)) return null;
    if (this.lastSeenAt === null || at > this.lastSeenAt) {
      this.lastSeenAt = at;
    }
    return this.lastSeenAt;
  }

  #assertPeer(peerNodeId) {
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
  }

  #assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(
        `epoch egress gate: disabled, refusing to ${action}`);
    }
  }

  /** Roll the window if due. Anchors to `at`, not
   * windowStart + k*windowMs, so a long idle gap does not leave
   * the gate permanently near a window boundary. Rolling zeroes
   * every spent count and prunes inactive tombstones. */
  #roll(at) {
    if (this.windowStart === null) {
      this.windowStart = at;
      return;
    }
    if (at - this.windowStart >= this.windowMs) {
      this.windowStart = at;
      this.aggregateSpent = 0;
      this.coverSpent = 0;
      for (const [id, entry] of this.peers) {
        if (entry.active) entry.spent = 0;
        else this.peers.delete(id);
      }
    }
  }

  #activeCount() {
    let active = 0;
    for (const entry of this.peers.values()) {
      if (entry.active) active++;
    }
    return active;
  }

  /** Register a peer for egress accounting. Local caller only,
   * with the authenticated peer id. Re-registering a peer that
   * unregistered earlier in the same window inherits its spent
   * count (churn cannot refund). Throws when disabled, on a
   * malformed or already-active id, or when the active-peer cap
   * or the bounded table is full -- all caller/config errors,
   * never peer input. */
  register(peerNodeId) {
    this.#assertEnabled('register');
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch egress gate: invalid clock');
    }
    this.#roll(at);
    const existing = this.peers.get(peerNodeId);
    if (existing?.active) {
      throw new Error('epoch egress gate: peer already registered');
    }
    if (this.#activeCount() >= this.maxPeers) {
      throw new Error('epoch egress gate: active peer cap reached');
    }
    if (!existing && this.peers.size >= this.maxTracked) {
      // Fail closed rather than evict a live spent tombstone,
      // which would hand its window budget back to a churn loop.
      throw new Error('epoch egress gate: tracked table full');
    }
    if (existing) existing.active = true;
    else this.peers.set(peerNodeId, { active: true, spent: 0 });
  }

  /** Unregister a peer. Its spent count stays as a tombstone
   * until the window rolls. Throws when disabled, on a malformed
   * id, or if the peer is not registered. */
  unregister(peerNodeId) {
    this.#assertEnabled('unregister');
    this.#assertPeer(peerNodeId);
    const entry = this.peers.get(peerNodeId);
    if (!entry?.active) {
      throw new Error('epoch egress gate: peer not registered');
    }
    entry.active = false;
  }

  /** Ask to send `cells` cells of `kind` to this peer. Atomic:
   * the whole batch is admitted and charged, or nothing is
   * charged and the caller must not send any of it. Acquired
   * cells are never refunded (a downstream send may partially
   * succeed). Never throws for ordinary rejection; throws only
   * on malformed input. */
  tryAcquire(peerNodeId, cells, kind = 'data') {
    this.#assertPeer(peerNodeId);
    if (!Number.isInteger(cells) || cells < 1) {
      throw new TypeError('cells must be a positive integer');
    }
    if (!KINDS.includes(kind)) {
      throw new TypeError(
        "kind must be 'data', 'retransmit' or 'cover'");
    }
    const reject = (reason, retryAfterMs, stat) => {
      this.stats[stat]++;
      return { accepted: false, reason, retryAfterMs };
    };
    if (!this.enabled) {
      return reject('disabled', null, 'rejectedDisabled');
    }
    const at = this.#clock();
    if (at === null) {
      return reject('invalid-clock', null, 'rejectedInvalidClock');
    }
    this.#roll(at);
    const entry = this.peers.get(peerNodeId);
    if (!entry?.active) {
      // Unknown peers create no state: a remote peer (or a caller
      // bug) cannot grow the table through tryAcquire.
      return reject('unknown-peer', null, 'rejectedUnknownPeer');
    }
    const retryAfterMs = this.windowStart + this.windowMs - at;
    if (cells > this.maxBatchCells) {
      return reject('batch-too-large', null,
        'rejectedBatchTooLarge');
    }
    if (entry.spent + cells > this.perPeerCellsPerWindow) {
      return reject('per-peer-budget', retryAfterMs,
        'rejectedPerPeer');
    }
    if (kind === 'cover' &&
        this.coverSpent + cells > this.coverCellsPerWindow) {
      return reject('cover-budget', retryAfterMs,
        'rejectedCoverCap');
    }
    const effectiveCap = kind === 'retransmit'
      ? this.aggregateCellsPerWindow
      : this.aggregateCellsPerWindow - this.retransmitReserveCells;
    if (this.aggregateSpent + cells > effectiveCap) {
      const inReserve = kind !== 'retransmit' &&
        this.aggregateSpent + cells <=
          this.aggregateCellsPerWindow;
      return inReserve
        ? reject('retransmit-reserve', retryAfterMs,
            'rejectedReserve')
        : reject('aggregate-budget', retryAfterMs,
            'rejectedAggregate');
    }
    entry.spent += cells;
    this.aggregateSpent += cells;
    if (kind === 'cover') this.coverSpent += cells;
    this.stats.acceptedBatches++;
    this.stats.acceptedCells += cells;
    this.stats[`${kind}Cells`] += cells;
    return { accepted: true, reason: null, retryAfterMs: null };
  }

  snapshot() {
    const at = this.#clock();
    if (at !== null && this.enabled) this.#roll(at);
    return {
      enabled: this.enabled,
      activePeers: this.#activeCount(),
      tracked: this.peers.size,
      aggregateSpentCells: this.aggregateSpent,
      aggregateCellsPerWindow: this.aggregateCellsPerWindow,
      retransmitReserveCells: this.retransmitReserveCells,
      coverSpentCells: this.coverSpent,
      coverCellsPerWindow: this.coverCellsPerWindow,
      perPeerCellsPerWindow: this.perPeerCellsPerWindow,
      maxBatchCells: this.maxBatchCells,
      ...this.stats,
    };
  }
}
