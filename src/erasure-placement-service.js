import { createHash } from 'node:crypto';
import { erasureEncode, erasureDecode, ERASURE_DEFAULTS } from './erasure-coding.js';
import { planReplicas } from './replica-scheduler.js';
import { KeyedMutationQueue } from './keyed-mutation-queue.js';

const SHA256 = /^[a-f0-9]{64}$/;
const MAX_ENVELOPE_BYTES = 4 * 1024 * 1024; // same bound as ReplicationCoordinator chunks
const PROBE_CONCURRENCY = 8; // max shard fetches in flight during recover/repair
const digest = data => createHash('sha256').update(data).digest('hex');

/**
 * Places erasure shards (default k=10/n=20) one per node and per failure
 * domain, records the set in the replica catalog, and repairs lost/corrupt
 * shards by reconstruction: fetch >= k surviving shards, decode, re-encode
 * (deterministic, so a repaired shard's digest must equal the catalog's),
 * and store each missing index on a fresh node in an unused failure domain.
 *
 * Transport is injected: storeShard({nodeId, failureDomain, chunkId, index,
 * data, digest}) -> optional {blobId}, and fetchShard(nodeId, {chunkId,
 * index, digest, blobId}) -> Buffer. src/erasure-wire.js is the live-peer
 * transport (shards as opaque blobs over STORE_CHUNK/GET_CHUNK).
 * A stored catalog record is a claim, not proof of continued availability;
 * repair discovers loss by fetching and digest-checking every catalog shard.
 * Callers pass ciphertext envelopes, never plaintext (any k shards decode).
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate (exact
 * true, fail-closed; docs/erasure-placement-authorizer.md). Not-admitted
 * peers consume no failure-domain slot and are never stored to or fetched
 * from; revocation is re-checked at store dispatch and on shard receipt,
 * and a revoked holder's shard counts missing so repair replaces it.
 * Optional revokedNodeIds/revokePeer tombstones (docs/replica-services-tombstones.md)
 * win over authorizePeer; default off.
 */
export class ErasurePlacementService {
  constructor(options = {}) {
    const known = ['catalog', 'storeShard', 'fetchShard', 'now', 'authorizePeer', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown erasure placement option');
    const { catalog, storeShard, fetchShard, now = () => Date.now(), authorizePeer = null, revokedNodeIds = null } = options;
    if (!catalog || typeof catalog.recordErasureSet !== 'function' || typeof catalog.getErasureSet !== 'function' ||
      typeof storeShard !== 'function' || typeof fetchShard !== 'function' || typeof now !== 'function' ||
      (authorizePeer !== null && typeof authorizePeer !== 'function')) {
      throw new TypeError('Invalid erasure placement configuration');
    }
    this.catalog = catalog; this.storeShard = storeShard; this.fetchShard = fetchShard; this.now = now; this.authorizePeer = authorizePeer;
    if (revokedNodeIds !== null) {
      const ids = revokedNodeIds instanceof Set ? [...revokedNodeIds] : revokedNodeIds;
      if (!Array.isArray(ids) || ids.length > 4096 || ids.some(id => !SHA256.test(id ?? ''))) {
        throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 SHA-256 node IDs');
      }
    }
    this.revokedNodeIds = revokedNodeIds instanceof Set ? revokedNodeIds
      : revokedNodeIds === null ? new Set() : new Set(revokedNodeIds);
    // place/repair for one chunk serialize (see docs/erasure-mutation-serialization.md):
    // concurrent repairs would double-store missing shards and the last
    // catalog write could regress a fuller set. recover() stays unserialized.
    this.mutations = new KeyedMutationQueue(8);
  }

  /** Tombstone a peer now (docs/replica-services-tombstones.md): wins over authorizePeer at every re-check. */
  revokePeer(nodeId) {
    if (!SHA256.test(nodeId ?? '')) throw new TypeError('Invalid nodeId');
    if (!this.revokedNodeIds.has(nodeId) && this.revokedNodeIds.size >= 4096) throw new Error('revokedNodeIds capacity reached');
    const already = this.revokedNodeIds.has(nodeId);
    this.revokedNodeIds.add(nodeId);
    return !already;
  }

  #admitted(nodeId) {
    if (this.revokedNodeIds.has(nodeId)) return false;
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }

  /** Encode an envelope and place all n shards in distinct failure domains. */
  async place(args = {}) {
    if (Buffer.isBuffer(args?.envelope)) {
      const chunkId = digest(args.envelope);
      const queued = this.mutations.run(chunkId, () => this.#withChunkLease(chunkId,
        () => this.#place(args),
        () => Object.freeze({ ok: false, chunkId, k: args.k ?? ERASURE_DEFAULTS.k,
          n: args.n ?? ERASURE_DEFAULTS.n, placed: 0, reason: 'chunk-lease-busy' })));
      if (!queued) {
        return Object.freeze({ ok: false, chunkId, k: args.k ?? ERASURE_DEFAULTS.k,
          n: args.n ?? ERASURE_DEFAULTS.n, placed: 0, reason: 'mutation-queue-full' });
      }
      return queued;
    }
    return this.#place(args);
  }

  // Cross-process lease when the catalog provides one (ReplicaCatalog):
  // serializes place/repair across coordinators sharing a catalog root, so
  // a concurrent heal in another process cannot double-store shards or
  // regress the catalog set. Busy lease = fail closed, nothing stored.
  // Fake catalogs without acquireChunkLease keep in-process-only behavior.
  async #withChunkLease(chunkId, operation, busyResult) {
    if (typeof this.catalog.acquireChunkLease !== 'function') return operation();
    const release = await this.catalog.acquireChunkLease(chunkId);
    if (!release) return busyResult();
    try { return await operation(); } finally { await release(); }
  }

  async #place(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !['envelope', 'peers', 'k', 'n', 'excludedNodeIds'].includes(k))) throw new TypeError('Unknown erasure placement field');
    const { envelope, peers, k = ERASURE_DEFAULTS.k, n = ERASURE_DEFAULTS.n, excludedNodeIds = [] } = args;
    if (!Buffer.isBuffer(envelope) || envelope.length < 33 || envelope.length > MAX_ENVELOPE_BYTES) throw new RangeError('Invalid encrypted chunk envelope');
    if (!Array.isArray(peers) || peers.length > 10_000 || !Array.isArray(excludedNodeIds)) throw new TypeError('Invalid erasure placement request');
    const chunkId = digest(envelope);
    const encoded = erasureEncode(envelope, { k, n });
    const plan = this.#plan({ chunkId, peers, count: Math.max(n, peers.length), shardBytes: encoded.shardBytes, excludedNodeIds });
    // Fail closed before storing anything: a partial set spread over too few
    // domains would silently weaken the n-k loss tolerance the caller asked for.
    if (plan.placements.length < n) {
      return Object.freeze({ ok: false, chunkId, k, n, placed: 0, reason: 'insufficient-failure-domains',
        availableDomains: plan.placements.length, missingShards: n - plan.placements.length });
    }
    const { records, failures } = await this.#storeAll(chunkId, encoded.shards, plan.placements);
    const catalogRecord = await this.catalog.recordErasureSet({
      chunkId, bytes: envelope.length, k, n, shardBytes: encoded.shardBytes, shards: records });
    return Object.freeze({ ok: records.length === n, chunkId, k, n, shardBytes: encoded.shardBytes,
      placed: records.length, failures: Object.freeze(failures),
      failureDomains: Object.freeze(records.map(r => r.failureDomain)), catalogRecord });
  }

  /** Reconstruct the envelope from any k catalog shards that still fetch valid. */
  async recover(chunkId) {
    const set = await this.#set(chunkId);
    if (!set) return Object.freeze({ ok: false, chunkId, reason: 'chunk-not-in-catalog' });
    const { live, missing } = await this.#probe(set);
    if (live.length < set.k) {
      return Object.freeze({ ok: false, chunkId, reason: 'insufficient-valid-shards',
        validShards: live.length, neededShards: set.k, missingIndexes: Object.freeze(missing) });
    }
    const envelope = erasureDecode(live, meta(set));
    if (digest(envelope) !== chunkId) return Object.freeze({ ok: false, chunkId, reason: 'reconstruction-digest-mismatch' });
    return Object.freeze({ ok: true, chunkId, envelope, validShards: live.length, missingIndexes: Object.freeze(missing) });
  }

  /**
   * Repair every missing/corrupt shard index by reconstruction onto fresh
   * nodes in failure domains unused by the surviving shards. Needs >= k
   * valid survivors; below that it fails closed and stores nothing.
   */
  async repair(args = {}) {
    if (args && typeof args === 'object' && !Array.isArray(args) && SHA256.test(args.chunkId ?? '')) {
      const queued = this.mutations.run(args.chunkId, () => this.#withChunkLease(args.chunkId,
        () => this.#repair(args),
        () => Object.freeze({ ok: false, chunkId: args.chunkId, repaired: 0, reason: 'chunk-lease-busy' })));
      if (!queued) {
        return Object.freeze({ ok: false, chunkId: args.chunkId, repaired: 0, reason: 'mutation-queue-full' });
      }
      return queued;
    }
    return this.#repair(args);
  }

  async #repair(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !['chunkId', 'peers'].includes(k))) throw new TypeError('Unknown erasure repair field');
    const { chunkId, peers } = args;
    if (!SHA256.test(chunkId ?? '') || !Array.isArray(peers) || peers.length > 10_000) throw new TypeError('Invalid erasure repair request');
    const set = await this.#set(chunkId);
    if (!set) return Object.freeze({ ok: false, chunkId, repaired: 0, reason: 'chunk-not-in-catalog' });
    const { live, liveRecords, missing } = await this.#probe(set);
    if (missing.length === 0) {
      return Object.freeze({ ok: true, chunkId, repaired: 0, validShards: live.length, reason: 'erasure-set-complete' });
    }
    if (live.length < set.k) {
      return Object.freeze({ ok: false, chunkId, repaired: 0, reason: 'insufficient-valid-shards',
        validShards: live.length, neededShards: set.k, missingIndexes: Object.freeze(missing) });
    }
    const envelope = erasureDecode(live, meta(set));
    if (digest(envelope) !== chunkId) return Object.freeze({ ok: false, chunkId, repaired: 0, reason: 'reconstruction-digest-mismatch' });
    const encoded = erasureEncode(envelope, { k: set.k, n: set.n });
    const usedDomains = new Set(liveRecords.map(r => r.failureDomain));
    const candidates = peers.filter(peer => peer && !usedDomains.has(peer.failureDomain ?? peer.nodeId));
    // Previous holders of missing shards rank last: they lost or corrupted
    // the shard, so fresh nodes/domains are preferred, reuse is a fallback.
    const previousHolders = new Set(set.shards.filter(r => missing.includes(r.index)).map(r => r.nodeId));
    const fresh = candidates.filter(peer => !previousHolders.has(peer.nodeId));
    const holders = candidates.filter(peer => previousHolders.has(peer.nodeId));
    const planFor = pool => this.#plan({ chunkId, peers: pool, count: Math.max(missing.length, pool.length),
      shardBytes: set.shardBytes, excludedNodeIds: liveRecords.map(r => r.nodeId) }).placements;
    const freshPlacements = planFor(fresh);
    const placements = [...freshPlacements, ...planFor(holders)
      .filter(p => !freshPlacements.some(f => f.failureDomain === p.failureDomain))];
    const plan = { placements };
    const targets = missing.slice(0, placements.length);
    const shards = targets.map(index => encoded.shards[index]);
    // A rebuilt shard must be byte-identical to the one the catalog recorded.
    for (const shard of shards) {
      const recorded = set.shards.find(r => r.index === shard.index);
      if (recorded && recorded.digest !== shard.digest) {
        return Object.freeze({ ok: false, chunkId, repaired: 0, reason: 'rebuilt-shard-digest-mismatch', index: shard.index });
      }
    }
    const { records, failures } = await this.#storeAll(chunkId, shards, plan.placements);
    const merged = [...liveRecords, ...records];
    const catalogRecord = await this.catalog.recordErasureSet({
      chunkId, bytes: set.bytes, k: set.k, n: set.n, shardBytes: set.shardBytes, shards: merged });
    const stillMissing = missing.filter(index => !records.some(r => r.index === index));
    return Object.freeze({ ok: stillMissing.length === 0, chunkId, repaired: records.length,
      validShards: live.length, missingIndexes: Object.freeze(stillMissing),
      failures: Object.freeze(failures), catalogRecord });
  }

  async #set(chunkId) {
    if (!SHA256.test(chunkId ?? '')) throw new TypeError('Invalid chunk id');
    return this.catalog.getErasureSet(chunkId);
  }

  // Fetch and digest-check every catalog shard; corrupt/unreachable = missing.
  // Bounded concurrency: dead holders each burn a fetch timeout, so a serial
  // probe makes recover/repair latency O(n x timeout) exactly when the set is
  // degraded; unbounded fan-out would let one repair storm every holder.
  // Results are reassembled in catalog order, semantics unchanged.
  async #probe(set) {
    const results = new Array(set.shards.length).fill(null);
    let next = 0;
    const worker = async () => {
      while (next < set.shards.length) {
        const slot = next++;
        const record = set.shards[slot];
        let data = null;
        // Not-admitted/revoked holder: never asked, shard counts missing.
        if (this.#admitted(record.nodeId)) {
          try { data = await this.fetchShard(record.nodeId, { chunkId: set.chunkId, index: record.index, digest: record.digest, blobId: record.blobId }); }
          catch { data = null; }
        }
        // Revoked mid-fetch: never counted as a live survivor.
        if (this.#admitted(record.nodeId) && Buffer.isBuffer(data) && data.length === set.shardBytes && digest(data) === record.digest) {
          results[slot] = { record, shard: { index: record.index, data, digest: record.digest } };
        }
      }
    };
    await Promise.all(Array.from(
      { length: Math.min(PROBE_CONCURRENCY, set.shards.length) }, worker));
    const live = [], liveRecords = [], present = new Set();
    for (const result of results) {
      if (!result) continue;
      live.push(result.shard); liveRecords.push(result.record);
      present.add(result.record.index);
    }
    const missing = Array.from({ length: set.n }, (_, i) => i).filter(i => !present.has(i));
    return { live, liveRecords, missing };
  }

  #plan({ chunkId, peers, count, shardBytes, excludedNodeIds }) {
    const byId = new Map();
    for (const peer of peers) {
      if (!peer || !SHA256.test(peer.nodeId ?? '') || byId.has(peer.nodeId) || !this.#admitted(peer.nodeId)) continue;
      byId.set(peer.nodeId, peer);
    }
    const nodes = [...byId.values()]
      .filter(peer => Number.isFinite(peer.availableBytes) && peer.availableBytes >= shardBytes)
      .map(peer => ({
        id: peer.nodeId, online: peer.online !== false, acceptingStorage: peer.acceptingStorage !== false,
        quarantined: peer.quarantined === true, integrityStatus: peer.integrityStatus,
        availableBytes: peer.availableBytes,
        resourceBudget: { enabled: peer.resourceBudget?.enabled === true },
        failureDomain: typeof peer.failureDomain === 'string' && peer.failureDomain ? peer.failureDomain : peer.nodeId
      }));
    return planReplicas({ chunkId, nodes, replicaCount: count, excludedNodeIds });
  }

  // Store shards over ranked placements (distinct failure domains). Failed
  // shards retry on further placements in later passes, so one rejecting
  // target cannot burn the whole pool before other shards get a first try.
  async #storeAll(chunkId, shards, placements) {
    const records = [], failures = [];
    let pending = [...shards], next = 0;
    while (pending.length && next < placements.length) {
      const retry = [];
      for (const shard of pending) {
        if (next >= placements.length) { retry.push(shard); continue; }
        const { nodeId, failureDomain } = placements[next++];
        // Revoked since planning: never sent a shard, retry admitted.
        if (!this.#admitted(nodeId)) {
          failures.push({ index: shard.index, nodeId, reason: 'not-admitted' });
          retry.push(shard); continue;
        }
        try {
          const stored = await this.storeShard({ nodeId, failureDomain, chunkId, index: shard.index, data: shard.data, digest: shard.digest });
          records.push({ index: shard.index, nodeId, failureDomain, digest: shard.digest,
            storedBytes: shard.data.length, storedAt: this.#timestamp(),
            // Wire transports return the content address of the stored shard
            // blob; injected transports may omit it (record stays legacy).
            ...(typeof stored?.blobId === 'string' ? { blobId: stored.blobId } : {}) });
        } catch {
          failures.push({ index: shard.index, nodeId, reason: 'store-failed' });
          retry.push(shard);
        }
      }
      pending = retry;
    }
    for (const shard of pending) failures.push({ index: shard.index, nodeId: null, reason: 'no-placement-available' });
    records.sort((a, b) => a.index - b.index);
    return { records, failures };
  }

  #timestamp() {
    const timestamp = this.now();
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new TypeError('Invalid timestamp');
    return timestamp;
  }
}

const meta = set => ({ k: set.k, n: set.n, originalLength: set.bytes,
  shardBytes: set.shardBytes, originalDigest: set.originalDigest });
