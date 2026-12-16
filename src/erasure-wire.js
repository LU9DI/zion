import { createHash } from 'node:crypto';
import { ErasurePlacementService } from './erasure-placement-service.js';
import { KeyedMutationQueue } from './keyed-mutation-queue.js';

const SHA256 = /^[a-f0-9]{64}$/;
// Shard blob: a deterministic opaque chunk so shards ride the existing
// STORE_CHUNK/GET_CHUNK wire (signed frames, store receipts, capacity and
// fair-use rejection, per-peer abuse guard, storage quota) unchanged.
// Layout: REAC1 | ZES1 | chunkId(32) | index u8 | k u8 | n u8 |
// shardBytes u32BE | shard data. The REAC1 prefix makes OpaqueReplicaStore
// accept it as an opaque envelope; the header names the parent chunk so a
// holder with a revocation registry can refuse revoked content without
// decoding anything. Header reveals chunkId/index/k/n to the holder (the
// holder already learns the blob hash and size); shard data is a slice of
// the ciphertext envelope, never plaintext.
export const SHARD_BLOB_OVERHEAD_BYTES = 48;
const MAGIC = Buffer.from('REAC1ZES1');

export function encodeShardBlob({ chunkId, index, k, n, data } = {}) {
  if (!SHA256.test(chunkId ?? '') || !Number.isSafeInteger(index) || index < 0 || index > 63 ||
      !Number.isSafeInteger(k) || k < 1 || k > 64 || !Number.isSafeInteger(n) || n <= k || n > 64 ||
      index >= n || !Buffer.isBuffer(data) || data.length < 1 || data.length > 64 * 1024 * 1024) {
    throw new TypeError('Invalid erasure shard blob fields');
  }
  const blob = Buffer.alloc(SHARD_BLOB_OVERHEAD_BYTES + data.length);
  MAGIC.copy(blob, 0);
  Buffer.from(chunkId, 'hex').copy(blob, 9);
  blob[41] = index; blob[42] = k; blob[43] = n;
  blob.writeUInt32BE(data.length, 44);
  data.copy(blob, SHARD_BLOB_OVERHEAD_BYTES);
  return blob;
}

/** Header-only parse; returns null for non-shard blobs. Never throws. */
export function parseShardBlobHeader(blob) {
  if (!Buffer.isBuffer(blob) || blob.length < SHARD_BLOB_OVERHEAD_BYTES + 1 ||
      !blob.subarray(0, MAGIC.length).equals(MAGIC)) return null;
  const shardBytes = blob.readUInt32BE(44);
  const index = blob[41], k = blob[42], n = blob[43];
  if (shardBytes < 1 || blob.length !== SHARD_BLOB_OVERHEAD_BYTES + shardBytes ||
      k < 1 || n <= k || n > 64 || index >= n) return null;
  return Object.freeze({ chunkId: blob.subarray(9, 41).toString('hex'), index, k, n, shardBytes });
}

export function decodeShardBlob(blob) {
  const header = parseShardBlobHeader(blob);
  if (!header) throw new Error('Invalid erasure shard blob');
  return Object.freeze({ ...header,
    data: Buffer.from(blob.subarray(SHARD_BLOB_OVERHEAD_BYTES)),
    blobId: createHash('sha256').update(blob).digest('hex') });
}

const revoked = (registry, chunkId) => !!registry &&
  (registry.isRevokedCid?.(chunkId) === true || registry.isRevokedHash?.(chunkId) === true);

/**
 * Wires ErasurePlacementService to live peers: each shard is stored through
 * ReplicationCoordinator.replicate(replicaCount=1) (signed receipt awaited,
 * fair-share reservation charged per shard blob, capacity/fair-use/revoked
 * rejection surfaced as a placement failure with fallback to other domains)
 * and fetched through PeerStorageService.fetchChunk, then header- and
 * digest-checked before placement counts it as valid.
 *
 * peersById: Map or function(nodeId) -> peer descriptor with a live socket
 * (same shape ReplicationCoordinator.replicate accepts). The coordinator
 * must not carry a catalog for shard blobs (the erasure set is the catalog
 * record; per-blob replication entries would pollute it) — pass a
 * coordinator without `catalog`, or accept those extra entries knowingly.
 * personalStoredBytes: number or function() reporting bytes already stored
 * for this owner elsewhere; committed shard bytes are added on top so the
 * fair-share quota sees the cumulative 2x erasure overhead, not one shard.
 */
export class ErasureWireService {
  constructor(options = {}) {
    const known = ['coordinator', 'storageService', 'transport', 'catalog', 'peersById',
      'revocationRegistry', 'personalStoredBytes', 'fetchTimeoutMs', 'now', 'authorizePeer', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(key => !known.includes(key))) {
      throw new TypeError('Unknown erasure wire option');
    }
    const { coordinator, storageService, transport, catalog, peersById,
      revocationRegistry = null, personalStoredBytes = 0, fetchTimeoutMs = 10_000,
      now = () => Date.now(), authorizePeer = null, revokedNodeIds = null } = options;
    if (!coordinator || typeof coordinator.replicate !== 'function' ||
        !storageService || typeof storageService.fetchChunk !== 'function' ||
        !transport || !catalog ||
        !(peersById instanceof Map || typeof peersById === 'function') ||
        !(typeof personalStoredBytes === 'number' || typeof personalStoredBytes === 'function') ||
        !Number.isSafeInteger(fetchTimeoutMs) || fetchTimeoutMs < 100 || fetchTimeoutMs > 120_000 ||
        (authorizePeer !== null && typeof authorizePeer !== 'function')) {
      throw new TypeError('Invalid erasure wire configuration');
    }
    this.coordinator = coordinator; this.storageService = storageService;
    this.transport = transport; this.peersById = peersById;
    this.revocationRegistry = revocationRegistry;
    this.personalStoredBytes = personalStoredBytes;
    this.fetchTimeoutMs = fetchTimeoutMs;
    this.committedShardBytes = 0;
    // Serialize place/repair per chunk around the seeded k/n params below:
    // a queued placement mutation must not outlive its params seed.
    this.mutations = new KeyedMutationQueue(8);
    // Tombstones (docs/fetch-race-erasure-wire-tombstones.md): shared live
    // Set with placement so revokePeer() here wins in selection and in the
    // direct store/fetch guards below. Placement validates the config.
    this.placement = new ErasurePlacementService({ catalog, now, authorizePeer, revokedNodeIds,
      storeShard: shard => this.#storeShard(shard),
      fetchShard: (nodeId, ref) => this.#fetchShard(nodeId, ref) });
  }

  // place()/repair() seed the active k/n per chunkId before delegating, so
  // concurrent placements of different chunks cannot cross shard headers.
  async place(args = {}) {
    if (!Buffer.isBuffer(args?.envelope)) return this.placement.place(args);
    const chunkId = createHash('sha256').update(args.envelope).digest('hex');
    const queued = this.mutations.run(chunkId, () =>
      this.#withParams(chunkId, args.k ?? 10, args.n ?? 20,
        () => this.placement.place(args)));
    if (!queued) {
      return Object.freeze({ ok: false, chunkId, k: args.k ?? 10, n: args.n ?? 20,
        placed: 0, reason: 'mutation-queue-full' });
    }
    return queued;
  }
  recover(chunkId) { return this.placement.recover(chunkId); }
  /** Tombstone a peer now; wins over authorizePeer in placement + wire. */
  revokePeer(nodeId) { return this.placement.revokePeer(nodeId); }
  #tombstoned(nodeId) { return this.placement.revokedNodeIds.has(nodeId); }
  async repair(args = {}) {
    if (!SHA256.test(args?.chunkId ?? '')) return this.placement.repair(args);
    const queued = this.mutations.run(args.chunkId, async () => {
      const set = await this.placement.catalog.getErasureSet(args.chunkId).catch(() => null);
      if (!set) return this.placement.repair(args);
      return this.#withParams(args.chunkId, set.k, set.n, () => this.placement.repair(args));
    });
    if (!queued) {
      return Object.freeze({ ok: false, chunkId: args.chunkId, repaired: 0, reason: 'mutation-queue-full' });
    }
    return queued;
  }

  #peer(nodeId) {
    const peer = this.peersById instanceof Map ? this.peersById.get(nodeId) : this.peersById(nodeId);
    if (!peer || peer.nodeId !== nodeId || !peer.socket || peer.socket.destroyed) {
      throw new Error(`erasure peer not connected: ${nodeId}`);
    }
    return peer;
  }

  #personalBytes() {
    const base = typeof this.personalStoredBytes === 'function'
      ? this.personalStoredBytes() : this.personalStoredBytes;
    if (!Number.isSafeInteger(base) || base < 0) throw new TypeError('Invalid personalStoredBytes');
    return base + this.committedShardBytes;
  }

  async #storeShard({ nodeId, chunkId, index, data, digest }) {
    if (this.#tombstoned(nodeId)) throw Object.assign(new Error('peer is revoked'), { code: 'PEER_REVOKED' });
    if (revoked(this.revocationRegistry, chunkId)) {
      throw Object.assign(new Error('chunk is revoked locally'), { code: 'CONTENT_REVOKED' });
    }
    // k/n are not in the placement callback; place()/repair() seed them.
    const { k, n } = this.#pendingParams(chunkId);
    const blob = encodeShardBlob({ chunkId, index, k, n, data });
    if (createHash('sha256').update(data).digest('hex') !== digest) {
      throw new Error('shard digest mismatch before store');
    }
    const peer = this.#peer(nodeId);
    const result = await this.coordinator.replicate({ envelope: blob, peers: [peer],
      replicaCount: 1, personalStoredBytes: this.#personalBytes() });
    if (this.#tombstoned(nodeId)) throw Object.assign(new Error('peer revoked during store'), { code: 'PEER_REVOKED' });
    if (result.confirmedReplicas < 1) {
      const reason = result.failures?.[0]?.reason ?? 'store-failed';
      throw Object.assign(new Error(`shard store rejected: ${reason}`), { code: reason });
    }
    this.committedShardBytes += blob.length;
    return Object.freeze({ blobId: result.chunkId, receipt: result.receipts[0] });
  }

  #params = new Map();
  #pendingParams(chunkId) {
    const params = this.#params.get(chunkId);
    if (!params) throw new Error('erasure wire params not seeded for chunk');
    return params;
  }
  async #withParams(chunkId, k, n, run) {
    const previous = this.#params.get(chunkId);
    this.#params.set(chunkId, { k, n });
    try { return await run(); }
    finally {
      if (previous) this.#params.set(chunkId, previous); else this.#params.delete(chunkId);
    }
  }

  async #fetchShard(nodeId, { chunkId, index, digest, blobId }) {
    if (this.#tombstoned(nodeId)) throw Object.assign(new Error('peer is revoked'), { code: 'PEER_REVOKED' });
    if (revoked(this.revocationRegistry, chunkId)) {
      throw Object.assign(new Error('chunk is revoked locally'), { code: 'CONTENT_REVOKED' });
    }
    if (!SHA256.test(blobId ?? '')) throw new Error('catalog shard record has no blobId');
    const peer = this.#peer(nodeId);
    const blob = await this.storageService.fetchChunk(
      this.transport, peer.socket, nodeId, blobId, { timeoutMs: this.fetchTimeoutMs });
    if (this.#tombstoned(nodeId)) throw Object.assign(new Error('peer revoked during fetch'), { code: 'PEER_REVOKED' });
    const decoded = decodeShardBlob(blob);
    if (decoded.blobId !== blobId || decoded.chunkId !== chunkId || decoded.index !== index ||
        createHash('sha256').update(decoded.data).digest('hex') !== digest) {
      throw new Error('fetched shard blob does not match catalog record');
    }
    return decoded.data;
  }
}
