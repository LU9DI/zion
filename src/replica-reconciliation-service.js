import { createHash } from 'node:crypto';

const SHA256 = /^[a-f0-9]{64}$/;

/** Checks known replicas without treating an old signed receipt as proof of present availability.
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate (exact true, fail-closed;
 * docs/replica-reconciliation-authorizer.md). Not-admitted peers are never asked (no tracked-
 * chunkId leak), consume no check slots, get no observation, and revocation is re-checked at
 * dispatch and on receipt. Optional revokedNodeIds/revokePeer tombstones
 * (docs/replica-services-tombstones.md) win over authorizePeer; default off. */
export class ReplicaReconciliationService {
  constructor(options = {}) {
    const known = ['catalog', 'transport', 'storageService', 'maxEntries', 'maxPeersPerChunk', 'requestTimeoutMs', 'now', 'authorizePeer', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown replica reconciliation option');
    const { catalog, transport, storageService, maxEntries = 1000, maxPeersPerChunk = 32, requestTimeoutMs = 10_000, now = () => Date.now(), authorizePeer = null, revokedNodeIds = null } = options;
    if (!catalog || typeof catalog.list !== 'function' || typeof catalog.recordAvailability !== 'function' || !transport || !storageService ||
      !Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 10_000 ||
      !Number.isSafeInteger(maxPeersPerChunk) || maxPeersPerChunk < 1 || maxPeersPerChunk > 256 ||
      !Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 100 || requestTimeoutMs > 120_000 || typeof now !== 'function' || (authorizePeer !== null && typeof authorizePeer !== 'function')) {
      throw new TypeError('Invalid replica reconciliation configuration');
    }
    this.catalog = catalog; this.transport = transport; this.storageService = storageService;
    this.maxEntries = maxEntries; this.maxPeersPerChunk = maxPeersPerChunk; this.requestTimeoutMs = requestTimeoutMs; this.now = now; this.authorizePeer = authorizePeer;
    if (revokedNodeIds !== null) {
      const ids = revokedNodeIds instanceof Set ? [...revokedNodeIds] : revokedNodeIds;
      if (!Array.isArray(ids) || ids.length > 4096 || ids.some(id => !SHA256.test(id ?? ''))) {
        throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 SHA-256 node IDs');
      }
    }
    this.revokedNodeIds = revokedNodeIds instanceof Set ? revokedNodeIds
      : revokedNodeIds === null ? new Set() : new Set(revokedNodeIds);
  }

  /** Tombstone a peer now (docs/replica-services-tombstones.md): wins over authorizePeer at every re-check. */
  revokePeer(nodeId) {
    if (!SHA256.test(nodeId ?? '')) throw new TypeError('Invalid nodeId');
    if (!this.revokedNodeIds.has(nodeId) && this.revokedNodeIds.size >= 4096) throw new Error('revokedNodeIds capacity reached');
    const already = this.revokedNodeIds.has(nodeId);
    this.revokedNodeIds.add(nodeId);
    return !already;
  }

  async reconcile(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !['peers', 'limit'].includes(k))) throw new TypeError('Unknown reconciliation request field');
    const { peers, limit = this.maxEntries } = args;
    if (!Array.isArray(peers) || !Number.isSafeInteger(limit) || limit < 1 || limit > this.maxEntries) throw new TypeError('Invalid reconciliation request');
    const peerById = new Map();
    for (const peer of peers) {
      if (!peer || !SHA256.test(peer.nodeId ?? '') || peer.nodeId === this.storageService.identity?.nodeId ||
        !peer.socket || peer.socket.destroyed || !peer.socket.writable || peerById.has(peer.nodeId)) continue;
      peerById.set(peer.nodeId, peer);
    }
    const admitted = nodeId => {
      if (this.revokedNodeIds.has(nodeId)) return false;
      if (!this.authorizePeer) return true;
      try { return this.authorizePeer(nodeId) === true; } catch { return false; }
    };
    const entries = await this.catalog.list({ limit });
    const results = [];
    for (const entry of entries) {
      const candidates = entry.receipts.map(receipt => peerById.get(receipt.nodeId)).filter(peer => peer && admitted(peer.nodeId)).slice(0, this.maxPeersPerChunk);
      const observations = [];
      for (const peer of candidates) {
        // Revoked since candidates were built: never asked, no observation.
        if (!admitted(peer.nodeId)) continue;
        let available = false; let reason = 'unavailable-or-invalid';
        try {
          const envelope = await this.storageService.fetchChunk(this.transport, peer.socket, peer.nodeId, entry.chunkId, { timeoutMs: this.requestTimeoutMs });
          // Revoked mid-fetch: never recorded as verified evidence.
          if (admitted(peer.nodeId) && Buffer.isBuffer(envelope) && envelope.length === entry.bytes && createHash('sha256').update(envelope).digest('hex') === entry.chunkId) {
            available = true; reason = 'verified';
          }
        } catch (error) { reason = error?.message === 'Chunk fetch timed out' ? 'timeout' : 'unavailable-or-invalid'; }
        observations.push({ nodeId: peer.nodeId, available, checkedAt: this.now(), reason });
      }
      const availability = await this.catalog.recordAvailability({ chunkId: entry.chunkId, observations });
      results.push(Object.freeze({ chunkId: entry.chunkId, historicalReceipts: entry.receipts.length,
        checkedPeers: observations.length, currentlyVerified: observations.filter(item => item.available).length,
        availabilityStatus: availability.status }));
    }
    return Object.freeze({ scanned: results.length, checkedPeers: results.reduce((n, item) => n + item.checkedPeers, 0), results: Object.freeze(results) });
  }
}
