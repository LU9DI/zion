import { createHash } from 'node:crypto';

const SHA256 = /^[a-f0-9]{64}$/;
const MAX_REPAIR_PEERS = 256;
const MAX_REVOKED_PEERS = 10_000;

/**
 * Connects the durable catalog, verified recovery, and replication coordinator.
 * Catalog receipts remain historical claims unless an operator/monitor marks a node unavailable.
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate (exact true,
 * fail-closed; docs/replica-maintenance-authorizer.md). Not-admitted peers consume
 * no candidate slot, are never sources/destinations, and their historical receipts
 * do not count toward the target; a revokePeer tombstone wins over the authorizer.
 */
export class ReplicaMaintenanceService {
  constructor(options = {}) {
    const known = ['catalog', 'recoveryService', 'coordinator', 'sourceStore', 'maxPeers', 'networkMode', 'integrityGuard', 'authorizePeer', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown replica maintenance option');
    const { catalog, recoveryService, coordinator, sourceStore = null, maxPeers = 64, networkMode = 'legacy', integrityGuard = null, authorizePeer = null, revokedNodeIds = null } = options;
    if (!catalog || !recoveryService || !coordinator || !Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > MAX_REPAIR_PEERS ||
      !['legacy', 'official'].includes(networkMode) ||
      (integrityGuard !== null && typeof integrityGuard.checkHealthy !== 'function' && typeof integrityGuard.assertHealthy !== 'function')) {
      throw new TypeError('Invalid replica maintenance configuration');
    }
    if (networkMode === 'official' && (!integrityGuard || typeof integrityGuard.checkHealthy !== 'function' ||
      typeof integrityGuard.assertHealthy !== 'function' || !integrityGuard.status || typeof integrityGuard.status !== 'object' ||
      integrityGuard.status.verified !== true || integrityGuard.status.quarantined === true)) {
      throw new Error('Official Zion mode requires a verified IntegrityGuard for replica maintenance');
    }
    this.catalog = catalog;
    this.recoveryService = recoveryService;
    this.coordinator = coordinator;
    this.sourceStore = sourceStore;
    this.maxPeers = maxPeers;
    this.networkMode = networkMode;
    this.integrityGuard = integrityGuard;
    if (authorizePeer !== null && typeof authorizePeer !== 'function') throw new TypeError('authorizePeer must be a function');
    // Optional revokedNodeIds seed/live Set (docs/storage-tombstone-seeds.md):
    // tombstones win over authorizePeer; absent = previous behavior.
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => typeof id !== 'string' || id.length < 1 ||
          id.length > 256 || /[\r\n\0]/.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 peer IDs');
    }
    this.authorizePeer = authorizePeer;
    this.revokedPeers = revokedNodeIds instanceof Set ? revokedNodeIds
      : new Set(revokedNodeIds ?? []);
  }

  #admitted(nodeId) {
    if (this.revokedPeers.has(nodeId)) return false;
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }

  /** Tombstone a peer: never a source/destination, its receipt stops counting. */
  revokePeer(nodeId) {
    if (typeof nodeId !== 'string' || nodeId.length < 1 || nodeId.length > 256 || /[\r\n\0]/.test(nodeId)) {
      throw new TypeError('nodeId must be a peer id');
    }
    if (!this.revokedPeers.has(nodeId) && this.revokedPeers.size >= MAX_REVOKED_PEERS) {
      throw new RangeError('Revoked-peer tombstone capacity reached');
    }
    this.revokedPeers.add(nodeId);
  }

  /**
   * Repair a catalog entry already known to be under-replicated.
   * The caller must mark known-dead nodes unavailable before invoking this method.
   */
  async repairChunk(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !['chunkId', 'peers'].includes(k))) throw new TypeError('Unknown repair request field');
    const { chunkId, peers } = args;
    if (!SHA256.test(chunkId ?? '') || !Array.isArray(peers)) throw new TypeError('Invalid repair request');
    // Re-check the local release integrity at the maintenance boundary, before
    // reading catalog state, contacting peers, or writing additional receipts.
    if (this.networkMode === 'official' || this.integrityGuard) {
      try {
        if (this.integrityGuard.status?.quarantined) throw new Error('integrity-quarantined');
        if (typeof this.integrityGuard.checkHealthy === 'function') await this.integrityGuard.checkHealthy();
        else this.integrityGuard.assertHealthy();
      } catch {
        return Object.freeze({ ok: false, chunkId, repaired: false, underReplicated: true,
          reason: 'local-integrity-not-healthy' });
      }
    }
    const entry = await this.catalog.get(chunkId);
    if (!entry) return Object.freeze({ ok: false, chunkId, reason: 'chunk-not-in-catalog' });

    const existing = new Map(entry.receipts.map(receipt => [receipt.nodeId, { ...receipt, chunkId, storedBytes: entry.bytes }]));
    const admittedExisting = new Map([...existing].filter(([nodeId]) => this.#admitted(nodeId)));
    const missing = Math.max(0, entry.desiredReplicas - admittedExisting.size);
    if (missing === 0) return Object.freeze({ ok: true, chunkId, repaired: false, underReplicated: false,
      confirmedReplicas: admittedExisting.size, missingReplicas: 0, reason: 'catalog-target-already-met' });

    const candidates = [];
    const seen = new Set();
    for (const peer of peers) {
      if (!peer || !SHA256.test(peer.nodeId ?? '') || seen.has(peer.nodeId) || peer.nodeId === this.coordinator.identity?.nodeId || !this.#admitted(peer.nodeId)) continue;
      seen.add(peer.nodeId);
      if (!peer.socket || peer.socket.destroyed || !peer.socket.writable) continue;
      candidates.push(peer);
      if (candidates.length >= this.maxPeers) break;
    }

    let envelope;
    if (this.sourceStore) {
      try {
        const local = await this.sourceStore.get(chunkId);
        if (createHash('sha256').update(local).digest('hex') === chunkId) envelope = Buffer.from(local);
      } catch { /* A missing or corrupt local copy is not a valid recovery source. */ }
    }
    let recovery = null;
    if (!envelope) {
      const knownSourcePeers = candidates.filter(peer => admittedExisting.has(peer.nodeId) && this.#admitted(peer.nodeId));
      recovery = await this.recoveryService.recover({ chunkId, peers: knownSourcePeers });
      if (!recovery.ok || (recovery.sourceNodeId && !this.#admitted(recovery.sourceNodeId))) return Object.freeze({ ok: false, chunkId, repaired: false, underReplicated: true,
        confirmedReplicas: admittedExisting.size, missingReplicas: missing, reason: 'no-verified-source-for-repair', recovery });
      envelope = recovery.envelope;
    }

    if (!Buffer.isBuffer(envelope) || createHash('sha256').update(envelope).digest('hex') !== chunkId || envelope.length !== entry.bytes) {
      return Object.freeze({ ok: false, chunkId, repaired: false, underReplicated: true,
        confirmedReplicas: admittedExisting.size, missingReplicas: missing, reason: 'source-envelope-does-not-match-catalog' });
    }

    const destinations = candidates.filter(peer => !existing.has(peer.nodeId) && this.#admitted(peer.nodeId));
    if (destinations.length === 0) return Object.freeze({ ok: false, chunkId, repaired: false, underReplicated: true,
      confirmedReplicas: admittedExisting.size, missingReplicas: missing, reason: 'no-new-eligible-destinations' });

    const result = await this.coordinator.replicate({ envelope, peers: destinations, replicaCount: Math.min(missing, destinations.length),
      excludedNodeIds: [...existing.keys()] });
    const merged = new Map(existing);
    const accepted = [];
    for (const receipt of result.receipts) {
      // Revoked mid-replicate: the receipt neither merges nor counts.
      if (receipt.chunkId === chunkId && receipt.storedBytes === entry.bytes && !merged.has(receipt.nodeId) && this.#admitted(receipt.nodeId)) {
        merged.set(receipt.nodeId, receipt); accepted.push(receipt);
      }
    }
    const confirmed = admittedExisting.size + accepted.length;
    const updated = await this.catalog.recordReplication({ chunkId, bytes: entry.bytes, desiredReplicas: entry.desiredReplicas,
      receipts: [...merged.values()].slice(0, 100) });
    return Object.freeze({ ok: confirmed >= updated.desiredReplicas, chunkId, repaired: accepted.length > 0,
      underReplicated: confirmed < updated.desiredReplicas, confirmedReplicas: confirmed,
      missingReplicas: Math.max(0, updated.desiredReplicas - confirmed), source: recovery ? recovery.sourceNodeId : 'local',
      replication: result, catalogEntry: updated });
  }

  /** Record a node as unavailable and return the catalog's affected-chunk count. */
  async markNodeUnavailable(nodeId) {
    if (!SHA256.test(nodeId ?? '')) throw new TypeError('Invalid node id');
    return this.catalog.markNodeUnavailable(nodeId);
  }
}
