import { createHash } from 'node:crypto';

const SHA256 = /^[a-f0-9]{64}$/;

/** Attempts retrieval from known peers in order, verifying the content-addressed ciphertext each time.
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate (exact true, fail-closed;
 * docs/replica-recovery-authorizer.md). Not-admitted peers are never asked (no wanted-chunkId
 * leak), consume no candidate slots, and revocation is re-checked at dispatch and on receipt. */
export class ReplicaRecoveryService {
  constructor(options = {}) {
    const known = ['transport', 'storageService', 'destinationStore', 'maxPeers', 'requestTimeoutMs', 'authorizePeer'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown replica recovery option');
    const { transport, storageService, destinationStore = null, maxPeers = 32, requestTimeoutMs = 10_000, authorizePeer = null } = options;
    if (!transport || !storageService || !Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > 256 ||
      !Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 100 || requestTimeoutMs > 120_000 ||
      (authorizePeer !== null && typeof authorizePeer !== 'function')) {
      throw new TypeError('Invalid replica recovery configuration');
    }
    this.transport = transport; this.storageService = storageService; this.destinationStore = destinationStore;
    this.maxPeers = maxPeers; this.requestTimeoutMs = requestTimeoutMs; this.authorizePeer = authorizePeer;
  }

  async recover(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !['chunkId', 'peers'].includes(k))) throw new TypeError('Unknown recovery request field');
    const { chunkId, peers } = args;
    if (!SHA256.test(chunkId ?? '') || !Array.isArray(peers)) throw new TypeError('Invalid recovery request');
    // Admission verdict, re-checked at dispatch and on receipt so
    // revocation mid-recovery stops new work and discards envelopes
    // (docs/replica-recovery-authorizer.md).
    const admitted = nodeId => {
      if (!this.authorizePeer) return true;
      try { return this.authorizePeer(nodeId) === true; } catch { return false; }
    };
    const seen = new Set(); const candidates = [];
    // Bound the scan itself: a peer list padded with invalid/duplicate
    // entries must not force unbounded iteration before any fetch happens.
    let examined = 0;
    for (const peer of peers) {
      if (++examined > 4096) break;
      if (!peer || typeof peer.nodeId !== 'string' || !SHA256.test(peer.nodeId) || peer.nodeId === this.storageService.identity.nodeId ||
        !peer.socket || peer.socket.destroyed || !peer.socket.writable || seen.has(peer.nodeId) || !admitted(peer.nodeId) ||
        peer.quarantined === true || (peer.integrityStatus !== undefined && peer.integrityStatus !== 'verified')) continue;
      seen.add(peer.nodeId); candidates.push(peer);
      if (candidates.length >= this.maxPeers) break;
    }
    const failures = [];
    for (const peer of candidates) {
      // Revoked since the candidate list was built: never asked, and
      // not counted as an attempt.
      if (!admitted(peer.nodeId)) continue;
      try {
        const envelope = await this.storageService.fetchChunk(this.transport, peer.socket, peer.nodeId, chunkId, { timeoutMs: this.requestTimeoutMs });
        if (!Buffer.isBuffer(envelope) || envelope.length < 1 || envelope.length > 64 * 1024 * 1024) throw new Error('Recovered chunk envelope out of bounds');
        if (createHash('sha256').update(envelope).digest('hex') !== chunkId) throw new Error('Recovered chunk digest mismatch');
        // Revoked mid-fetch: discard the envelope -- not returned,
        // not persisted; fall through to the next admitted peer.
        if (!admitted(peer.nodeId)) throw new Error('Peer admission revoked during recovery');
        if (this.destinationStore) await this.destinationStore.put(chunkId, envelope);
        return Object.freeze({ ok: true, chunkId, sourceNodeId: peer.nodeId, bytes: envelope.length, envelope: Buffer.from(envelope),
          persistedLocally: Boolean(this.destinationStore), attemptedPeers: failures.length + 1, failures: Object.freeze(failures) });
      } catch (error) {
        failures.push(Object.freeze({ nodeId: peer.nodeId, reason: error?.message === 'Chunk fetch timed out' ? 'timeout' : 'unavailable-or-invalid' }));
      }
    }
    return Object.freeze({ ok: false, chunkId, sourceNodeId: null, bytes: 0, persistedLocally: false,
      attemptedPeers: failures.length, failures: Object.freeze(failures), reason: 'no-verified-replica-available' });
  }
}
