import { createHash } from 'node:crypto';

const SHA256 = /^[a-f0-9]{64}$/;
const validCap = value => value === undefined || (Number.isSafeInteger(value) && value >= 1);

/**
 * Fetches many content-addressed ciphertext chunks concurrently from several peers.
 *
 * Throughput of one connection is bounded by per-frame signing/verification, so reading in parallel
 * (several chunks in flight per peer, spread over distinct peers) is how aggregate speed scales.
 * Security properties are unchanged: every chunk is re-hashed against its chunkId before it is accepted,
 * a failing or lying peer is skipped for that chunk only, and in-flight work is bounded by both the caller's
 * concurrency and the storage service's own transfer/buffer limits (the service rejects more).
 *
 * `peers`: [{ nodeId, socket, quarantined?, integrityStatus? }].
 * `chunks`: chunkId strings, or { chunkId, peerIds } to restrict a chunk to the peers known to hold it. Prefer the
 * second form: a peer asked for a chunk it does not have drops the connection (the protocol has no not-found
 * reply), which also fails every other request in flight on that socket.
 * Resolves with an array of Buffers in the same order as `chunks`, or rejects with an AggregateError listing
 * every chunk that no peer could supply.
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate (exact true, fail-closed;
 * docs/parallel-fetch-authorizer.md). Not-admitted peers are never asked (no wanted-chunkId leak),
 * consume no worker slots, and a peer revoked mid-fetch receives no further dispatch.
 * Optional revokedNodeIds (array snapshot or live Set, <=4096 SHA-256 ids)
 * tombstones win over authorizePeer at every dispatch re-check
 * (docs/fetch-race-erasure-wire-tombstones.md); mutate the live Set to
 * revoke mid-fetch. Default off.
 */
export async function fetchChunksParallel(args = {}) {
  const known = ['transport', 'storageService', 'peers', 'chunks', 'concurrencyPerPeer',
    'timeoutMs', 'signal', 'maxChunks', 'maxPeers', 'maxWorkers', 'authorizePeer', 'revokedNodeIds'];
  if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !known.includes(k))) throw new TypeError('Unknown parallel fetch option');
  const { transport, storageService, peers, chunks, concurrencyPerPeer = 2, timeoutMs = 10_000, signal,
    // Caller-input ceilings (B4): a manifest or peer list from an untrusted
    // source must not turn into unbounded workers, queue scans or result
    // buffers. Owners fetching larger files raise maxChunks explicitly.
    maxChunks = 10_000, maxPeers = 256, maxWorkers = 64, authorizePeer = null, revokedNodeIds = null } = args;
  if (!transport || typeof transport.send !== 'function' || !storageService || typeof storageService.fetchChunk !== 'function' || !Array.isArray(peers) || !Array.isArray(chunks) ||
    !Number.isSafeInteger(maxChunks) || maxChunks < 1 || maxChunks > 100_000 ||
    !Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > 4096 ||
    !Number.isSafeInteger(maxWorkers) || maxWorkers < 1 || maxWorkers > 1024 ||
    chunks.length > maxChunks || peers.length > maxPeers ||
    !Number.isSafeInteger(concurrencyPerPeer) || concurrencyPerPeer < 1 || concurrencyPerPeer > 16 ||
    !Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000 ||
    (authorizePeer !== null && typeof authorizePeer !== 'function') ||
    (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
      revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
      [...revokedNodeIds].some(id => !SHA256.test(id ?? '')))) ||
    !validCap(storageService.maxTransfers) || !validCap(storageService.maxBufferedBytes) || !validCap(storageService.maxChunkBytes) ||
    (signal !== undefined && (!signal || typeof signal.aborted !== 'boolean' ||
      typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function')) ||
    chunks.some(entry => {
      if (typeof entry === 'string') return !SHA256.test(entry);
      if (!entry || typeof entry !== 'object' || Array.isArray(entry) ||
          Reflect.ownKeys(entry).some(k => !['chunkId', 'peerIds'].includes(k)) ||
          !SHA256.test(entry.chunkId ?? '')) return true;
      return entry.peerIds !== undefined &&
        (!Array.isArray(entry.peerIds) || entry.peerIds.length > maxPeers ||
          new Set(entry.peerIds).size !== entry.peerIds.length ||
          entry.peerIds.some(peerId => typeof peerId !== 'string' || !SHA256.test(peerId)));
    })) throw new TypeError('Invalid parallel fetch request');
  const wantedByKey = new Map();
  chunks.forEach((entry, index) => {
    const chunkId = typeof entry === 'string' ? entry : entry.chunkId;
    const peerIds = typeof entry === 'string' || entry.peerIds === undefined ? null : new Set(entry.peerIds);
    const key = `${chunkId}|${peerIds === null ? '*' : [...peerIds].sort().join(',')}`;
    const existing = wantedByKey.get(key);
    if (existing) existing.indices.push(index);
    else wantedByKey.set(key, { chunkId, peerIds, indices: [index] });
  });
  const wanted = [...wantedByKey.values()];
  // Admission verdict, re-checked before every dispatch so revocation
  // mid-fetch stops new work (docs/parallel-fetch-authorizer.md).
  const tombstoned = revokedNodeIds instanceof Set ? revokedNodeIds
    : revokedNodeIds === null ? null : new Set(revokedNodeIds);
  const admitted = nodeId => {
    if (tombstoned?.has(nodeId)) return false;
    if (!authorizePeer) return true;
    try { return authorizePeer(nodeId) === true; } catch { return false; }
  };
  const seen = new Set();
  const usable = peers.filter(peer => {
    const ok = peer && typeof peer.nodeId === 'string' && SHA256.test(peer.nodeId) && peer.nodeId !== storageService.identity?.nodeId &&
      admitted(peer.nodeId) &&
      peer.socket && !peer.socket.destroyed && peer.socket.writable && !seen.has(peer.nodeId) &&
      peer.quarantined !== true && (peer.integrityStatus === undefined || peer.integrityStatus === 'verified');
    if (ok) seen.add(peer.nodeId);
    return ok;
  });
  const results = new Array(chunks.length);
  const triedBy = wanted.map(() => new Set());
  const failed = new Map();
  const queue = wanted.map(({ chunkId, peerIds }, index) => ({ chunkId, index, peerIds }));
  const eligible = (item, peer) => !triedBy[item.index].has(peer.nodeId) && (item.peerIds === null || item.peerIds.has(peer.nodeId));
  const candidatesFor = item => usable.filter(peer => admitted(peer.nodeId) && (item.peerIds === null || item.peerIds.has(peer.nodeId)));
  let inFlight = 0; let wakeups = [];
  const wake = () => { const current = wakeups; wakeups = []; for (const resolve of current) resolve(); };
  const serviceCap = Math.max(1, Math.min(storageService.maxTransfers ?? Infinity,
    Math.floor((storageService.maxBufferedBytes ?? Infinity) / (storageService.maxChunkBytes ?? 1))));
  let slots = Math.min(usable.length * concurrencyPerPeer, serviceCap);
  const waiting = [];
  const acquire = () => slots > 0 ? (slots--, Promise.resolve()) : new Promise(resolve => waiting.push(resolve));
  const release = () => { const next = waiting.shift(); if (next) next(); else slots++; };

  const worker = async peer => {
    // Pull the next chunk this peer may serve. While other workers still have requests in flight a failure may
    // requeue a chunk, so an idle worker waits instead of exiting; it exits once nothing is left or in flight.
    for (;;) {
      if (signal?.aborted || peer.socket.destroyed || !peer.socket.writable || !admitted(peer.nodeId)) { wake(); return; }
      const position = queue.findIndex(item => eligible(item, peer));
      if (position === -1) {
        if (inFlight === 0) { wake(); return; }
        await new Promise(resolve => wakeups.push(resolve));
        continue;
      }
      const [item] = queue.splice(position, 1);
      inFlight++;
      await acquire();
      try {
        // Revoked while waiting for a slot: requeue untouched, dispatch
        // nothing to this peer; its worker exits at the loop top.
        if (!admitted(peer.nodeId)) { queue.push(item); continue; }
        const envelope = await storageService.fetchChunk(transport, peer.socket, peer.nodeId, item.chunkId, { timeoutMs, signal });
        if (!admitted(peer.nodeId)) throw new Error('Peer revoked during fetch');
        if (!Buffer.isBuffer(envelope)) throw new TypeError('Fetched chunk is not a Buffer');
        if (createHash('sha256').update(envelope).digest('hex') !== item.chunkId) throw new Error('Fetched chunk digest mismatch');
        for (const index of wanted[item.index].indices) results[index] = index === wanted[item.index].indices[0] ? envelope : Buffer.from(envelope);
      } catch (error) {
        triedBy[item.index].add(peer.nodeId);
        if (candidatesFor(item).every(candidate => triedBy[item.index].has(candidate.nodeId))) failed.set(item.index, error);
        else queue.push(item);
      } finally { release(); inFlight--; wake(); }
    }
  };
  // At least one worker per peer so a requeued chunk can be retried elsewhere,
  // but never more workers per peer than there are chunks to fetch, and never
  // more than maxWorkers in total. Workers are dealt round-robin so the cap
  // does not starve peers later in the list.
  const workersPerPeer = Math.max(1, Math.min(concurrencyPerPeer, wanted.length));
  const workerCount = Math.min(usable.length * workersPerPeer, maxWorkers);
  const workers = [];
  for (let slot = 0; slot < workerCount; slot++) workers.push(worker(usable[slot % usable.length]));
  await Promise.all(workers);
  if (signal?.aborted) throw Object.assign(new Error('Parallel chunk fetch aborted'), { name: 'AbortError' });
  const missing = wanted.map((entry, index) => ({ ...entry, index })).filter(item => results[item.indices[0]] === undefined);
  if (missing.length) {
    const missingCount = missing.reduce((sum, item) => sum + item.indices.length, 0);
    throw new AggregateError(missing.map(item => failed.get(item.index) ?? new Error('No usable peer could supply the chunk')), `Could not fetch ${missingCount} chunk(s) from any peer`);
  }
  return results;
}
