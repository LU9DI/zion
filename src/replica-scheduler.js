const MAX_NODES = 10_000;
const MAX_REPLICA_COUNT = 10_000;
const MAX_ID_CHARS = 256;
const MAX_DOMAIN_CHARS = 256;

/** Deterministic advisory placement planner. It never claims a replica exists. */
export function planReplicas(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
    Reflect.ownKeys(options).some(k => !['chunkId', 'nodes', 'replicaCount', 'excludedNodeIds', 'authorizePeer', 'revokedNodeIds'].includes(k))) throw new TypeError('Unknown replica plan option');
  const { chunkId, nodes, replicaCount = 3, excludedNodeIds = [], authorizePeer = null, revokedNodeIds = [] } = options;
  if (authorizePeer !== null && typeof authorizePeer !== 'function') {
    throw new TypeError('authorizePeer must be a function');
  }
  if (typeof chunkId !== 'string' || !/^[a-f0-9]{64}$/.test(chunkId)) throw new TypeError('chunkId must be a SHA-256 hex digest');
  if (!Number.isSafeInteger(replicaCount) || replicaCount < 1 || replicaCount > MAX_REPLICA_COUNT) {
    throw new RangeError(`replicaCount must be between 1 and ${MAX_REPLICA_COUNT}`);
  }
  if (!Array.isArray(nodes) || nodes.length > MAX_NODES ||
    Reflect.ownKeys(nodes).some(k => k !== 'length' && !/^\d+$/.test(String(k)))) throw new TypeError(`nodes must be an array of at most ${MAX_NODES} entries`);
  if (!Array.isArray(excludedNodeIds) || excludedNodeIds.length > MAX_NODES ||
    Reflect.ownKeys(excludedNodeIds).some(k => k !== 'length' && !/^\d+$/.test(String(k))) ||
      excludedNodeIds.some(id => typeof id !== 'string' || id.length > MAX_ID_CHARS)) {
    throw new TypeError(`excludedNodeIds must be an array of at most ${MAX_NODES} bounded strings`);
  }
  if (!Array.isArray(revokedNodeIds) || revokedNodeIds.length > MAX_NODES ||
    Reflect.ownKeys(revokedNodeIds).some(k => k !== 'length' && !/^\d+$/.test(String(k))) ||
      revokedNodeIds.some(id => typeof id !== 'string' || id.length > MAX_ID_CHARS)) {
    throw new TypeError(`revokedNodeIds must be an array of at most ${MAX_NODES} bounded strings`);
  }
  const excluded = new Set(excludedNodeIds);
  const revoked = new Set(revokedNodeIds);
  // Admission verdict (docs/replica-scheduler-authorizer.md):
  // synchronous exact-true, fail-closed; a revoked tombstone wins.
  const admitted = nodeId => {
    if (revoked.has(nodeId)) return false;
    if (!authorizePeer) return true;
    try { return authorizePeer(nodeId) === true; } catch { return false; }
  };
  const seenIds = new Set();
  const candidates = nodes.filter(n => {
    if (!n || typeof n.id !== 'string' || n.id.length < 1 || n.id.length > MAX_ID_CHARS || excluded.has(n.id) ||
      !admitted(n.id) ||
      n.online !== true || n.acceptingStorage !== true || n.quarantined === true ||
      !(n.integrityStatus === undefined || n.integrityStatus === 'verified') ||
      !(n.availableBytes > 0) || n.resourceBudget?.enabled !== true || !Number.isFinite(n.availableBytes)) return false;
    // A duplicated identity must never fill two placements (even under
    // different failure domains) and falsely report full replication.
    if (seenIds.has(n.id)) return false;
    seenIds.add(n.id);
    return true;
  });
  // Stable rendezvous-style ranking spreads a chunk across node identities.
  candidates.sort((a, b) => {
    const score = id => BigInt(`0x${createScore(chunkId, id)}`);
    const sa = score(a.id), sb = score(b.id);
    return sa > sb ? -1 : sa < sb ? 1 : a.id.localeCompare(b.id);
  });
  const selected = [];
  const domains = new Set();
  for (const n of candidates) {
    const domain = typeof n.failureDomain === 'string' && n.failureDomain.length >= 1 && n.failureDomain.length <= MAX_DOMAIN_CHARS
      ? n.failureDomain : n.id;
    if (domains.has(domain)) continue;
    selected.push({ nodeId: n.id, failureDomain: domain });
    domains.add(domain);
    if (selected.length >= replicaCount) break;
  }
  return Object.freeze({ chunkId, desiredReplicas: replicaCount, placements: selected, underReplicated: selected.length < replicaCount });
}
function createScore(chunkId, nodeId) {
  // Avoid external crypto dependency; a deterministic FNV-style score is only for placement, not security.
  let h = 0xcbf29ce484222325n;
  for (const c of `${chunkId}:${nodeId}`) { h ^= BigInt(c.codePointAt(0)); h = BigInt.asUintN(64, h * 0x100000001b3n); }
  return h.toString(16).padStart(16, '0');
}
