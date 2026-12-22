import { generateKeyPairSync, sign, verify, randomBytes, createHash, createPublicKey, createPrivateKey, encapsulate, decapsulate, hkdfSync, createHmac, timingSafeEqual, createCipheriv, createDecipheriv } from 'node:crypto';

const MAX_MESSAGE_BYTES = 256 * 1024;
// Printable ASCII without '"' and '\\': JSON.stringify returns such text unchanged between quotes. Chunk parts are
// ~128 KiB of base64, where scanning with this class is several times cheaper than JSON.stringify. Anything else
// (quotes, backslashes, control or non-ASCII characters) still goes through JSON.stringify, so the canonical bytes
// -- and therefore every existing signature -- are identical.
const JSON_PLAIN_ASCII = /^[\x20\x21\x23-\x5b\x5d-\x7e]*$/;
const canonicalString = value => value.length >= 1024 && JSON_PLAIN_ASCII.test(value) ? `"${value}"` : JSON.stringify(value);
// Fail-closed ceilings: canonicalisation recurses over peer-supplied payloads
// before the byte-size check runs, so depth/node count are capped first. A
// deeply nested or cyclic payload must be a clean rejection, not a stack
// overflow, and an oversized structure must not force unbounded string work.
const MAX_CANONICAL_DEPTH = 64;
const MAX_CANONICAL_NODES = 100_000;
const canonical = (value, depth = 0, budget = { nodes: 0 }) => {
  if (depth > MAX_CANONICAL_DEPTH) throw new TypeError('Protocol value exceeds maximum nesting depth');
  if (++budget.nodes > MAX_CANONICAL_NODES) throw new TypeError('Protocol value exceeds maximum node count');
  if (typeof value === 'string') return canonicalString(value);
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite numbers are forbidden');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    // Hidden extra fields (non-enumerable/symbol/array props) are presented
    // content the signature would not cover; refuse instead of dropping.
    if (Reflect.ownKeys(value).length !== value.length + 1) throw new TypeError('Hidden extra fields are forbidden');
    return `[${value.map(item => canonical(item, depth + 1, budget)).join(',')}]`;
  }
  if (typeof value === 'object') {
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) throw new TypeError('Only plain objects are allowed');
    const keys = Object.keys(value);
    if (Reflect.ownKeys(value).length !== keys.length) throw new TypeError('Hidden extra fields are forbidden');
    return `{${keys.sort().map(k => `${JSON.stringify(k)}:${canonical(value[k], depth + 1, budget)}`).join(',')}}`;
  }
  throw new TypeError('Unsupported protocol value');
};
const NODE_ID = /^[a-f0-9]{64}$/;
const NONCE = /^[a-f0-9]{32,128}$/;
const validReplayKeyParts = message => !!message && typeof message.nodeId === 'string' &&
  NODE_ID.test(message.nodeId) && typeof message.nonce === 'string' && NONCE.test(message.nonce);

export function createNodeIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const nodeId = createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  return Object.freeze({ nodeId, publicKeyPem, privateKey });
}

export function signPeerMessage(identity, payload, { now = Date.now(), nonce = randomBytes(16).toString('hex') } = {}) {
  if (!identity?.privateKey || !/^[a-f0-9]{64}$/.test(identity.nodeId)) throw new TypeError('Invalid node identity');
  const body = { version: 1, nodeId: identity.nodeId, timestamp: now, nonce, payload };
  const bytes = Buffer.from(canonical(body));
  if (bytes.length > MAX_MESSAGE_BYTES) throw new RangeError('Protocol message too large');
  const signature = sign(null, bytes, identity.privateKey).toString('base64');
  return Object.freeze({ ...body, publicKeyPem: identity.publicKeyPem, signature });
}

/**
 * Same signature and envelope as signPeerMessage, but also returns the newline-terminated wire frame and the
 * payload size from a single canonicalisation pass. Canonical JSON is valid JSON, so the payload text is reused
 * verbatim instead of serialising the (possibly 100+ KiB) payload again. Unlike signPeerMessage, the frame is
 * assembled as text, so identity/nonce/timestamp inputs are validated up front instead of relying on
 * JSON.stringify dropping undefined fields.
 */
export function signPeerFrame(identity, payload, { now = Date.now(), nonce = randomBytes(16).toString('hex'), maxPayloadBytes = Infinity, payloadTooLargeMessage = 'Protocol message too large' } = {}) {
  if (!identity?.privateKey || typeof identity.publicKeyPem !== 'string' || !identity.publicKeyPem || !/^[a-f0-9]{64}$/.test(identity.nodeId)) throw new TypeError('Invalid node identity');
  if (!Number.isSafeInteger(now)) throw new TypeError('Invalid timestamp');
  if (typeof nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(nonce)) throw new TypeError('Invalid nonce');
  if (!(maxPayloadBytes === Infinity || (Number.isSafeInteger(maxPayloadBytes) && maxPayloadBytes >= 1))) throw new TypeError('Invalid payload size limit');
  const payloadText = canonical(payload);
  const payloadBytes = Buffer.byteLength(payloadText);
  if (payloadBytes > maxPayloadBytes) throw new RangeError(payloadTooLargeMessage);
  const bodyText = `{"nodeId":${JSON.stringify(identity.nodeId)},"nonce":${JSON.stringify(nonce)},"payload":${payloadText},"timestamp":${canonical(now)},"version":1}`;
  const bytes = Buffer.from(bodyText);
  if (bytes.length > MAX_MESSAGE_BYTES) throw new RangeError('Protocol message too large');
  const signature = sign(null, bytes, identity.privateKey).toString('base64');
  const frame = Buffer.from(`{"version":1,"nodeId":${JSON.stringify(identity.nodeId)},"timestamp":${canonical(now)},"nonce":${JSON.stringify(nonce)},"payload":${payloadText},"publicKeyPem":${JSON.stringify(identity.publicKeyPem)},"signature":${JSON.stringify(signature)}}\n`);
  return Object.freeze({ frame, payloadBytes });
}

/** Stateless signature/schema validation; freshness and replay checks are separate. */
export function verifyPeerMessage(message, { now = Date.now(), maxClockSkewMs = 120_000, maxBytes = MAX_MESSAGE_BYTES, requirePostQuantum = false } = {}) {
  // Fail-closed PQ gate (gate D): when required, only the complete hybrid
  // Ed25519+ML-DSA-65+ML-KEM-768 envelope is accepted. A classical-only
  // v1 frame is a downgrade attempt and is rejected before any classical
  // verification can succeed; there is no silent fallback.
  if (requirePostQuantum) {
    if (!message || message.version !== 2) return { ok: false, reason: 'pq-downgrade-rejected' };
    return verifyPeerMessageDual(message, { now, maxClockSkewMs, maxBytes });
  }
  try {
    if (!Number.isFinite(now)) return { ok: false, reason: 'invalid-clock' };
    // Invalid verification policy must not silently disable freshness or size checks.
    if (!Number.isFinite(maxClockSkewMs) || maxClockSkewMs < 0 ||
        !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
      return { ok: false, reason: 'invalid-verification-options' };
    }
    if (!message || message.version !== 1 || typeof message.nodeId !== 'string' || !/^[a-f0-9]{64}$/.test(message.nodeId)) return { ok: false, reason: 'invalid-envelope' };
    if (typeof message.timestamp !== 'number' || !Number.isSafeInteger(message.timestamp) || Math.abs(now - message.timestamp) > maxClockSkewMs) return { ok: false, reason: 'stale-timestamp' };
    if (typeof message.nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(message.nonce)) return { ok: false, reason: 'invalid-nonce' };
    if (typeof message.publicKeyPem !== 'string' || typeof message.signature !== 'string' || !message.payload || typeof message.payload !== 'object') return { ok: false, reason: 'invalid-envelope' };
    // Pin the identity key type and bound key/signature text before paying
    // for payload canonicalisation: node identities are Ed25519 (SPKI PEM is
    // ~113 chars, signature 88 base64 chars), so anything larger is not a
    // peer identity this protocol issues.
    if (message.publicKeyPem.length > 512 || message.signature.length > 128 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(message.signature)) return { ok: false, reason: 'invalid-envelope' };
    const publicKey = createPublicKey(message.publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519') return { ok: false, reason: 'invalid-key-type' };
    const derivedId = createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
    if (derivedId !== message.nodeId) return { ok: false, reason: 'identity-mismatch' };
    // Canonical key order is nodeId, nonce, payload, timestamp, version; assembling the body text reuses the
    // payload canonicalisation to also report its exact size, so callers need no second serialisation pass.
    const payloadText = canonical(message.payload);
    const bytes = Buffer.from(`{"nodeId":${JSON.stringify(message.nodeId)},"nonce":${JSON.stringify(message.nonce)},"payload":${payloadText},"timestamp":${canonical(message.timestamp)},"version":${canonical(message.version)}}`);
    if (bytes.length > maxBytes) return { ok: false, reason: 'message-too-large' };
    if (!verify(null, bytes, publicKey, Buffer.from(message.signature, 'base64'))) return { ok: false, reason: 'bad-signature' };
    return { ok: true, nodeId: derivedId, payload: message.payload, payloadBytes: Buffer.byteLength(payloadText) };
  } catch { return { ok: false, reason: 'malformed-message' }; }
}

/** Bounded replay cache. Expired entries are pruned on every acceptance. */
export class ReplayGuard {
  constructor(options = {}) {
    const known = ['ttlMs', 'maxEntries', 'maxEntriesPerPeer'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown replay guard option');
    const { ttlMs = 120_000, maxEntries = 100_000, maxEntriesPerPeer = null } = options;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 86_400_000 || !Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000 ||
      (maxEntriesPerPeer !== null && (!Number.isSafeInteger(maxEntriesPerPeer) || maxEntriesPerPeer < 1 || maxEntriesPerPeer > maxEntries))) throw new RangeError('Invalid replay guard limits');
    this.ttlMs = ttlMs; this.maxEntries = maxEntries; this.maxEntriesPerPeer = maxEntriesPerPeer;
    this.seen = new Map(); this.expiryHeap = [];
    // Opt-in (default null = legacy global cap only): a per-peer ceiling so one
    // churning/flooding identity cannot fill the whole cache and fail-close
    // every other peer until entries expire. Counts exist only when enabled,
    // are bounded by maxEntries, and are released as entries expire. Entries
    // are never evicted early: eviction would reopen the replay window.
    this.peerCounts = maxEntriesPerPeer === null ? null : new Map();
  }
  #pushExpiry(entry) {
    const heap = this.expiryHeap; heap.push(entry);
    let index = heap.length - 1;
    while (index > 0) {
      const parent = Math.floor((index - 1) / 2);
      if (heap[parent].expires <= entry.expires) break;
      heap[index] = heap[parent]; index = parent;
    }
    heap[index] = entry;
  }
  #popExpiry() {
    const heap = this.expiryHeap;
    const first = heap[0];
    const last = heap.pop();
    if (heap.length && last) {
      let index = 0;
      while (true) {
        const left = index * 2 + 1; const right = left + 1;
        if (left >= heap.length) break;
        const child = right < heap.length && heap[right].expires < heap[left].expires ? right : left;
        if (heap[child].expires >= last.expires) break;
        heap[index] = heap[child]; index = child;
      }
      heap[index] = last;
    }
    return first;
  }
  #prune(now) {
    while (this.expiryHeap.length && this.expiryHeap[0].expires <= now) {
      const { key, expires } = this.#popExpiry();
      if (this.seen.get(key) === expires) {
        this.seen.delete(key);
        if (this.peerCounts) {
          const peer = key.slice(0, 64); const left = (this.peerCounts.get(peer) ?? 1) - 1;
          if (left > 0) this.peerCounts.set(peer, left); else this.peerCounts.delete(peer);
        }
      }
    }
  }
  /**
   * Membership check for an already-accepted message. Never inserts, never consumes
   * capacity and never mutates the cache. Callers use it to reject a duplicate before
   * spending shared per-identity budgets on it: a captured signed frame can be replayed
   * from fresh sockets, so charging the victim's bucket would otherwise let a third
   * party drain an honest peer's tokens. A stale entry that was not pruned yet can only
   * match the same (nodeId, nonce) pair, which is itself either the original message or
   * a replay, so returning true early stays fail-closed.
   */
  has(message) {
    if (!validReplayKeyParts(message)) return false;
    return this.seen.has(`${message.nodeId}:${message.nonce}`);
  }
  accept(message, now = Date.now()) {
    // Replay expiry arithmetic must remain representable. Huge but finite injected
    // clocks can overflow `now + ttlMs` to Infinity, pinning entries forever.
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(now + this.ttlMs)) return false;
    this.#prune(now);
    // Same nodeId/nonce formats verifyPeerMessage and restore() require:
    // unbounded parts would store arbitrarily large keys (count cap alone
    // does not bound memory) and produce snapshots restore() then rejects.
    if (!validReplayKeyParts(message)) return false;
    const key = `${message.nodeId}:${message.nonce}`;
    if (this.seen.has(key) || this.seen.size >= this.maxEntries) return false;
    if (this.peerCounts && (this.peerCounts.get(message.nodeId) ?? 0) >= this.maxEntriesPerPeer) return false;
    const expires = now + this.ttlMs;
    this.seen.set(key, expires); this.#pushExpiry({ key, expires });
    if (this.peerCounts) this.peerCounts.set(message.nodeId, (this.peerCounts.get(message.nodeId) ?? 0) + 1);
    return true;
  }
  /**
   * Serializable snapshot of unexpired entries (B9), so a caller that owns
   * process lifecycle can persist replay state across a restart inside the
   * timestamp window instead of silently reopening it. The guard itself
   * does no I/O: where/when to persist (shutdown hook, periodic checkpoint,
   * fsync policy) is a deployment decision. Entries carry only
   * nodeId:nonce keys and expiry times, never payloads.
   */
  snapshot(now = Date.now()) {
    if (!Number.isSafeInteger(now)) throw new RangeError('Invalid replay snapshot clock');
    this.#prune(now);
    return Object.freeze({ version: 1, entries: Object.freeze([...this.seen.entries()].map(([key, expires]) => Object.freeze([key, expires]))) });
  }
  /**
   * Restores a snapshot into an empty guard at startup. Fails closed on any
   * malformed, duplicate, over-capacity or implausibly long-lived entry:
   * a tampered state file must not pin the cache or extend replay windows.
   * Already-expired entries are dropped. Returns the restored count.
   */
  restore(state, now = Date.now()) {
    if (this.seen.size > 0) throw new Error('Replay guard restore requires an empty guard');
    if (!Number.isSafeInteger(now) || !state || state.version !== 1 || !Array.isArray(state.entries) ||
      state.entries.length > this.maxEntries) throw new TypeError('Invalid replay guard snapshot');
    const restored = new Map();
    for (const entry of state.entries) {
      if (!Array.isArray(entry) || entry.length !== 2 ||
        typeof entry[0] !== 'string' || !/^[a-f0-9]{64}:[a-f0-9]{32,128}$/.test(entry[0]) ||
        !Number.isSafeInteger(entry[1]) || entry[1] > now + this.ttlMs || restored.has(entry[0])) {
        throw new TypeError('Invalid replay guard snapshot entry');
      }
      if (entry[1] > now) restored.set(entry[0], entry[1]);
    }
    if (this.peerCounts) {
      for (const key of restored.keys()) {
        const peer = key.slice(0, 64); const count = (this.peerCounts.get(peer) ?? 0) + 1;
        if (count > this.maxEntriesPerPeer) { this.peerCounts.clear(); throw new TypeError('Invalid replay guard snapshot entry'); }
        this.peerCounts.set(peer, count);
      }
    }
    for (const [key, expires] of restored) { this.seen.set(key, expires); this.#pushExpiry({ key, expires }); }
    return restored.size;
  }
}

/** Per-peer token bucket for admission control; not a substitute for network-wide DDoS protection. */
export class PeerRateLimiter {
  constructor(options = {}) {
    const known = ['capacity', 'refillPerSecond', 'now', 'maxPeers', 'idleTtlMs'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown rate limiter option');
    const { capacity = 20, refillPerSecond = 5, now = () => Date.now(), maxPeers = 10_000, idleTtlMs = 300_000 } = options;
    if (!Number.isFinite(capacity) || capacity < 1 || capacity > 1_000_000 || !Number.isFinite(refillPerSecond) || refillPerSecond < 0 || refillPerSecond > 1_000_000 || !Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > 1_000_000 || !Number.isSafeInteger(idleTtlMs) || idleTtlMs < 1 || idleTtlMs > 7 * 86_400_000) throw new RangeError('Invalid rate limits');
    this.capacity = capacity; this.refillPerMs = refillPerSecond / 1000; this.now = now; this.maxPeers = maxPeers; this.idleTtlMs = idleTtlMs; this.buckets = new Map();
  }
  /** Milliseconds until `cost` tokens are available for this peer (0 = now, Infinity = never refills). Does not consume. */
  retryAfterMs(peerId, cost = 1) {
    if (typeof peerId !== 'string' || !peerId || peerId.length > 256 || !Number.isFinite(cost) || cost <= 0 || cost > this.capacity) return Infinity;
    const bucket = this.buckets.get(peerId);
    if (!bucket) return 0;
    if (this.refillPerMs <= 0) return Infinity;
    const time = this.now();
    if (!Number.isFinite(time) || time < bucket.at) return Infinity;
    const tokens = Math.min(this.capacity, bucket.tokens + (time - bucket.at) * this.refillPerMs);
    return tokens >= cost ? 0 : Math.ceil((cost - tokens) / this.refillPerMs);
  }
  /** Remove per-peer state when its identity is no longer active (e.g. a closed socket). */
  forget(peerId) {
    if (typeof peerId !== 'string' || !peerId || peerId.length > 256) return false;
    return this.buckets.delete(peerId);
  }
  /** Restore a token when an admitted operation is cancelled before it can be committed. */
  refund(peerId, cost = 1) {
    if (typeof peerId !== 'string' || !peerId || peerId.length > 256 ||
        !Number.isFinite(cost) || cost <= 0 || cost > this.capacity) return false;
    const time = this.now();
    if (!Number.isFinite(time)) return false;
    const old = this.buckets.get(peerId);
    if (!old || time < old.at) return false;
    const refilled = Math.min(this.capacity, old.tokens + (time - old.at) * this.refillPerMs);
    this.buckets.delete(peerId);
    this.buckets.set(peerId, {
      tokens: Math.min(this.capacity, refilled + cost),
      at: time,
      lastSeen: time,
    });
    return true;
  }
  allow(peerId, cost = 1) {
    if (typeof peerId !== 'string' || !peerId || peerId.length > 256 || !Number.isFinite(cost) || cost <= 0 || cost > this.capacity) return false;
    const time = this.now();
    // A broken injected clock must fail closed without corrupting token state.
    if (!Number.isFinite(time)) return false;
    // Sweep a bounded rotating batch: an untrusted peer can grow this map up to
    // maxPeers, so a full scan on every frame is O(maxPeers) CPU under churn.
    // Rotate live buckets to the end so repeated calls eventually inspect all entries,
    // without relying on wall-clock timestamps being monotonic.
    const sweep = [];
    for (const entry of this.buckets) {
      sweep.push(entry);
      if (sweep.length >= 64) break;
    }
    for (const [id, bucket] of sweep) {
      if (time - bucket.lastSeen >= this.idleTtlMs) this.buckets.delete(id);
      else {
        this.buckets.delete(id);
        this.buckets.set(id, bucket);
      }
    }
    let old = this.buckets.get(peerId);
    if (!old) {
      if (this.buckets.size >= this.maxPeers) return false; // Fail closed instead of evicting active peers under attack.
      old = { tokens: this.capacity, at: time, lastSeen: time };
    } else if (time < old.at) {
      // A wall-clock rollback must not move the bucket's refill baseline backwards.
      // Otherwise, when time catches up, the same interval can refill tokens twice.
      // Reject without mutation; retryAfterMs() also fails closed until time catches up.
      return false;
    }
    const tokens = Math.min(this.capacity, old.tokens + (time - old.at) * this.refillPerMs);
    this.buckets.delete(peerId);
    this.buckets.set(peerId, { tokens: tokens >= cost ? tokens - cost : tokens, at: time, lastSeen: time });
    return tokens >= cost;
  }
}

// --- Dual signature Ed25519+ML-DSA-65+ML-KEM-768 bound (cycle 2 of
// docs/HYBRID_PQ_EXTENSION_CYCLES.md). Default v1 sign/verify above are
// untouched; the dual verifier rejects v1 and the v1 verifier rejects
// v2 (version pin), so neither downgrades into the other. Both
// signatures cover the same canonical body binding protocol, nodeId
// and mlDsaKeyId; authenticity claim requires BOTH to verify.
const DUAL_PROTOCOL = 'zion-peer-message-v2-dual-ed25519-mldsa65-mlkem768';
const MLDSA_SIGNATURE_BYTES = 3309;
const DUAL_MESSAGE_FIELDS = ['version', 'nodeId', 'timestamp', 'nonce', 'payload',
  'publicKeyPem', 'signature', 'mlDsaPublicKeyPem', 'mlDsaKeyId', 'mlDsaSignature',
  'mlKemPublicKeyPem', 'mlKemKeyId'];
let mlDsaSupportCache = null;
export function isMlDsaSupported(probe) {
  if (probe !== undefined) {
    try { return probe() === true; } catch { return false; }
  }
  if (mlDsaSupportCache === null) {
    try {
      const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
      const data = Buffer.from(DUAL_PROTOCOL);
      const signature = sign(null, data, privateKey);
      mlDsaSupportCache = signature.length === MLDSA_SIGNATURE_BYTES &&
        verify(null, data, publicKey, signature);
    } catch { mlDsaSupportCache = false; }
  }
  return mlDsaSupportCache;
}
export function requireMlDsaSupport(probe) {
  if (!isMlDsaSupported(probe)) {
    throw Object.assign(
      new Error('Dual Ed25519+ML-DSA-65 signatures require a Node/OpenSSL runtime with ML-DSA support'),
      { code: 'ZION_MLDSA_UNSUPPORTED' });
  }
}
let mlKemSupportCache = null;
export function isMlKemSupported(probe) {
  if (probe !== undefined) {
    try { return probe() === true; } catch { return false; }
  }
  if (mlKemSupportCache === null) {
    try {
      const { publicKey } = generateKeyPairSync('ml-kem-768');
      mlKemSupportCache = publicKey.asymmetricKeyType === 'ml-kem-768';
    } catch { mlKemSupportCache = false; }
  }
  return mlKemSupportCache;
}
export function requireMlKemSupport(probe) {
  if (!isMlKemSupported(probe)) {
    throw Object.assign(
      new Error('Hybrid Ed25519+ML-DSA-65+ML-KEM-768 requires a Node/OpenSSL runtime with ML-KEM support'),
      { code: 'ZION_MLKEM_UNSUPPORTED' });
  }
}
const spkiId = publicKey => createHash('sha256')
  .update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');

/** Ed25519 node identity (nodeId unchanged) plus ML-DSA-65 and ML-KEM-768 pairs.
 *  Runtime without either PQ primitive throws; never degrades to classical. */
export function createDualNodeIdentity() {
  requireMlDsaSupport();
  requireMlKemSupport();
  const classical = createNodeIdentity();
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const kem = generateKeyPairSync('ml-kem-768');
  return Object.freeze({
    ...classical,
    mlDsaPublicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    mlDsaPrivateKey: privateKey,
    mlDsaKeyId: spkiId(publicKey),
    mlKemPublicKeyPem: kem.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    mlKemPrivateKey: kem.privateKey,
    mlKemKeyId: spkiId(kem.publicKey),
    hybrid: 'ed25519+ml-dsa-65+ml-kem-768',
  });
}

/** True only for a complete hybrid identity; classical-only returns false. */
export function isHybridNodeIdentity(identity) {
  try {
    return identity?.privateKey?.asymmetricKeyType === 'ed25519' &&
      identity?.mlDsaPrivateKey?.asymmetricKeyType === 'ml-dsa-65' &&
      identity?.mlKemPrivateKey?.asymmetricKeyType === 'ml-kem-768' &&
      typeof identity.publicKeyPem === 'string' &&
      typeof identity.mlDsaPublicKeyPem === 'string' &&
      typeof identity.mlKemPublicKeyPem === 'string' &&
      NODE_ID.test(identity.nodeId ?? '') &&
      NODE_ID.test(identity.mlDsaKeyId ?? '') &&
      NODE_ID.test(identity.mlKemKeyId ?? '') &&
      spkiId(createPublicKey(identity.publicKeyPem)) === identity.nodeId &&
      spkiId(createPublicKey(identity.mlDsaPublicKeyPem)) === identity.mlDsaKeyId &&
      spkiId(createPublicKey(identity.mlKemPublicKeyPem)) === identity.mlKemKeyId;
  } catch { return false; }
}

function dualBody({ nodeId, mlDsaKeyId, mlKemKeyId, timestamp, nonce, payload }) {
  return { version: 2, protocol: DUAL_PROTOCOL, nodeId, mlDsaKeyId, mlKemKeyId, timestamp, nonce, payload };
}

export function signPeerMessageDual(identity, payload, { now = Date.now(), nonce = randomBytes(16).toString('hex') } = {}) {
  requireMlDsaSupport();
  requireMlKemSupport();
  if (!isHybridNodeIdentity(identity)) {
    throw new TypeError('Invalid dual node identity: complete Ed25519+ML-DSA-65+ML-KEM-768 hybrid required; classical-only identity cannot sign');
  }
  // Refuse to mint an envelope strict verification would reject: ids
  // must derive from the presented public keys, keys from the privates.
  if (spkiId(createPublicKey(identity.privateKey)) !== identity.nodeId ||
      spkiId(createPublicKey(identity.mlDsaPrivateKey)) !== identity.mlDsaKeyId ||
      spkiId(createPublicKey(identity.mlKemPrivateKey)) !== identity.mlKemKeyId) {
    throw new TypeError('Dual node identity key mismatch');
  }
  if (!Number.isSafeInteger(now)) throw new TypeError('Invalid timestamp');
  if (typeof nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(nonce)) throw new TypeError('Invalid nonce');
  const body = dualBody({ nodeId: identity.nodeId, mlDsaKeyId: identity.mlDsaKeyId, mlKemKeyId: identity.mlKemKeyId,
    timestamp: now, nonce, payload });
  const bytes = Buffer.from(canonical(body));
  if (bytes.length > MAX_MESSAGE_BYTES) throw new RangeError('Protocol message too large');
  return Object.freeze({
    version: 2, nodeId: identity.nodeId, timestamp: now, nonce, payload,
    publicKeyPem: identity.publicKeyPem,
    signature: sign(null, bytes, identity.privateKey).toString('base64'),
    mlDsaPublicKeyPem: identity.mlDsaPublicKeyPem,
    mlDsaKeyId: identity.mlDsaKeyId,
    mlDsaSignature: sign(null, bytes, identity.mlDsaPrivateKey).toString('base64'),
    mlKemPublicKeyPem: identity.mlKemPublicKeyPem,
    mlKemKeyId: identity.mlKemKeyId,
  });
}

/** Dual/hybrid wire frame (newline-terminated), mirroring signPeerFrame. */
export function signPeerFrameDual(identity, payload, { now = Date.now(), nonce = randomBytes(16).toString('hex'), maxPayloadBytes = Infinity, payloadTooLargeMessage = 'Protocol message too large' } = {}) {
  if (!(maxPayloadBytes === Infinity || (Number.isSafeInteger(maxPayloadBytes) && maxPayloadBytes >= 1))) throw new TypeError('Invalid payload size limit');
  const payloadBytes = Buffer.byteLength(canonical(payload));
  if (payloadBytes > maxPayloadBytes) throw new RangeError(payloadTooLargeMessage);
  const message = signPeerMessageDual(identity, payload, { now, nonce });
  const frame = Buffer.from(`${JSON.stringify(message)}\n`);
  if (frame.length > MAX_MESSAGE_BYTES) throw new RangeError('Protocol message too large');
  return Object.freeze({ frame, payloadBytes });
}

/** Dual verification: exact fields, pinned key types, BOTH signatures. */
export function verifyPeerMessageDual(message, { now = Date.now(), maxClockSkewMs = 120_000,
    maxBytes = MAX_MESSAGE_BYTES, expectedMlDsaKeyId, expectedMlKemKeyId } = {}) {
  try {
    if (!Number.isFinite(now)) return { ok: false, reason: 'invalid-clock' };
    if (!Number.isFinite(maxClockSkewMs) || maxClockSkewMs < 0 ||
        !Number.isSafeInteger(maxBytes) || maxBytes < 1 ||
        (expectedMlDsaKeyId !== undefined && !/^[a-f0-9]{64}$/.test(expectedMlDsaKeyId)) ||
        (expectedMlKemKeyId !== undefined && !/^[a-f0-9]{64}$/.test(expectedMlKemKeyId))) {
      return { ok: false, reason: 'invalid-verification-options' };
    }
    if (!message || typeof message !== 'object' || Array.isArray(message) ||
        Reflect.ownKeys(message).length !== DUAL_MESSAGE_FIELDS.length ||
        Reflect.ownKeys(message).some(k => !DUAL_MESSAGE_FIELDS.includes(k)) ||
        message.version !== 2 || typeof message.nodeId !== 'string' || !NODE_ID.test(message.nodeId) ||
        typeof message.mlDsaKeyId !== 'string' || !NODE_ID.test(message.mlDsaKeyId) ||
        typeof message.mlKemKeyId !== 'string' || !NODE_ID.test(message.mlKemKeyId)) {
      // Missing any hybrid component is a downgrade attempt, not a fallback.
      return { ok: false, reason: 'pq-downgrade-rejected' };
    }
    if (expectedMlDsaKeyId !== undefined && message.mlDsaKeyId !== expectedMlDsaKeyId) {
      return { ok: false, reason: 'identity-mismatch' };
    }
    if (expectedMlKemKeyId !== undefined && message.mlKemKeyId !== expectedMlKemKeyId) {
      return { ok: false, reason: 'identity-mismatch' };
    }
    if (typeof message.timestamp !== 'number' || !Number.isSafeInteger(message.timestamp) ||
        Math.abs(now - message.timestamp) > maxClockSkewMs) return { ok: false, reason: 'stale-timestamp' };
    if (typeof message.nonce !== 'string' || !NONCE.test(message.nonce)) return { ok: false, reason: 'invalid-nonce' };
    if (typeof message.publicKeyPem !== 'string' || message.publicKeyPem.length > 512 ||
        typeof message.mlDsaPublicKeyPem !== 'string' || message.mlDsaPublicKeyPem.length > 4096 ||
        typeof message.signature !== 'string' || message.signature.length > 128 ||
        typeof message.mlDsaSignature !== 'string' || message.mlDsaSignature.length > 4420 ||
        typeof message.mlKemPublicKeyPem !== 'string' || message.mlKemPublicKeyPem.length > 4096 ||
        !message.payload || typeof message.payload !== 'object') {
      return { ok: false, reason: 'invalid-envelope' };
    }
    const edSignature = Buffer.from(message.signature, 'base64');
    const mlDsaSignature = Buffer.from(message.mlDsaSignature, 'base64');
    if (edSignature.length !== 64 || edSignature.toString('base64') !== message.signature ||
        mlDsaSignature.length !== MLDSA_SIGNATURE_BYTES ||
        mlDsaSignature.toString('base64') !== message.mlDsaSignature) {
      return { ok: false, reason: 'invalid-envelope' };
    }
    const publicKey = createPublicKey(message.publicKeyPem);
    const mlDsaPublicKey = createPublicKey(message.mlDsaPublicKeyPem);
    const mlKemPublicKey = createPublicKey(message.mlKemPublicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519' ||
        mlDsaPublicKey.asymmetricKeyType !== 'ml-dsa-65' ||
        mlKemPublicKey.asymmetricKeyType !== 'ml-kem-768') return { ok: false, reason: 'pq-downgrade-rejected' };
    if (spkiId(publicKey) !== message.nodeId ||
        spkiId(mlDsaPublicKey) !== message.mlDsaKeyId ||
        spkiId(mlKemPublicKey) !== message.mlKemKeyId) return { ok: false, reason: 'identity-mismatch' };
    const bytes = Buffer.from(canonical(dualBody(message)));
    if (bytes.length > maxBytes) return { ok: false, reason: 'message-too-large' };
    if (!verify(null, bytes, publicKey, edSignature)) return { ok: false, reason: 'bad-signature' };
    if (!verify(null, bytes, mlDsaPublicKey, mlDsaSignature)) return { ok: false, reason: 'bad-mldsa-signature' };
    return { ok: true, dual: true, nodeId: message.nodeId, mlDsaKeyId: message.mlDsaKeyId, mlKemKeyId: message.mlKemKeyId,
      payload: message.payload, payloadBytes: Buffer.byteLength(canonical(message.payload)) };
  } catch { return { ok: false, reason: 'malformed-message' }; }
}

// --- ML-KEM-768 handshake encapsulation (issue #262, follow-up to #261).
// The dual envelope above only *binds* the ML-KEM public key; here the
// ACK sender encapsulates to the peer's bound ML-KEM-768 key and proves
// possession of the derived session key with an HMAC confirmation over
// the handshake transcript (network, both nodeIds, both nonces, TLS
// channel binding, both ML-KEM key ids). ML-KEM decapsulation of a
// tampered ciphertext yields an unrelated secret (implicit rejection),
// so the confirmation check is what makes tampering fail closed: no
// confirmation match, no authenticated session, no classical fallback.

export const MLKEM768_CIPHERTEXT_BYTES = 1088;
const KEM_TRANSCRIPT_FIELDS = ['networkId', 'senderNodeId', 'recipientNodeId',
  'senderNonce', 'recipientNonce', 'channelBinding',
  'senderMlKemKeyId', 'recipientMlKemKeyId'];
function kemTranscriptBytes(transcript) {
  if (!transcript || typeof transcript !== 'object' || Array.isArray(transcript) ||
      Reflect.ownKeys(transcript).length !== KEM_TRANSCRIPT_FIELDS.length ||
      Reflect.ownKeys(transcript).some(k => !KEM_TRANSCRIPT_FIELDS.includes(k)) ||
      typeof transcript.networkId !== 'string' || !transcript.networkId ||
      transcript.networkId.length > 256 ||
      !NODE_ID.test(transcript.senderNodeId ?? '') ||
      !NODE_ID.test(transcript.recipientNodeId ?? '') ||
      transcript.senderNodeId === transcript.recipientNodeId ||
      !/^[a-f0-9]{64}$/.test(transcript.senderNonce ?? '') ||
      !/^[a-f0-9]{64}$/.test(transcript.recipientNonce ?? '') ||
      transcript.senderNonce === transcript.recipientNonce ||
      !(transcript.channelBinding === null ||
        /^[a-f0-9]{64}$/.test(transcript.channelBinding ?? '')) ||
      !NODE_ID.test(transcript.senderMlKemKeyId ?? '') ||
      !NODE_ID.test(transcript.recipientMlKemKeyId ?? '')) {
    throw new TypeError('Invalid ML-KEM handshake transcript');
  }
  return Buffer.from(canonical({ protocol: 'zion-mlkem768-handshake-v1', ...transcript }));
}
function kemSessionKey(sharedSecret, transcriptBytes) {
  const salt = createHash('sha256').update(transcriptBytes).digest();
  return Buffer.from(hkdfSync('sha256', sharedSecret, salt,
    'zion-mlkem768-session-v1', 32));
}
function kemConfirmation(sessionKey, transcriptBytes) {
  return createHmac('sha256', sessionKey)
    .update('zion-mlkem768-confirm-v1:').update(transcriptBytes)
    .digest('hex');
}

/**
 * Encapsulate to the recipient's bound ML-KEM-768 public key.
 * Returns the wire ciphertext (base64), the transcript confirmation,
 * and the derived session key (never sent). Throws on any mismatch
 * between the presented key, its key id, and the transcript.
 */
export function encapsulateMlKemHandshake({ recipientMlKemPublicKeyPem, transcript } = {}) {
  requireMlKemSupport();
  const transcriptBytes = kemTranscriptBytes(transcript);
  let recipientKey;
  try { recipientKey = createPublicKey(recipientMlKemPublicKeyPem); }
  catch { throw new TypeError('Invalid recipient ML-KEM public key'); }
  if (recipientKey.asymmetricKeyType !== 'ml-kem-768' ||
      spkiId(recipientKey) !== transcript.recipientMlKemKeyId) {
    throw new TypeError('Recipient ML-KEM key does not match transcript key id');
  }
  const { sharedKey, ciphertext } = encapsulate(recipientKey);
  if (ciphertext.length !== MLKEM768_CIPHERTEXT_BYTES || sharedKey.length !== 32) {
    throw new Error('ML-KEM-768 encapsulation produced unexpected sizes');
  }
  const sessionKey = kemSessionKey(sharedKey, transcriptBytes);
  return Object.freeze({
    ciphertext: ciphertext.toString('base64'),
    confirmation: kemConfirmation(sessionKey, transcriptBytes),
    sessionKey,
  });
}

/**
 * Decapsulate with the local hybrid identity and verify the sender's
 * confirmation. Fail-closed result object; a tampered/missing
 * ciphertext or confirmation never yields a session key.
 */
export function decapsulateMlKemHandshake({ identity, ciphertext, confirmation, transcript } = {}) {
  try {
    requireMlKemSupport();
    if (!isHybridNodeIdentity(identity)) {
      return { ok: false, reason: 'pq-kem-identity-required' };
    }
    const transcriptBytes = kemTranscriptBytes(transcript);
    if (transcript.recipientNodeId !== identity.nodeId ||
        transcript.recipientMlKemKeyId !== identity.mlKemKeyId) {
      return { ok: false, reason: 'pq-kem-transcript-mismatch' };
    }
    if (typeof ciphertext !== 'string' || typeof confirmation !== 'string' ||
        !/^[a-f0-9]{64}$/.test(confirmation)) {
      return { ok: false, reason: 'pq-kem-missing' };
    }
    const ciphertextBytes = Buffer.from(ciphertext, 'base64');
    if (ciphertextBytes.length !== MLKEM768_CIPHERTEXT_BYTES ||
        ciphertextBytes.toString('base64') !== ciphertext) {
      return { ok: false, reason: 'pq-kem-ciphertext-invalid' };
    }
    const sharedSecret = decapsulate(identity.mlKemPrivateKey, ciphertextBytes);
    if (sharedSecret.length !== 32) return { ok: false, reason: 'pq-kem-failed' };
    const sessionKey = kemSessionKey(sharedSecret, transcriptBytes);
    const expected = Buffer.from(kemConfirmation(sessionKey, transcriptBytes), 'hex');
    const presented = Buffer.from(confirmation, 'hex');
    if (!timingSafeEqual(expected, presented)) {
      return { ok: false, reason: 'pq-kem-confirmation-mismatch' };
    }
    return { ok: true, sessionKey };
  } catch { return { ok: false, reason: 'pq-kem-failed' }; }
}

// Frame-level AEAD keyed by the ML-KEM-768 session secret (issue #262).
// The genesis document already pins crypto.aead to AES-256-GCM, so the
// algorithm is not negotiated. Each handshake direction yields one
// session key (encapsulator -> decapsulator); that key is already bound
// to the full transcript -- network, both nodeIds, both nonces, both
// ML-KEM key ids and the TLS exporter channel binding -- through the
// HKDF salt in kemSessionKey, so the exporter is mixed in exactly once
// and is not re-mixed here. From it we derive a per-direction AEAD key
// and a 4-byte nonce prefix; the GCM nonce is prefix || uint64BE(seq)
// with seq counting from 0, so a nonce can never repeat under one key.
// The signed dual envelope travels inside the AEAD plaintext unchanged:
// signatures keep authenticating the sender, AEAD adds confidentiality
// and replay fencing on top of (not instead of) mTLS. AAD binds the
// envelope to protocol, network, sender, recipient and seq, so a frame
// cannot be reflected to the opposite direction or another session.
// Receivers keep a 1024-frame anti-replay window and only mark a seq
// after the GCM tag verifies, so forged frames cannot burn seqs.
// Seq is capped at 2^32-1 per direction; a session that would exceed
// it must reconnect and re-handshake (fresh KEM secret) instead of
// wrapping the counter.

export const PEER_FRAME_AEAD_CAPABILITY = 'aead-v1';
export const PEER_FRAME_AEAD_MAX_SEQ = 0xffffffff;
const AEAD_REPLAY_WINDOW = 1024;
const AEAD_TAG_BYTES = 16;
export const PEER_FRAME_AEAD_PREFIX = '{"zionAead":1,';

export class PeerFrameAeadChannel {
  #key; #noncePrefix; #aadPrefix;
  #nextSeq = 0; #highestReceived = -1; #receivedWindow = 0n;
  #closed = false;

  constructor({ sessionKey, networkId, senderNodeId, recipientNodeId } = {}) {
    if (!Buffer.isBuffer(sessionKey) || sessionKey.length !== 32 ||
        typeof networkId !== 'string' || !networkId || networkId.length > 256 ||
        !NODE_ID.test(senderNodeId ?? '') ||
        !NODE_ID.test(recipientNodeId ?? '') ||
        senderNodeId === recipientNodeId) {
      throw new TypeError('Invalid frame AEAD channel context');
    }
    const context = canonical({ protocol: 'zion-aead-v1', networkId,
      senderNodeId, recipientNodeId });
    const salt = createHash('sha256').update(context).digest();
    this.#key = Buffer.from(hkdfSync('sha256', sessionKey, salt,
      'zion-aead-v1-key', 32));
    this.#noncePrefix = Buffer.from(hkdfSync('sha256', sessionKey, salt,
      'zion-aead-v1-nonce-prefix', 4));
    this.#aadPrefix = Buffer.from(`${context}:`);
  }

  get nextSeq() { return this.#nextSeq; }
  get highestReceivedSeq() { return this.#highestReceived; }

  #nonce(seq) {
    const nonce = Buffer.alloc(12);
    this.#noncePrefix.copy(nonce, 0);
    nonce.writeBigUInt64BE(BigInt(seq), 4);
    return nonce;
  }

  #aad(seq) {
    return Buffer.concat([this.#aadPrefix, Buffer.from(String(seq))]);
  }

  /** Exact wire length (envelope JSON + newline) seal() will produce
   *  for a plaintext of this size at the next seq, so callers can
   *  enforce frame limits before consuming a seq. */
  sealedLength(plaintextBytes) {
    if (!Number.isSafeInteger(plaintextBytes) || plaintextBytes < 1) {
      throw new TypeError('Invalid plaintext size');
    }
    const ctBase64 = 4 * Math.ceil((plaintextBytes + AEAD_TAG_BYTES) / 3);
    return PEER_FRAME_AEAD_PREFIX.length +
      `"seq":${this.#nextSeq},"ct":"`.length + ctBase64 + '"}\n'.length;
  }

  /** Seal one signed frame (without its trailing newline). Returns the
   *  newline-terminated wire frame. Throws when the seq budget is
   *  exhausted or the channel was zeroized: never wraps, never falls
   *  back to cleartext. */
  seal(plaintext) {
    if (this.#closed) throw new Error('Frame AEAD channel is closed');
    if (!Buffer.isBuffer(plaintext) || plaintext.length < 1 ||
        plaintext.length > MAX_MESSAGE_BYTES) {
      throw new TypeError('Invalid frame plaintext');
    }
    if (this.#nextSeq > PEER_FRAME_AEAD_MAX_SEQ) {
      throw new Error('Frame AEAD sequence exhausted; reconnect required');
    }
    const seq = this.#nextSeq;
    const cipher = createCipheriv('aes-256-gcm', this.#key, this.#nonce(seq));
    cipher.setAAD(this.#aad(seq));
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final(),
      cipher.getAuthTag()]);
    this.#nextSeq = seq + 1;
    return Buffer.from(`${PEER_FRAME_AEAD_PREFIX}"seq":${seq},` +
      `"ct":"${ct.toString('base64')}"}\n`);
  }

  #replaySeen(seq) {
    if (seq > this.#highestReceived) return false;
    const diff = this.#highestReceived - seq;
    if (diff >= AEAD_REPLAY_WINDOW) return true;
    return ((this.#receivedWindow >> BigInt(diff)) & 1n) === 1n;
  }

  #markReceived(seq) {
    if (seq > this.#highestReceived) {
      const shift = seq - this.#highestReceived;
      this.#receivedWindow = shift >= AEAD_REPLAY_WINDOW
        ? 1n
        : ((this.#receivedWindow << BigInt(shift)) | 1n) &
          ((1n << BigInt(AEAD_REPLAY_WINDOW)) - 1n);
      this.#highestReceived = seq;
    } else {
      this.#receivedWindow |= 1n << BigInt(this.#highestReceived - seq);
    }
  }

  /** Open one wire frame (without trailing newline). Returns the
   *  plaintext signed frame, or null on any malformation, tag failure
   *  or replay: fail closed, no partial plaintext, no seq burned by
   *  unauthenticated input. */
  open(frame) {
    try {
      if (this.#closed || !Buffer.isBuffer(frame) || frame.length < 1) {
        return null;
      }
      const envelope = JSON.parse(frame.toString('utf8'));
      if (!envelope || typeof envelope !== 'object' ||
          Array.isArray(envelope) ||
          Reflect.ownKeys(envelope).length !== 3 ||
          envelope.zionAead !== 1 ||
          !Number.isSafeInteger(envelope.seq) || envelope.seq < 0 ||
          envelope.seq > PEER_FRAME_AEAD_MAX_SEQ ||
          typeof envelope.ct !== 'string') return null;
      const ct = Buffer.from(envelope.ct, 'base64');
      if (ct.length < AEAD_TAG_BYTES + 1 ||
          ct.length > MAX_MESSAGE_BYTES + AEAD_TAG_BYTES ||
          ct.toString('base64') !== envelope.ct) return null;
      if (this.#replaySeen(envelope.seq)) return null;
      const decipher = createDecipheriv('aes-256-gcm', this.#key,
        this.#nonce(envelope.seq));
      decipher.setAAD(this.#aad(envelope.seq));
      decipher.setAuthTag(ct.subarray(ct.length - AEAD_TAG_BYTES));
      const plaintext = Buffer.concat([
        decipher.update(ct.subarray(0, ct.length - AEAD_TAG_BYTES)),
        decipher.final()]);
      this.#markReceived(envelope.seq);
      return plaintext;
    } catch { return null; }
  }

  /** Zeroize key material; the channel refuses all further use. */
  zeroize() {
    this.#key.fill(0);
    this.#noncePrefix.fill(0);
    this.#receivedWindow = 0n;
    this.#closed = true;
  }
}

/** Serializable hybrid identity (private PEMs included: secret material,
 *  for operator-owned files/stdin config only, never argv/logs/repo). */
export function serializeHybridIdentity(identity) {
  if (!isHybridNodeIdentity(identity)) {
    throw new TypeError('Complete hybrid identity required to serialize');
  }
  const priv = k => k.export({ type: 'pkcs8', format: 'pem' }).toString();
  return Object.freeze({
    nodeId: identity.nodeId, publicKeyPem: identity.publicKeyPem,
    privateKeyPem: priv(identity.privateKey),
    mlDsaPublicKeyPem: identity.mlDsaPublicKeyPem,
    mlDsaPrivateKeyPem: priv(identity.mlDsaPrivateKey),
    mlDsaKeyId: identity.mlDsaKeyId,
    mlKemPublicKeyPem: identity.mlKemPublicKeyPem,
    mlKemPrivateKeyPem: priv(identity.mlKemPrivateKey),
    mlKemKeyId: identity.mlKemKeyId,
  });
}

/** Rebuild a hybrid identity from its three private-key PEMs, deriving
 *  every public key/id from the private material (presented ids are
 *  never trusted). Throws on wrong key types or unsupported runtime. */
export function hybridIdentityFromPrivateKeyPems(
  { privateKeyPem, mlDsaPrivateKeyPem, mlKemPrivateKeyPem } = {}) {
  requireMlDsaSupport();
  requireMlKemSupport();
  const load = (pem, type, label) => {
    let key;
    try { key = createPrivateKey(pem); }
    catch { throw new TypeError(`${label} must be a ${type} private key PEM`); }
    if (key.asymmetricKeyType !== type) {
      throw new TypeError(`${label} must be a ${type} private key`);
    }
    return key;
  };
  const privateKey = load(privateKeyPem, 'ed25519', 'identityKey');
  const mlDsaPrivateKey = load(mlDsaPrivateKeyPem, 'ml-dsa-65', 'mlDsaIdentityKey');
  const mlKemPrivateKey = load(mlKemPrivateKeyPem, 'ml-kem-768', 'mlKemIdentityKey');
  const pub = k => createPublicKey(k);
  const pem = k => pub(k).export({ type: 'spki', format: 'pem' }).toString();
  const identity = Object.freeze({
    nodeId: spkiId(pub(privateKey)), publicKeyPem: pem(privateKey),
    privateKey,
    mlDsaPublicKeyPem: pem(mlDsaPrivateKey), mlDsaPrivateKey,
    mlDsaKeyId: spkiId(pub(mlDsaPrivateKey)),
    mlKemPublicKeyPem: pem(mlKemPrivateKey), mlKemPrivateKey,
    mlKemKeyId: spkiId(pub(mlKemPrivateKey)),
    hybrid: 'ed25519+ml-dsa-65+ml-kem-768',
  });
  if (!isHybridNodeIdentity(identity)) {
    throw new TypeError('Hybrid identity reconstruction failed');
  }
  return identity;
}
