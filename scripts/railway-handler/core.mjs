// Zion Railway edge handler — core (standalone, zero dependencies).
//
// Interoperability facts taken from LU9DI/zion main 8e5bce3 by reading
// docs/source as text only (README, src/peer-transport.js,
// src/peer-security.js, src/protocol-operation-validator.js):
//   - newline-framed JSON signed envelopes, max frame 256 KiB
//   - envelope v1 {version,nodeId,timestamp,nonce,payload,publicKeyPem,signature}
//   - Ed25519 signature over canonical JSON of {version,nodeId,timestamp,nonce,payload}
//   - nodeId = sha256(SPKI DER of the Ed25519 public key), hex64
//   - default operation types: PING PONG STORE_CHUNK GET_CHUNK CHUNK_DATA
//     MANIFEST STORE_REQUEST STORE_RECEIPT STORE_REJECTED
//   - PING/PONG payload is exactly {type, nonce}
//   - remote binding requires a trustedPeerIds allowlist; plaintext is
//     loopback-only in the node transport (mutual TLS for remote peers)
//
// This module is NOT the Zion node and does NOT replace PeerTransport.
// It is the minimal Railway-facing edge: verify the signed envelope,
// enforce allowlist/replay/limits fail-closed, answer PING, and hand
// other operations to an injected handler. No CA/genesis material lives
// here; identity/genesis are injected by file path at deploy time.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const MAX_FRAME_BYTES = 256 * 1024;
export const DEFAULT_TYPES = new Set([
  'PING', 'PONG', 'STORE_CHUNK', 'GET_CHUNK', 'CHUNK_DATA', 'MANIFEST',
  'STORE_REQUEST', 'STORE_RECEIPT', 'STORE_REJECTED',
]);
const NODE_ID = /^[a-f0-9]{64}$/;
const NONCE = /^[a-f0-9]{32,128}$/;
const ENVELOPE_KEYS = ['version', 'nodeId', 'timestamp', 'nonce', 'payload', 'publicKeyPem', 'signature'];

export function canonical(value, depth = 0, budget = { nodes: 0 }) {
  if (depth > 32) throw new TypeError('nesting too deep');
  if (++budget.nodes > 10_000) throw new TypeError('too many nodes');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('non-finite number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v) => canonical(v, depth + 1, budget)).join(',')}]`;
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new TypeError('plain objects only');
    const keys = Object.keys(value).sort();
    if (Reflect.ownKeys(value).length !== keys.length) throw new TypeError('hidden fields forbidden');
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k], depth + 1, budget)}`).join(',')}}`;
  }
  throw new TypeError('unsupported value');
}

export function identityFromKeyPair(publicKey, privateKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return Object.freeze({
    nodeId: createHash('sha256').update(der).digest('hex'),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey,
  });
}

/** Ephemeral identity for local tests / smoke only. Never a CA/genesis identity. */
export function createEphemeralIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return identityFromKeyPair(publicKey, privateKey);
}

/** Load an Ed25519 PKCS8 PEM private key from a file outside the repo. Key material is never logged. */
export function loadIdentityFile(path) {
  const pem = readFileSync(path, 'utf8');
  const privateKey = createPrivateKey(pem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('identity key must be Ed25519');
  return identityFromKeyPair(createPublicKey(privateKey), privateKey);
}

export function signEnvelope(identity, payload, { now = Date.now(), nonce = randomBytes(16).toString('hex') } = {}) {
  if (!identity?.privateKey || !NODE_ID.test(identity.nodeId ?? '')) throw new TypeError('invalid identity');
  const body = { version: 1, nodeId: identity.nodeId, timestamp: now, nonce, payload };
  const bytes = Buffer.from(canonical(body));
  if (bytes.length > MAX_FRAME_BYTES) throw new RangeError('message too large');
  return Object.freeze({
    ...body,
    publicKeyPem: identity.publicKeyPem,
    signature: sign(null, bytes, identity.privateKey).toString('base64'),
  });
}

const exactKeys = (v, keys) => !!v && typeof v === 'object' && !Array.isArray(v)
  && Reflect.ownKeys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));

/** Verify shape, freshness, identity binding and Ed25519 signature. Replay/allowlist are separate gates. */
export function verifyEnvelope(message, { now = Date.now(), maxClockSkewMs = 120_000, allowedTypes = DEFAULT_TYPES } = {}) {
  try {
    if (!exactKeys(message, ENVELOPE_KEYS) || message.version !== 1) return { ok: false, reason: 'invalid-envelope' };
    if (!NODE_ID.test(message.nodeId ?? '')) return { ok: false, reason: 'invalid-envelope' };
    if (!Number.isSafeInteger(message.timestamp) || Math.abs(now - message.timestamp) > maxClockSkewMs) {
      return { ok: false, reason: 'stale-timestamp' };
    }
    if (!NONCE.test(message.nonce ?? '')) return { ok: false, reason: 'invalid-nonce' };
    if (typeof message.publicKeyPem !== 'string' || message.publicKeyPem.length > 512
      || typeof message.signature !== 'string' || message.signature.length > 128
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(message.signature)
      || Buffer.from(message.signature, 'base64').toString('base64') !== message.signature) {
      return { ok: false, reason: 'invalid-envelope' };
    }
    const payload = message.payload;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !allowedTypes.has(payload.type)) {
      return { ok: false, reason: 'unsupported-operation' };
    }
    if ((payload.type === 'PING' || payload.type === 'PONG')
      && !(exactKeys(payload, ['type', 'nonce']) && typeof payload.nonce === 'string'
        && payload.nonce.length > 0 && payload.nonce.length <= 128)) {
      return { ok: false, reason: 'invalid-ping-nonce' };
    }
    const publicKey = createPublicKey(message.publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519') return { ok: false, reason: 'invalid-key-type' };
    const derivedId = createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
    if (derivedId !== message.nodeId) return { ok: false, reason: 'identity-mismatch' };
    const body = {
      version: 1, nodeId: message.nodeId, timestamp: message.timestamp,
      nonce: message.nonce, payload,
    };
    const bytes = Buffer.from(canonical(body));
    if (bytes.length > MAX_FRAME_BYTES) return { ok: false, reason: 'message-too-large' };
    if (!verify(null, bytes, publicKey, Buffer.from(message.signature, 'base64'))) {
      return { ok: false, reason: 'bad-signature' };
    }
    return { ok: true, nodeId: derivedId, payload };
  } catch {
    return { ok: false, reason: 'malformed-message' };
  }
}

/** Bounded replay cache: entries are never evicted early; a full cache rejects (fail-closed). */
export class ReplayGuard {
  constructor({ ttlMs = 120_000, maxEntries = 10_000 } = {}) {
    this.ttlMs = ttlMs; this.maxEntries = maxEntries; this.seen = new Map();
  }
  accept(message, now = Date.now()) {
    if (!NODE_ID.test(message?.nodeId ?? '') || !NONCE.test(message?.nonce ?? '')) return false;
    for (const [key, expires] of this.seen) if (expires <= now) this.seen.delete(key);
    const key = `${message.nodeId}:${message.nonce}`;
    if (this.seen.has(key) || this.seen.size >= this.maxEntries) return false;
    this.seen.set(key, now + this.ttlMs);
    return true;
  }
}

/** Simple per-connection token bucket, checked before signature verification. */
export class TokenBucket {
  constructor({ capacity = 32, refillPerSecond = 10, now = () => Date.now() } = {}) {
    this.capacity = capacity; this.refill = refillPerSecond; this.now = now;
    this.tokens = capacity; this.last = now();
  }
  allow() {
    const t = this.now();
    this.tokens = Math.min(this.capacity, this.tokens + ((t - this.last) / 1000) * this.refill);
    this.last = t;
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
}

export const isLoopbackHost = (host) => host === '127.0.0.1' || host === '::1' || host === 'localhost';

/**
 * Parse + validate deploy config. Fail-closed rules:
 *  - non-loopback bind requires a trustedPeerIds allowlist, unless smokeOnly
 *    (PING-only, no operation dispatch) is explicitly enabled;
 *  - official mode additionally requires identity file + genesis file + hash pin;
 *  - genesis contents are never parsed or logged here, only sha256-pinned.
 */
export function parseConfig(env = process.env) {
  const mode = env.ZION_HANDLER_MODE ?? 'smoke';
  if (!['smoke', 'official'].includes(mode)) throw new TypeError('ZION_HANDLER_MODE must be smoke|official');
  const host = env.HOST ?? '127.0.0.1';
  const port = Number(env.PORT ?? 8080);
  const tcpPort = Number(env.ZION_TCP_PORT ?? 0);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new RangeError('invalid PORT');
  if (!Number.isInteger(tcpPort) || tcpPort < 0 || tcpPort > 65535) throw new RangeError('invalid ZION_TCP_PORT');
  const trustedPeerIds = (env.ZION_TRUSTED_PEER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  if (trustedPeerIds.some((id) => !NODE_ID.test(id))) throw new TypeError('ZION_TRUSTED_PEER_IDS must be comma-separated hex64 nodeIds');
  const smokeOnly = env.ZION_SMOKE_ONLY === '1';
  if (!isLoopbackHost(host) && trustedPeerIds.length === 0 && !smokeOnly) {
    throw new Error('non-loopback bind requires ZION_TRUSTED_PEER_IDS allowlist (or ZION_SMOKE_ONLY=1 for PING-only smoke)');
  }
  const identityFile = env.ZION_IDENTITY_KEY_FILE || null;
  const ephemeralIdentity = env.ZION_EPHEMERAL_IDENTITY === '1';
  const genesisFile = env.ZION_GENESIS_FILE || null;
  const genesisSha256 = env.ZION_GENESIS_SHA256 || null;
  if (genesisSha256 && !NODE_ID.test(genesisSha256)) throw new TypeError('ZION_GENESIS_SHA256 must be hex64');
  if (mode === 'official' && (!identityFile || !genesisFile || !genesisSha256 || trustedPeerIds.length === 0)) {
    throw new Error('official mode requires identity file + genesis file + genesis sha256 pin + trustedPeerIds allowlist');
  }
  if (mode === 'official' && ephemeralIdentity) throw new Error('ephemeral identity is forbidden in official mode');
  return Object.freeze({
    mode, host, port, tcpPort, trustedPeerIds: new Set(trustedPeerIds), smokeOnly,
    identityFile, ephemeralIdentity, genesisFile, genesisSha256,
    maxConnections: 64, maxQueuedPerConnection: 64, idleTimeoutMs: 60_000,
  });
}

/** Verify the genesis pin without parsing or logging its contents. Returns 'absent'|'pinned'. */
export function checkGenesisPin(config) {
  if (!config.genesisFile) return 'absent';
  const digest = createHash('sha256').update(readFileSync(config.genesisFile)).digest('hex');
  if (config.genesisSha256 && digest !== config.genesisSha256) throw new Error('genesis sha256 pin mismatch');
  return 'pinned';
}
