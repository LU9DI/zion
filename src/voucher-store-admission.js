import { createHash, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { erasureEncode, erasureDecode, ERASURE_DEFAULTS } from './erasure-coding.js';

// Opt-in voucher admission bound to erasure durability/repair. Default OFF
// and not wired into any transport: constructing this without
// { enabled: true } changes no existing behavior, and every mutating call
// on a disabled instance is rejected without state change. Enabled with an
// empty issuer allowlist fails closed (no issuer => no admission).
//
// Scope of the evidence this module can produce: in-process / loopback
// model with an injected shard transport (in-memory by default). It is not
// proof of public-network behavior, Sybil resistance against an actor with
// real vouchers, or availability of remote peers. Callers pass ciphertext
// envelopes, never plaintext (any k shards decode).
//
// Voucher (v2, scope 'store'): signed {version, id, subjectNodeId,
// quotaBytes, scope, issuedAt, expiresAt, nonce, issuerNodeId}. Redemption
// is synchronous, hence atomic in-process: all validation (allowlist,
// signature, expiry, scope, subject proof-of-possession, quota) happens
// before the nullifier is recorded, and the nullifier is recorded before
// the lease exists, so replay can never mint a second lease or credit.
// A multi-process deployment must move the nullifier+lease write into the
// transactional admission store; this module does not claim that.

const ID = /^[a-f0-9]{64}$/;
const HEX32 = /^[a-f0-9]{32}$/;
const CHALLENGE = /^[a-f0-9]{32,128}$/;
const MAX_KEY_PEM_CHARS = 512;
const MAX_LIFETIME_MS = 30 * 24 * 60 * 60_000;
const CLOCK_SKEW_MS = 120_000;
const MAX_DATA_BYTES = 4 * 1024 * 1024;
const SAMPLE_BYTES = 256; // hash-sample segment size for possession probes
const VOUCHER_FIELDS = ['version', 'id', 'subjectNodeId', 'quotaBytes', 'scope',
  'issuedAt', 'expiresAt', 'nonce', 'issuerNodeId', 'issuerPublicKeyPem', 'signature'];

export const STORE_VOUCHER_DEFAULTS = Object.freeze({
  enabled: false,
  leaseTtlMs: 7 * 24 * 60 * 60_000,
  maxQuotaBytes: 1024 * 1024 * 1024,
  repairWindowMs: 60 * 60_000,
  repairMaxPerWindow: 4,
  k: ERASURE_DEFAULTS.k,
  n: ERASURE_DEFAULTS.n,
});

const sha256 = value => createHash('sha256').update(value).digest('hex');
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function nodeIdFromKey(pem) {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('Peer identity must use Ed25519');
  return sha256(key.export({ type: 'spki', format: 'der' }));
}
function decodeSignature(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}
const canonicalVoucher = v => `zion/store-voucher/v2\n${JSON.stringify({
  version: v.version, id: v.id, subjectNodeId: v.subjectNodeId, quotaBytes: v.quotaBytes,
  scope: v.scope, issuedAt: v.issuedAt, expiresAt: v.expiresAt, nonce: v.nonce,
  issuerNodeId: v.issuerNodeId })}`;
const redemptionBytes = (voucherId, challenge) =>
  Buffer.from(`zion/store-voucher/redeem/v2\n${voucherId}\n${challenge}`);

/** Issuer mints a store-scope voucher for one subject key and byte quota. */
export function createStoreVoucher({ issuerIdentity, subjectNodeId, quotaBytes,
  issuedAt = Date.now(), expiresAt = issuedAt + 7 * 24 * 60 * 60_000, id, nonce } = {}) {
  if (!issuerIdentity?.privateKey || !ID.test(issuerIdentity.nodeId ?? '') ||
      !ID.test(subjectNodeId ?? '') || !Number.isSafeInteger(quotaBytes) || quotaBytes < 1 ||
      !Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(expiresAt) ||
      expiresAt <= issuedAt || expiresAt - issuedAt > MAX_LIFETIME_MS ||
      (id !== undefined && !HEX32.test(id)) || (nonce !== undefined && !HEX32.test(nonce)) ||
      typeof issuerIdentity.publicKeyPem !== 'string' ||
      issuerIdentity.publicKeyPem.length > MAX_KEY_PEM_CHARS) {
    throw new TypeError('Invalid store voucher fields');
  }
  if (nodeIdFromKey(issuerIdentity.publicKeyPem) !== issuerIdentity.nodeId ||
      issuerIdentity.privateKey.asymmetricKeyType !== 'ed25519' ||
      sha256(createPublicKey(issuerIdentity.privateKey).export({ type: 'spki', format: 'der' })) !== issuerIdentity.nodeId) {
    throw new TypeError('Issuer identity key mismatch');
  }
  const value = { version: 2, id: id ?? randomBytes(16).toString('hex'), subjectNodeId,
    quotaBytes, scope: 'store', issuedAt, expiresAt,
    nonce: nonce ?? randomBytes(16).toString('hex'), issuerNodeId: issuerIdentity.nodeId,
    issuerPublicKeyPem: issuerIdentity.publicKeyPem };
  return Object.freeze({ ...value,
    signature: sign(null, Buffer.from(canonicalVoucher(value)), issuerIdentity.privateKey).toString('base64') });
}

/** Subject proves possession of the voucher's subject key for one challenge. */
export function createRedemptionProof(identity, { voucherId, challenge } = {}) {
  if (!identity?.privateKey || !HEX32.test(voucherId ?? '') || !CHALLENGE.test(challenge ?? '')) {
    throw new TypeError('Invalid redemption proof fields');
  }
  return sign(null, redemptionBytes(voucherId, challenge), identity.privateKey).toString('base64');
}

const segmentDigests = data => {
  const digests = [];
  for (let offset = 0; offset < data.length; offset += SAMPLE_BYTES) {
    digests.push(sha256(data.subarray(offset, Math.min(data.length, offset + SAMPLE_BYTES))));
  }
  return digests;
};

export class VoucherStoreAdmission {
  constructor(options = {}) {
    const known = ['enabled', 'trustedIssuers', 'now', 'leaseTtlMs', 'maxQuotaBytes',
      'repairWindowMs', 'repairMaxPerWindow', 'transport'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(key => !known.includes(key))) {
      throw new TypeError('Unknown voucher store admission option');
    }
    const { enabled = false, trustedIssuers = [], now = () => Date.now(),
      leaseTtlMs = STORE_VOUCHER_DEFAULTS.leaseTtlMs,
      maxQuotaBytes = STORE_VOUCHER_DEFAULTS.maxQuotaBytes,
      repairWindowMs = STORE_VOUCHER_DEFAULTS.repairWindowMs,
      repairMaxPerWindow = STORE_VOUCHER_DEFAULTS.repairMaxPerWindow,
      transport = null } = options;
    if (typeof enabled !== 'boolean' || !Array.isArray(trustedIssuers) || trustedIssuers.length > 4096 ||
        typeof now !== 'function' ||
        !Number.isSafeInteger(leaseTtlMs) || leaseTtlMs < 1 ||
        !Number.isSafeInteger(maxQuotaBytes) || maxQuotaBytes < 1 ||
        !Number.isSafeInteger(repairWindowMs) || repairWindowMs < 1 ||
        !Number.isSafeInteger(repairMaxPerWindow) || repairMaxPerWindow < 1) {
      throw new TypeError('Invalid voucher store admission configuration');
    }
    // Allowlist entries are pinned {nodeId, publicKeyPem}; a voucher-carried
    // key that does not match the pinned key is rejected, so an allowlisted
    // nodeId cannot be impersonated with a fresh key.
    this.issuers = new Map();
    for (const issuer of trustedIssuers) {
      if (!issuer || !ID.test(issuer.nodeId ?? '') ||
          typeof issuer.publicKeyPem !== 'string' || issuer.publicKeyPem.length > MAX_KEY_PEM_CHARS) {
        throw new TypeError('Invalid trusted issuer');
      }
      let derived;
      try { derived = nodeIdFromKey(issuer.publicKeyPem); } catch { throw new TypeError('Invalid trusted issuer'); }
      if (derived !== issuer.nodeId) throw new TypeError('Trusted issuer key mismatch');
      this.issuers.set(issuer.nodeId, issuer.publicKeyPem);
    }
    if (transport !== null &&
        (typeof transport?.storeShard !== 'function' || typeof transport?.fetchShard !== 'function')) {
      throw new TypeError('Invalid shard transport');
    }
    this.enabled = enabled;
    this.now = now;
    this.leaseTtlMs = leaseTtlMs;
    this.maxQuotaBytes = maxQuotaBytes;
    this.repairWindowMs = repairWindowMs;
    this.repairMaxPerWindow = repairMaxPerWindow;
    this.nullifiers = new Set();
    this.leases = new Map(); // leaseId -> lease
    this.leaseBySubject = new Map(); // subjectNodeId -> leaseId (latest)
    this.manifests = new Map(); // manifestId -> manifest
    this.creditedSamples = new Set(); // manifestId:index:segment:nodeId
    this.repairAttempts = new Map(); // manifestId -> [timestamps]
    this.memory = new Map(); // nodeId -> Map key -> Buffer (default transport)
    this.unavailable = new Set(); // memory-transport holders dropped locally
    this.transport = transport ?? {
      storeShard: async ({ nodeId, manifestId, index, data }) => {
        if (this.unavailable.has(nodeId)) throw new Error('holder unavailable');
        if (!this.memory.has(nodeId)) this.memory.set(nodeId, new Map());
        const copy = Buffer.from(data);
        this.memory.get(nodeId).set(`${manifestId}:${index}`, copy);
        return { digest: sha256(copy) };
      },
      fetchShard: async (nodeId, { manifestId, index }) => {
        if (this.unavailable.has(nodeId)) throw new Error('holder unavailable');
        return this.memory.get(nodeId)?.get(`${manifestId}:${index}`) ?? null;
      },
      probeShard: async (nodeId, { manifestId, index, offset, length }) => {
        if (this.unavailable.has(nodeId)) throw new Error('holder unavailable');
        const data = this.memory.get(nodeId)?.get(`${manifestId}:${index}`);
        return data ? Buffer.from(data.subarray(offset, offset + length)) : null;
      },
      deleteShard: async (nodeId, { manifestId, index }) => {
        this.memory.get(nodeId)?.delete(`${manifestId}:${index}`);
      },
    };
  }

  /** Local simulation/eviction for the default in-memory transport only. */
  dropHolder(nodeId) {
    this.unavailable.add(nodeId);
    this.memory.delete(nodeId);
  }

  #timestamp() {
    const now = this.now();
    if (!Number.isSafeInteger(now) || now < 0) throw new TypeError('Invalid timestamp');
    return now;
  }

  #activeLease(subjectNodeId, now) {
    const lease = this.leases.get(this.leaseBySubject.get(subjectNodeId));
    return lease && lease.expiresAt > now ? lease : null;
  }

  isAdmitted(subjectNodeId) {
    return this.enabled && !!this.#activeLease(subjectNodeId, this.#timestamp());
  }

  /**
   * Redeem a voucher into a lease {quotaBytes, usedBytes, creditedBytes,
   * expiresAt/ttlMs, shards}. Synchronous and atomic in-process: every
   * rejection leaves nullifiers, leases and quota untouched.
   */
  redeem({ voucher, subjectPublicKeyPem, challenge, proof, requestedBytes, failureDomain } = {}) {
    const reject = reason => Object.freeze({ ok: false, reason });
    if (!this.enabled) return reject('disabled');
    if (this.issuers.size === 0) return reject('no-trusted-issuers');
    const now = this.#timestamp();
    const v = voucher;
    if (!exactFields(v, VOUCHER_FIELDS) || v.version !== 2 || !HEX32.test(v.id ?? '') ||
        !ID.test(v.subjectNodeId ?? '') || !ID.test(v.issuerNodeId ?? '') ||
        !Number.isSafeInteger(v.quotaBytes) || v.quotaBytes < 1 || v.quotaBytes > this.maxQuotaBytes ||
        !Number.isSafeInteger(v.issuedAt) || !Number.isSafeInteger(v.expiresAt) ||
        v.issuedAt < 0 || v.expiresAt <= v.issuedAt || v.expiresAt - v.issuedAt > MAX_LIFETIME_MS ||
        !HEX32.test(v.nonce ?? '') || !decodeSignature(v.signature) ||
        typeof v.issuerPublicKeyPem !== 'string' || v.issuerPublicKeyPem.length > MAX_KEY_PEM_CHARS) {
      return reject('invalid-voucher');
    }
    if (v.scope !== 'store') return reject('wrong-scope');
    if (v.issuedAt > now + CLOCK_SKEW_MS) return reject('not-yet-valid');
    if (v.expiresAt <= now) return reject('expired');
    const pinnedKey = this.issuers.get(v.issuerNodeId);
    if (!pinnedKey) return reject('untrusted-issuer');
    if (pinnedKey !== v.issuerPublicKeyPem) return reject('issuer-key-mismatch');
    let signatureOk = false;
    try {
      signatureOk = verify(null, Buffer.from(canonicalVoucher(v)),
        createPublicKey(pinnedKey), decodeSignature(v.signature));
    } catch { signatureOk = false; }
    if (!signatureOk) return reject('bad-signature');
    // Subject binding + proof of possession of the subject key.
    if (typeof subjectPublicKeyPem !== 'string' || subjectPublicKeyPem.length > MAX_KEY_PEM_CHARS ||
        !CHALLENGE.test(challenge ?? '') || !decodeSignature(proof)) return reject('invalid-proof');
    let subjectOk = false;
    try {
      subjectOk = nodeIdFromKey(subjectPublicKeyPem) === v.subjectNodeId &&
        verify(null, redemptionBytes(v.id, challenge), createPublicKey(subjectPublicKeyPem), decodeSignature(proof));
    } catch { subjectOk = false; }
    if (!subjectOk) return reject('subject-proof-failed');
    const bytes = requestedBytes === undefined ? v.quotaBytes : requestedBytes;
    if (!Number.isSafeInteger(bytes) || bytes < 1) return reject('invalid-requested-bytes');
    if (bytes > v.quotaBytes) return reject('quota-exceeded');
    if (failureDomain !== undefined &&
        (typeof failureDomain !== 'string' || !failureDomain || failureDomain.length > 128)) {
      return reject('invalid-failure-domain');
    }
    if (this.#activeLease(v.subjectNodeId, now)) return reject('already-admitted');
    const nullifier = sha256(`zion/store-voucher/nullifier/v2\n${v.issuerNodeId}\n${v.nonce}\n${v.id}`);
    if (this.nullifiers.has(nullifier)) return reject('replay');
    // Point of no return: nullifier first, then the lease. Nothing below
    // can fail, so a consumed voucher always yields exactly one lease.
    this.nullifiers.add(nullifier);
    const lease = {
      leaseId: sha256(`zion/store-lease/v2\n${nullifier}`),
      subjectNodeId: v.subjectNodeId,
      failureDomain: failureDomain ?? v.subjectNodeId,
      quotaBytes: bytes,
      usedBytes: 0,
      creditedBytes: 0,
      issuedAt: now,
      expiresAt: Math.min(v.expiresAt, now + this.leaseTtlMs),
      shards: [],
    };
    lease.ttlMs = lease.expiresAt - now;
    this.leases.set(lease.leaseId, lease);
    this.leaseBySubject.set(lease.subjectNodeId, lease.leaseId);
    return Object.freeze({ ok: true, lease: this.#leaseView(lease) });
  }

  #leaseView(lease) {
    return Object.freeze({
      leaseId: lease.leaseId, subjectNodeId: lease.subjectNodeId,
      failureDomain: lease.failureDomain, quotaBytes: lease.quotaBytes,
      usedBytes: lease.usedBytes, creditedBytes: lease.creditedBytes,
      earnedQuotaBytes: Math.min(lease.quotaBytes, lease.creditedBytes),
      issuedAt: lease.issuedAt, expiresAt: lease.expiresAt, ttlMs: lease.ttlMs,
      shards: Object.freeze(lease.shards.map(s => Object.freeze({ ...s }))),
    });
  }

  leaseOf(subjectNodeId) {
    const lease = this.leases.get(this.leaseBySubject.get(subjectNodeId));
    return lease ? this.#leaseView(lease) : null;
  }

  // Admitted peers eligible to hold shards: active lease, not locally
  // dropped, one per failure domain, deterministic hash order.
  #eligibleTargets(now, orderKey, { excludeNodeIds = new Set(), excludeDomains = new Set() } = {}) {
    const candidates = [];
    for (const lease of this.leases.values()) {
      if (lease.expiresAt <= now || this.unavailable.has(lease.subjectNodeId)) continue;
      if (this.leaseBySubject.get(lease.subjectNodeId) !== lease.leaseId) continue;
      if (excludeNodeIds.has(lease.subjectNodeId) || excludeDomains.has(lease.failureDomain)) continue;
      candidates.push(lease);
    }
    candidates.sort((a, b) =>
      sha256(`${orderKey}\n${a.subjectNodeId}`).localeCompare(sha256(`${orderKey}\n${b.subjectNodeId}`)));
    const seenDomains = new Set();
    return candidates.filter(lease => {
      if (seenDomains.has(lease.failureDomain)) return false;
      seenDomains.add(lease.failureDomain);
      return true;
    });
  }

  /** Deterministic repair coordinator: min hash(manifestId, epoch, peerId) among admitted. */
  electCoordinator(manifestId, epoch) {
    if (!ID.test(manifestId ?? '') || !Number.isSafeInteger(epoch) || epoch < 0) return null;
    const now = this.#timestamp();
    const eligible = this.#eligibleTargets(now, `zion/repair-coordinator/v2\n${manifestId}\n${epoch}`);
    return eligible.length ? eligible[0].subjectNodeId : null;
  }

  /**
   * Place a ciphertext envelope as k=10/n=20 shards, one per admitted peer
   * and failure domain. Quota is charged on logical bytes only after every
   * shard stored; any failure rolls back and charges nothing.
   */
  async place({ leaseId, data } = {}) {
    const reject = (reason, extra = {}) => Object.freeze({ ok: false, reason, ...extra });
    if (!this.enabled) return reject('disabled');
    if (!Buffer.isBuffer(data) || data.length < 1 || data.length > MAX_DATA_BYTES) {
      return reject('invalid-data');
    }
    const now = this.#timestamp();
    const lease = this.leases.get(leaseId);
    if (!lease || lease.expiresAt <= now) return reject('lease-not-active');
    const manifestId = sha256(data);
    if (this.manifests.has(manifestId)) return reject('manifest-exists', { manifestId });
    if (lease.usedBytes + data.length > lease.quotaBytes) return reject('quota-exceeded', { manifestId });
    const { k, n } = STORE_VOUCHER_DEFAULTS;
    const targets = this.#eligibleTargets(now, `zion/place/v2\n${manifestId}`);
    if (targets.length < n) {
      return reject('insufficient-admitted-domains', { manifestId, availableDomains: targets.length });
    }
    const encoded = erasureEncode(data, { k, n });
    const records = [];
    try {
      for (let index = 0; index < n; index++) {
        const target = targets[index];
        const shard = encoded.shards[index];
        const ack = await this.transport.storeShard({ nodeId: target.subjectNodeId,
          manifestId, index, data: shard.data, digest: shard.digest });
        if (ack?.digest !== undefined && ack.digest !== shard.digest) throw new Error('store digest mismatch');
        records.push({ index, nodeId: target.subjectNodeId, failureDomain: target.failureDomain,
          digest: shard.digest, bytes: shard.data.length, segmentDigests: segmentDigests(shard.data) });
      }
    } catch {
      for (const record of records) {
        try { await this.transport.deleteShard?.(record.nodeId, { manifestId, index: record.index }); } catch {}
      }
      return reject('store-failed', { manifestId });
    }
    const manifest = { manifestId, ownerNodeId: lease.subjectNodeId, k, n,
      originalLength: data.length, shardBytes: encoded.shardBytes,
      originalDigest: encoded.originalDigest, shards: records, epoch: 0 };
    this.manifests.set(manifestId, manifest);
    lease.usedBytes += data.length;
    for (const record of records) {
      this.leases.get(this.leaseBySubject.get(record.nodeId))?.shards.push({ manifestId, index: record.index });
    }
    return Object.freeze({ ok: true, manifestId, k, n, shardBytes: encoded.shardBytes,
      placed: records.length,
      holders: Object.freeze(records.map(r => r.nodeId)),
      failureDomains: Object.freeze(records.map(r => r.failureDomain)),
      coordinatorNodeId: this.electCoordinator(manifestId, 0) });
  }

  manifest(manifestId) {
    const manifest = this.manifests.get(manifestId);
    if (!manifest) return null;
    return Object.freeze({ manifestId, k: manifest.k, n: manifest.n,
      originalLength: manifest.originalLength, shardBytes: manifest.shardBytes,
      epoch: manifest.epoch,
      shards: Object.freeze(manifest.shards.map(s => Object.freeze({
        index: s.index, nodeId: s.nodeId, failureDomain: s.failureDomain, digest: s.digest }))) });
  }

  async #fetchValid(manifest, record) {
    let data = null;
    try { data = await this.transport.fetchShard(record.nodeId, { manifestId: manifest.manifestId, index: record.index, digest: record.digest }); }
    catch { data = null; }
    return Buffer.isBuffer(data) && data.length === manifest.shardBytes && sha256(data) === record.digest
      ? data : null;
  }

  /** Reconstruct from any k valid shards; below k fails explicitly. */
  async recover(manifestId) {
    if (!this.enabled) return Object.freeze({ ok: false, reason: 'disabled' });
    const manifest = this.manifests.get(manifestId);
    if (!manifest) return Object.freeze({ ok: false, manifestId, reason: 'manifest-not-found' });
    const live = [];
    for (const record of manifest.shards) {
      if (live.length >= manifest.k) break;
      const data = await this.#fetchValid(manifest, record);
      if (data) live.push({ index: record.index, data, digest: record.digest });
    }
    if (live.length < manifest.k) {
      return Object.freeze({ ok: false, manifestId, reason: 'insufficient-valid-shards',
        validShards: live.length, neededShards: manifest.k });
    }
    const data = erasureDecode(live, { k: manifest.k, n: manifest.n,
      originalLength: manifest.originalLength, shardBytes: manifest.shardBytes,
      originalDigest: manifest.originalDigest });
    if (sha256(data) !== manifestId) {
      return Object.freeze({ ok: false, manifestId, reason: 'reconstruction-digest-mismatch' });
    }
    return Object.freeze({ ok: true, manifestId, data, validShards: live.length });
  }

  // Hash-sample possession probe: holder returns one deterministic segment;
  // credit is granted once per (manifest, index, segment, holder) and only
  // for the sampled bytes actually verified.
  async #probe(manifest, record, seed) {
    const segments = record.segmentDigests.length;
    const segment = Number.parseInt(sha256(`${seed}\n${manifest.manifestId}\n${record.index}`).slice(0, 8), 16) % segments;
    const offset = segment * SAMPLE_BYTES;
    const length = Math.min(SAMPLE_BYTES, manifest.shardBytes - offset);
    let sample = null;
    let transferred = 0;
    try {
      if (typeof this.transport.probeShard === 'function') {
        sample = await this.transport.probeShard(record.nodeId,
          { manifestId: manifest.manifestId, index: record.index, offset, length });
        transferred = Buffer.isBuffer(sample) ? sample.length : 0;
      } else {
        const full = await this.transport.fetchShard(record.nodeId,
          { manifestId: manifest.manifestId, index: record.index, digest: record.digest });
        transferred = Buffer.isBuffer(full) ? full.length : 0;
        sample = Buffer.isBuffer(full) ? full.subarray(offset, offset + length) : null;
      }
    } catch { sample = null; }
    const ok = Buffer.isBuffer(sample) && sample.length === length &&
      sha256(sample) === record.segmentDigests[segment];
    if (ok) {
      const creditKey = `${manifest.manifestId}:${record.index}:${segment}:${record.nodeId}`;
      if (!this.creditedSamples.has(creditKey)) {
        this.creditedSamples.add(creditKey);
        const lease = this.leases.get(this.leaseBySubject.get(record.nodeId));
        if (lease) lease.creditedBytes += length;
      }
    }
    return { ok, transferred, segment, length };
  }

  /** Public sampled possession check; credits only verified sampled bytes. */
  async verifyHolderSample({ manifestId, index, challenge } = {}) {
    if (!this.enabled) return Object.freeze({ ok: false, reason: 'disabled' });
    const manifest = this.manifests.get(manifestId);
    const record = manifest?.shards.find(s => s.index === index);
    if (!record || !CHALLENGE.test(challenge ?? '')) {
      return Object.freeze({ ok: false, reason: 'invalid-sample-request' });
    }
    const before = this.leaseOf(record.nodeId)?.creditedBytes ?? 0;
    const probe = await this.#probe(manifest, record, `zion/sample/v2\n${challenge}`);
    const after = this.leaseOf(record.nodeId)?.creditedBytes ?? 0;
    return Object.freeze({ ok: probe.ok, manifestId, index, nodeId: record.nodeId,
      segment: probe.segment, sampledBytes: probe.length, creditedBytes: after - before });
  }

  /**
   * Repair missing shards back to n, only onto admitted peers in unused
   * failure domains, only by the deterministic coordinator for the epoch,
   * rate-limited per manifest. Rebuilt shard hash and the store ack hash
   * are verified before the old holder's lease entry is revoked; any
   * failure rolls back new stores and keeps the old records.
   */
  async repair({ manifestId, epoch = 0, coordinatorNodeId } = {}) {
    const reject = (reason, extra = {}) => Object.freeze({ ok: false, manifestId, reason, ...extra });
    if (!this.enabled) return reject('disabled');
    const manifest = this.manifests.get(manifestId);
    if (!manifest) return reject('manifest-not-found');
    if (!Number.isSafeInteger(epoch) || epoch < 0) return reject('invalid-epoch');
    const elected = this.electCoordinator(manifestId, epoch);
    if (!elected || coordinatorNodeId !== elected) {
      return reject('not-coordinator', { coordinatorNodeId: elected });
    }
    const now = this.#timestamp();
    const attempts = (this.repairAttempts.get(manifestId) ?? [])
      .filter(t => now - t < this.repairWindowMs);
    this.repairAttempts.set(manifestId, attempts);
    if (attempts.length >= this.repairMaxPerWindow) return reject('repair-rate-limited');

    let transferredBytes = 0;
    const liveRecords = [], missingRecords = [];
    for (const record of manifest.shards) {
      const probe = await this.#probe(manifest, record, `zion/repair-probe/v2\n${epoch}`);
      transferredBytes += probe.transferred;
      (probe.ok ? liveRecords : missingRecords).push(record);
    }
    if (missingRecords.length === 0) {
      return Object.freeze({ ok: true, manifestId, repaired: 0, validShards: liveRecords.length,
        reason: 'erasure-set-complete', transferredBytes, coordinatorNodeId: elected });
    }
    if (liveRecords.length < manifest.k) {
      return reject('insufficient-valid-shards',
        { validShards: liveRecords.length, neededShards: manifest.k, transferredBytes });
    }
    const targets = this.#eligibleTargets(now, `zion/repair/v2\n${manifestId}\n${epoch}`, {
      excludeNodeIds: new Set(manifest.shards.map(s => s.nodeId)),
      excludeDomains: new Set(liveRecords.map(s => s.failureDomain)),
    });
    if (targets.length < missingRecords.length) {
      return reject('insufficient-admitted-domains',
        { availableDomains: targets.length, missingShards: missingRecords.length, transferredBytes });
    }
    // Fetch exactly k survivors: probing already identified the live set,
    // so repair traffic stays near the (k + missing) * shardBytes floor.
    const live = [];
    for (const record of liveRecords) {
      if (live.length >= manifest.k) break;
      const data = await this.#fetchValid(manifest, record);
      if (data) { live.push({ index: record.index, data, digest: record.digest }); transferredBytes += data.length; }
    }
    if (live.length < manifest.k) {
      return reject('insufficient-valid-shards',
        { validShards: live.length, neededShards: manifest.k, transferredBytes });
    }
    const data = erasureDecode(live, { k: manifest.k, n: manifest.n,
      originalLength: manifest.originalLength, shardBytes: manifest.shardBytes,
      originalDigest: manifest.originalDigest });
    if (sha256(data) !== manifestId) return reject('reconstruction-digest-mismatch', { transferredBytes });
    const encoded = erasureEncode(data, { k: manifest.k, n: manifest.n });
    const rebuilt = missingRecords.map((record, i) => ({
      record, target: targets[i], shard: encoded.shards[record.index] }));
    for (const { record, shard } of rebuilt) {
      if (shard.digest !== record.digest) return reject('rebuilt-shard-digest-mismatch', { transferredBytes });
    }
    const stored = [];
    try {
      for (const { record, target, shard } of rebuilt) {
        const ack = await this.transport.storeShard({ nodeId: target.subjectNodeId,
          manifestId, index: record.index, data: shard.data, digest: shard.digest });
        transferredBytes += shard.data.length + 32; // shard + ack digest
        if (ack?.digest !== shard.digest) throw new Error('store ack digest mismatch');
        stored.push({ record, target });
      }
    } catch {
      for (const { record, target } of stored) {
        try { await this.transport.deleteShard?.(target.subjectNodeId, { manifestId, index: record.index }); } catch {}
      }
      return reject('store-failed', { transferredBytes });
    }
    // All new shards hash-verified: only now revoke old lease entries and
    // swap the manifest records.
    for (const { record, target } of stored) {
      const oldLease = this.leases.get(this.leaseBySubject.get(record.nodeId));
      if (oldLease) oldLease.shards = oldLease.shards.filter(
        s => !(s.manifestId === manifestId && s.index === record.index));
      target.shards.push({ manifestId, index: record.index });
      record.nodeId = target.subjectNodeId;
      record.failureDomain = target.failureDomain;
    }
    manifest.epoch = epoch;
    attempts.push(now);
    const theoreticalBytes = (manifest.k + missingRecords.length) * manifest.shardBytes;
    return Object.freeze({ ok: true, manifestId, repaired: stored.length,
      validShards: manifest.n, coordinatorNodeId: elected, transferredBytes,
      theoreticalBytes, transferRatio: transferredBytes / theoreticalBytes });
  }

  /** Digest of admission/quota/manifest state, for no-mutation assertions. */
  stateDigest() {
    const leases = [...this.leases.values()].map(l => [l.leaseId, l.subjectNodeId,
      l.quotaBytes, l.usedBytes, l.creditedBytes, l.expiresAt,
      l.shards.map(s => `${s.manifestId}:${s.index}`).sort()]).sort();
    const manifests = [...this.manifests.values()].map(m => [m.manifestId, m.epoch,
      m.shards.map(s => `${s.index}:${s.nodeId}:${s.failureDomain}`).sort()]).sort();
    return sha256(JSON.stringify({ nullifiers: [...this.nullifiers].sort(), leases, manifests }));
  }
}
