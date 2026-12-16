import { createHash, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { erasureEncode, erasureDecode, ERASURE_DEFAULTS } from './erasure-coding.js';
import { VoucherAdmissionStore } from './voucher-admission-store.js';

// Opt-in voucher admission bound to erasure durability/repair. Default OFF;
// wire redemption is opt-in on both PeerTransport ends (ACK presentation,
// handshake-bound proof). Constructing this without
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
// With opt-in `admissionStoreDir`, the nullifier+lease write instead runs
// as a cross-process transaction (src/voucher-admission-store.js,
// docs/voucher-admission-store.md): replay and already-admitted are
// re-checked against fresh on-disk state under a lock, and the commit
// lands before the lease is granted, so concurrent processes and restarts
// cannot double-redeem. With the store, quota accounting (usedBytes,
// creditedBytes, credited sample keys) is also transactional on disk
// (schema v2; v1 files migrate on write): place charges and sample
// credits commit under the same lock, so restarts and peer processes
// cannot double-spend quota or double-credit a sample. Manifests and
// shard placement records also persist (schema v3; v1/v2 migrate on
// write): place commits manifest+quota charge in one transaction and
// repair commits the holder swap in one transaction, so a restarted
// instance can recover, sample-probe, and repair manifests it never saw
// placed. Repair attempts are claimed transactionally before probing
// (schema v5; v1-v4 migrate on write). Operator-revoked subjects persist too (schema v6; v1-v5 migrate on write), so restarts and peer processes
// share one per-manifest window. Schema v4 also
// records the issuing issuer on each lease (pre-v4 leases migrate with
// issuerNodeId null = unattributed), so an operator-configured per-issuer
// policy (active-lease cap, aggregate quota cap, per-voucher quota cap,
// trust window for rotation/revocation) is enforced against fresh state
// inside the same transaction. No policy fields => previous behavior.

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

/**
 * Wire binding: derive the redemption challenge from one authenticated
 * peer handshake, so a captured proof is useless on any other session.
 * The challenge commits to the network, both handshake nonces (prover =
 * voucher subject, verifier = redeeming node), the TLS channel binding
 * when present (null on plaintext loopback), the subject and the voucher.
 * Any field change yields a different challenge and the proof fails.
 */
export function handshakeRedemptionChallenge({ networkId, proverNonce, verifierNonce,
  channelBinding = null, subjectNodeId, voucherId } = {}) {
  if (typeof networkId !== 'string' || !networkId || networkId.length > 128 ||
      !ID.test(proverNonce ?? '') || !ID.test(verifierNonce ?? '') ||
      proverNonce === verifierNonce ||
      (channelBinding !== null && !ID.test(channelBinding ?? '')) ||
      !ID.test(subjectNodeId ?? '') || !HEX32.test(voucherId ?? '')) {
    throw new TypeError('Invalid handshake redemption binding fields');
  }
  return sha256(['zion/store-voucher/handshake-redeem/v1', networkId, proverNonce,
    verifierNonce, channelBinding ?? 'no-channel-binding', subjectNodeId, voucherId].join('\n'));
}

/** Subject proves possession bound to one handshake (see above). */
export function createHandshakeRedemptionProof(identity, binding = {}) {
  if (!identity?.privateKey || binding.subjectNodeId !== identity.nodeId) {
    throw new TypeError('Handshake redemption proof must be made by the voucher subject');
  }
  return createRedemptionProof(identity, {
    voucherId: binding.voucherId,
    challenge: handshakeRedemptionChallenge(binding),
  });
}

const LEASE_RECEIPT_FIELDS = ['version', 'leaseId', 'subjectNodeId',
  'verifierNodeId', 'issuerNodeId', 'failureDomain', 'quotaBytes', 'issuedAt',
  'expiresAt', 'networkId', 'subjectNonce', 'verifierNonce', 'channelBinding'];

/**
 * Lease receipt: the redeeming node tells the voucher subject what lease
 * it actually minted (or already held), bound to the same handshake as
 * the redemption proof (network, both nonces, TLS channel binding), so a
 * receipt captured on one session cannot be replayed as evidence on
 * another. The receipt travels inside the transport's signed frame, which
 * authenticates the verifier; this shape validation is what the subject
 * checks before trusting the contents. It is evidence for the subject
 * (quota/expiry it can plan renewal around), not a transferable credential
 * and not proof of durable storage.
 */
export function createLeaseReceipt({ lease, verifierNodeId, networkId,
  subjectNonce, verifierNonce, channelBinding = null } = {}) {
  const receipt = {
    version: 1, leaseId: lease?.leaseId, subjectNodeId: lease?.subjectNodeId,
    verifierNodeId, issuerNodeId: lease?.issuerNodeId ?? null,
    failureDomain: lease?.failureDomain, quotaBytes: lease?.quotaBytes,
    issuedAt: lease?.issuedAt, expiresAt: lease?.expiresAt,
    networkId, subjectNonce, verifierNonce, channelBinding,
  };
  if (!validateLeaseReceipt(receipt, {
    networkId, subjectNonce, verifierNonce, channelBinding,
    subjectNodeId: lease?.subjectNodeId, verifierNodeId,
    maxQuotaBytes: lease?.quotaBytes, now: lease?.issuedAt })) {
    throw new TypeError('Invalid lease receipt fields');
  }
  return Object.freeze(receipt);
}

/** Subject-side receipt check against the live session it arrived on. */
export function validateLeaseReceipt(receipt, expected = {}) {
  const r = receipt;
  if (!exactFields(r, LEASE_RECEIPT_FIELDS) || r.version !== 1 ||
      !ID.test(r.leaseId ?? '') || !ID.test(r.subjectNodeId ?? '') ||
      !ID.test(r.verifierNodeId ?? '') ||
      (r.issuerNodeId !== null && !ID.test(r.issuerNodeId ?? '')) ||
      typeof r.failureDomain !== 'string' || !r.failureDomain ||
      r.failureDomain.length > 128 ||
      !Number.isSafeInteger(r.quotaBytes) || r.quotaBytes < 1 ||
      !Number.isSafeInteger(r.issuedAt) || r.issuedAt < 0 ||
      !Number.isSafeInteger(r.expiresAt) || r.expiresAt <= r.issuedAt ||
      r.expiresAt - r.issuedAt > MAX_LIFETIME_MS ||
      typeof r.networkId !== 'string' || !r.networkId || r.networkId.length > 128 ||
      !ID.test(r.subjectNonce ?? '') || !ID.test(r.verifierNonce ?? '') ||
      r.subjectNonce === r.verifierNonce ||
      (r.channelBinding !== null && !ID.test(r.channelBinding ?? ''))) {
    return false;
  }
  const e = expected;
  return Number.isSafeInteger(e.now) && Number.isSafeInteger(e.maxQuotaBytes) &&
    r.networkId === e.networkId && r.subjectNonce === e.subjectNonce &&
    r.verifierNonce === e.verifierNonce &&
    r.channelBinding === (e.channelBinding ?? null) &&
    r.subjectNodeId === e.subjectNodeId &&
    r.verifierNodeId === e.verifierNodeId &&
    r.quotaBytes <= e.maxQuotaBytes &&
    r.expiresAt > e.now && r.issuedAt <= e.now + CLOCK_SKEW_MS;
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
      'repairWindowMs', 'repairMaxPerWindow', 'transport',
      'admissionStoreDir', 'admissionLockWaitMs'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(key => !known.includes(key))) {
      throw new TypeError('Unknown voucher store admission option');
    }
    const { enabled = false, trustedIssuers = [], now = () => Date.now(),
      leaseTtlMs = STORE_VOUCHER_DEFAULTS.leaseTtlMs,
      maxQuotaBytes = STORE_VOUCHER_DEFAULTS.maxQuotaBytes,
      repairWindowMs = STORE_VOUCHER_DEFAULTS.repairWindowMs,
      repairMaxPerWindow = STORE_VOUCHER_DEFAULTS.repairMaxPerWindow,
      transport = null, admissionStoreDir = null, admissionLockWaitMs = undefined } = options;
    if (typeof enabled !== 'boolean' || !Array.isArray(trustedIssuers) || trustedIssuers.length > 4096 ||
        typeof now !== 'function' ||
        !Number.isSafeInteger(leaseTtlMs) || leaseTtlMs < 1 ||
        !Number.isSafeInteger(maxQuotaBytes) || maxQuotaBytes < 1 ||
        !Number.isSafeInteger(repairWindowMs) || repairWindowMs < 1 ||
        !Number.isSafeInteger(repairMaxPerWindow) || repairMaxPerWindow < 1) {
      throw new TypeError('Invalid voucher store admission configuration');
    }
    // Allowlist entries are pinned {nodeId, publicKeyPem} plus an optional
    // operator policy; a voucher-carried key that does not match the pinned
    // key is rejected, so an allowlisted nodeId cannot be impersonated with
    // a fresh key. Unknown fields and duplicate nodeIds are config errors:
    // a mistyped cap must never silently mean "no cap", and a duplicate
    // entry must never silently replace another entry's policy.
    this.issuers = new Map();
    const issuerFields = ['nodeId', 'publicKeyPem', 'maxActiveLeases',
      'maxAggregateQuotaBytes', 'maxVoucherQuotaBytes', 'notBefore', 'notAfter'];
    for (const issuer of trustedIssuers) {
      if (!issuer || typeof issuer !== 'object' || Array.isArray(issuer) ||
          Reflect.ownKeys(issuer).some(key => !issuerFields.includes(key)) ||
          !ID.test(issuer.nodeId ?? '') ||
          typeof issuer.publicKeyPem !== 'string' || issuer.publicKeyPem.length > MAX_KEY_PEM_CHARS ||
          ['maxActiveLeases', 'maxAggregateQuotaBytes', 'maxVoucherQuotaBytes']
            .some(key => issuer[key] !== undefined &&
              (!Number.isSafeInteger(issuer[key]) || issuer[key] < 1)) ||
          ['notBefore', 'notAfter'].some(key => issuer[key] !== undefined &&
            (!Number.isSafeInteger(issuer[key]) || issuer[key] < 0)) ||
          (issuer.notBefore !== undefined && issuer.notAfter !== undefined &&
            issuer.notAfter <= issuer.notBefore) ||
          this.issuers.has(issuer.nodeId)) {
        throw new TypeError('Invalid trusted issuer');
      }
      let derived;
      try { derived = nodeIdFromKey(issuer.publicKeyPem); } catch { throw new TypeError('Invalid trusted issuer'); }
      if (derived !== issuer.nodeId) throw new TypeError('Trusted issuer key mismatch');
      const { nodeId, publicKeyPem, ...policy } = issuer;
      this.issuers.set(nodeId, { publicKeyPem, policy: Object.freeze(policy) });
    }
    if ((admissionStoreDir !== null && (typeof admissionStoreDir !== 'string' || !admissionStoreDir)) ||
        (admissionLockWaitMs !== undefined && admissionStoreDir === null)) {
      throw new TypeError('Invalid voucher admission store configuration');
    }
    if (transport !== null &&
        (typeof transport?.storeShard !== 'function' || typeof transport?.fetchShard !== 'function')) {
      throw new TypeError('Invalid shard transport');
    }
    this.enabled = enabled;
    // Constructed lazily-touched: no filesystem access until an enabled
    // instance actually redeems or reads admission state.
    this.admissionStore = admissionStoreDir === null ? null
      : new VoucherAdmissionStore(admissionStoreDir,
        admissionLockWaitMs === undefined ? {} : { lockWaitMs: admissionLockWaitMs });
    this.now = now;
    this.leaseTtlMs = leaseTtlMs;
    this.maxQuotaBytes = maxQuotaBytes;
    this.repairWindowMs = repairWindowMs;
    this.repairMaxPerWindow = repairMaxPerWindow;
    this.nullifiers = new Set();
    this.leases = new Map(); // leaseId -> lease
    this.leaseBySubject = new Map(); // subjectNodeId -> leaseId (latest)
    this.manifests = new Map(); // manifestId -> manifest
    this.revokedSubjects = new Set(); // operator-revoked nodeIds
    this.revokedIssuers = new Set(); // operator-revoked issuer nodeIds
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
    if (this.revokedSubjects.has(subjectNodeId)) return null;
    const lease = this.leases.get(this.leaseBySubject.get(subjectNodeId));
    return lease && lease.expiresAt > now ? lease : null;
  }

  /**
   * Operator-local revocation (no wire message, never peer-triggered):
   * a revoked subject loses admission at once and cannot bypass with a
   * stockpiled voucher. Lease/accounting are preserved for reinstatement.
   */
  revokeSubject(subjectNodeId) { return this.#setRevoked(subjectNodeId, true); }
  reinstateSubject(subjectNodeId) { return this.#setRevoked(subjectNodeId, false); }

  /**
   * Operator-local issuer revocation (incident response for a
   * compromised issuer key; no wire message, never peer-triggered):
   * fresh redemption/renewal from the issuer rejects unburned, while
   * leases it already minted keep admission until expiry — stopping
   * new trust must not mass-evict subjects. Revoking an issuer outside
   * the pinned allowlist rejects `unknown-issuer` (typo protection);
   * reinstating a persisted revocation works even after the issuer
   * leaves the config, so the set can always be cleaned up.
   */
  revokeIssuer(issuerNodeId) { return this.#setIssuerRevoked(issuerNodeId, true); }
  reinstateIssuer(issuerNodeId) { return this.#setIssuerRevoked(issuerNodeId, false); }

  #setIssuerRevoked(issuerNodeId, revoke) {
    const reject = reason => Object.freeze({ ok: false, reason });
    if (!this.enabled) return reject('disabled');
    if (!ID.test(issuerNodeId ?? '')) return reject('invalid-issuer');
    if (this.admissionStore) {
      let outcome;
      try {
        outcome = this.admissionStore.transact(state => {
          const has = state.revokedIssuers.includes(issuerNodeId);
          if (revoke === has) {
            return { commit: false, result: { reason: revoke ? 'already-revoked' : 'not-revoked', state } };
          }
          if (revoke && !this.issuers.has(issuerNodeId)) {
            return { commit: false, result: { reason: 'unknown-issuer', state } };
          }
          state.revokedIssuers = revoke
            ? [...state.revokedIssuers, issuerNodeId]
            : state.revokedIssuers.filter(id => id !== issuerNodeId);
          return { commit: true, result: { reason: null, state } };
        });
      } catch (e) {
        return reject(e?.code === 'admission-store-busy'
          ? 'admission-store-busy' : 'admission-store-unavailable');
      }
      this.#adoptState(outcome.state);
      if (outcome.reason) return reject(outcome.reason);
    } else {
      if (revoke === this.revokedIssuers.has(issuerNodeId)) {
        return reject(revoke ? 'already-revoked' : 'not-revoked');
      }
      if (revoke && !this.issuers.has(issuerNodeId)) return reject('unknown-issuer');
      if (revoke) this.revokedIssuers.add(issuerNodeId);
      else this.revokedIssuers.delete(issuerNodeId);
    }
    return Object.freeze({ ok: true, issuerNodeId, revoked: revoke });
  }

  #setRevoked(subjectNodeId, revoke) {
    const reject = reason => Object.freeze({ ok: false, reason });
    if (!this.enabled) return reject('disabled');
    if (!ID.test(subjectNodeId ?? '')) return reject('invalid-subject');
    if (this.admissionStore) {
      let outcome;
      try {
        outcome = this.admissionStore.transact(state => {
          const has = state.revokedSubjects.includes(subjectNodeId);
          if (revoke === has) {
            return { commit: false, result: { reason: revoke ? 'already-revoked' : 'not-revoked', state } };
          }
          state.revokedSubjects = revoke
            ? [...state.revokedSubjects, subjectNodeId]
            : state.revokedSubjects.filter(id => id !== subjectNodeId);
          return { commit: true, result: { reason: null, state } };
        });
      } catch (e) {
        return reject(e?.code === 'admission-store-busy'
          ? 'admission-store-busy' : 'admission-store-unavailable');
      }
      this.#adoptState(outcome.state);
      if (outcome.reason) return reject(outcome.reason);
    } else {
      if (revoke === this.revokedSubjects.has(subjectNodeId)) {
        return reject(revoke ? 'already-revoked' : 'not-revoked');
      }
      if (revoke) this.revokedSubjects.add(subjectNodeId);
      else this.revokedSubjects.delete(subjectNodeId);
    }
    return Object.freeze({ ok: true, subjectNodeId, revoked: revoke });
  }

  // Adopt on-disk nullifiers/leases/manifests (disk authoritative for
  // existence, quota, expiry, domain, accounting, placement).
  // Returns false when the store cannot be read (caller fails closed).
  #syncFromStore() {
    if (!this.admissionStore) return true;
    let state;
    try { state = this.admissionStore.read(); } catch { return false; }
    this.#adoptState(state);
    return true;
  }

  #adoptState(state) {
    this.nullifiers = new Set(state.nullifiers);
    this.revokedSubjects = new Set(state.revokedSubjects ?? []);
    this.revokedIssuers = new Set(state.revokedIssuers ?? []);
    this.creditedSamples = new Set(state.creditedSamples ?? []);
    // Disk is authoritative for manifests too; deep-copy so later local
    // mutation (repair) cannot alias the committed snapshot.
    this.manifests = new Map(Object.entries(state.manifests ?? {})
      .map(([id, m]) => [id, structuredClone(m)]));
    this.repairAttempts = new Map(Object.entries(state.repairAttempts ?? {})
      .map(([id, attempts]) => [id, [...attempts]]));
    const leases = new Map();
    const bySubject = new Map();
    for (const record of Object.values(state.leases).sort((a, b) => a.issuedAt - b.issuedAt)) {
      leases.set(record.leaseId, {
        ...record,
        ttlMs: record.expiresAt - record.issuedAt,
        // Disk is authoritative for accounting too; only the local shard
        // placement list is preserved across re-reads.
        usedBytes: record.usedBytes ?? 0,
        creditedBytes: record.creditedBytes ?? 0,
        shards: [],
      });
      bySubject.set(record.subjectNodeId, record.leaseId);
    }
    // Rebuild holder shard lists from the adopted manifests.
    for (const manifest of this.manifests.values()) {
      for (const shard of manifest.shards) {
        leases.get(bySubject.get(shard.nodeId))?.shards
          .push({ manifestId: manifest.manifestId, index: shard.index });
      }
    }
    this.leases = leases;
    this.leaseBySubject = bySubject;
  }

  isAdmitted(subjectNodeId) {
    if (!this.enabled) return false;
    if (!this.#syncFromStore()) return false;
    return !!this.#activeLease(subjectNodeId, this.#timestamp());
  }

  // Per-issuer capacity policy against a lease set (in-memory or the
  // fresh on-disk state inside the store transaction). Only each
  // subject's latest lease counts, and only while unexpired, matching
  // #activeLease. An active unattributed (pre-v4) lease makes a capacity
  // cap unprovable, so it fails closed instead of being ignored.
  #issuerCapacityReason(leases, issuerNodeId, policy, bytes, now, replacingSubjectNodeId = null,
      revokedSubjects = this.revokedSubjects) {
    if (policy.maxActiveLeases === undefined &&
        policy.maxAggregateQuotaBytes === undefined) return null;
    const latest = new Map();
    for (const lease of leases) {
      const current = latest.get(lease.subjectNodeId);
      if (!current || lease.issuedAt >= current.issuedAt) latest.set(lease.subjectNodeId, lease);
    }
    let active = 0;
    let aggregate = 0n;
    for (const lease of latest.values()) {
      // A renewal replaces the subject's active lease: count the
      // replacement once (via `bytes`), never old + new.
      if (lease.subjectNodeId === replacingSubjectNodeId) continue;
      if (lease.expiresAt <= now || revokedSubjects.has(lease.subjectNodeId)) continue;
      if (lease.issuerNodeId == null) return 'issuer-policy-unattributed-leases';
      if (lease.issuerNodeId !== issuerNodeId) continue;
      active += 1;
      aggregate += BigInt(lease.quotaBytes);
    }
    if (policy.maxActiveLeases !== undefined && active >= policy.maxActiveLeases) {
      return 'issuer-lease-limit-reached';
    }
    if (policy.maxAggregateQuotaBytes !== undefined &&
        aggregate + BigInt(bytes) > BigInt(policy.maxAggregateQuotaBytes)) {
      return 'issuer-quota-limit-reached';
    }
    return null;
  }

  /**
   * Redeem a voucher into a lease {quotaBytes, usedBytes, creditedBytes,
   * expiresAt/ttlMs, shards}. Synchronous and atomic in-process: every
   * rejection leaves nullifiers, leases and quota untouched.
   */
  redeem({ voucher, subjectPublicKeyPem, challenge, proof, requestedBytes, failureDomain, renewLease } = {}) {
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
    const issuerEntry = this.issuers.get(v.issuerNodeId);
    if (!issuerEntry) return reject('untrusted-issuer');
    const pinnedKey = issuerEntry.publicKeyPem;
    const policy = issuerEntry.policy;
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
    // Trust window binds both issuance and redemption: a voucher minted
    // before the window, or stockpiled and redeemed after revocation
    // (notAfter), grants nothing. Rotation = overlapping windows.
    if ((policy.notBefore !== undefined && (now < policy.notBefore || v.issuedAt < policy.notBefore))) {
      return reject('issuer-not-yet-trusted');
    }
    if ((policy.notAfter !== undefined && (now >= policy.notAfter || v.issuedAt >= policy.notAfter))) {
      return reject('issuer-trust-expired');
    }
    if (policy.maxVoucherQuotaBytes !== undefined && bytes > policy.maxVoucherQuotaBytes) {
      return reject('issuer-voucher-quota-exceeded');
    }
    if (failureDomain !== undefined &&
        (typeof failureDomain !== 'string' || !failureDomain || failureDomain.length > 128)) {
      return reject('invalid-failure-domain');
    }
    if (renewLease !== undefined && typeof renewLease !== 'boolean') {
      return reject('invalid-renewal');
    }
    const nullifier = sha256(`zion/store-voucher/nullifier/v2\n${v.issuerNodeId}\n${v.nonce}\n${v.id}`);
    // Renewal (opt-in): a fresh voucher replaces the active lease with a
    // new leaseId/issuer/quota expiring at min(voucher expiry, old expiry
    // + leaseTtlMs) — early renewal stacks, never past the voucher — and
    // carries used/credited bytes (and, in-memory, shard placement) over,
    // so there is no admission gap. Every renewal rejection below leaves
    // the voucher unburned. Without renewLease, an active lease stays
    // already-admitted/idempotent as before.
    const buildRecord = active => {
      const issuedAt = active ? Math.max(now, active.issuedAt + 1) : now;
      return {
        leaseId: sha256(`zion/store-lease/v2\n${nullifier}`),
        subjectNodeId: v.subjectNodeId,
        failureDomain: active?.failureDomain ?? failureDomain ?? v.subjectNodeId,
        quotaBytes: bytes,
        issuerNodeId: v.issuerNodeId,
        usedBytes: active?.usedBytes ?? 0,
        creditedBytes: active?.creditedBytes ?? 0,
        issuedAt,
        expiresAt: Math.min(v.expiresAt, issuedAt + MAX_LIFETIME_MS,
          active ? active.expiresAt + this.leaseTtlMs : now + this.leaseTtlMs),
      };
    };
    const renewalReason = active => {
      if (!active) return null;
      if (failureDomain !== undefined && failureDomain !== active.failureDomain) {
        return 'renewal-failure-domain-mismatch';
      }
      if (bytes < (active.usedBytes ?? 0)) return 'renewal-quota-below-used';
      if (buildRecord(active).expiresAt <= active.expiresAt) return 'renewal-not-extending';
      return null;
    };
    if (this.admissionStore) {
      // Cross-process transaction: re-check against fresh on-disk state
      // under the lock and commit nullifier+lease before granting. Any
      // store failure rejects without burning the voucher or mutating
      // in-memory state.
      let outcome;
      try {
        outcome = this.admissionStore.transact(state => {
          if (state.revokedSubjects.includes(v.subjectNodeId)) {
            return { commit: false, result: { reason: 'subject-revoked', state } };
          }
          if (state.revokedIssuers.includes(v.issuerNodeId)) {
            return { commit: false, result: { reason: 'issuer-revoked', state } };
          }
          // Same semantics as #activeLease: only the subject's latest
          // lease counts, and only while unexpired.
          const latest = Object.values(state.leases)
            .filter(lease => lease.subjectNodeId === v.subjectNodeId)
            .sort((a, b) => a.issuedAt - b.issuedAt).at(-1);
          const active = latest && latest.expiresAt > now ? latest : null;
          if (active && !renewLease) return { commit: false, result: { reason: 'already-admitted', state } };
          if (state.nullifiers.includes(nullifier)) {
            return { commit: false, result: { reason: 'replay', state } };
          }
          const renewReason = active ? renewalReason(active) : null;
          if (renewReason) return { commit: false, result: { reason: renewReason, state } };
          const capacity = this.#issuerCapacityReason(
            Object.values(state.leases), v.issuerNodeId, policy, bytes, now,
            active ? v.subjectNodeId : null, new Set(state.revokedSubjects));
          if (capacity) return { commit: false, result: { reason: capacity, state } };
          const record = buildRecord(active);
          state.nullifiers.push(nullifier);
          state.leases[record.leaseId] = record;
          return { commit: true, result: { reason: null, state, leaseId: record.leaseId, renewed: !!active } };
        });
      } catch (e) {
        return reject(e?.code === 'admission-store-busy'
          ? 'admission-store-busy' : 'admission-store-unavailable');
      }
      this.#adoptState(outcome.state);
      if (outcome.reason) return reject(outcome.reason);
      return Object.freeze({ ok: true, renewed: outcome.renewed,
        lease: this.#leaseView(this.leases.get(outcome.leaseId)) });
    }
    if (this.revokedSubjects.has(v.subjectNodeId)) return reject('subject-revoked');
    if (this.revokedIssuers.has(v.issuerNodeId)) return reject('issuer-revoked');
    const active = this.#activeLease(v.subjectNodeId, now);
    if (active && !renewLease) return reject('already-admitted');
    if (this.nullifiers.has(nullifier)) return reject('replay');
    const renewReason = active ? renewalReason(active) : null;
    if (renewReason) return reject(renewReason);
    const capacity = this.#issuerCapacityReason(
      this.leases.values(), v.issuerNodeId, policy, bytes, now,
      active ? v.subjectNodeId : null);
    if (capacity) return reject(capacity);
    // Point of no return: nullifier first, then the lease. Nothing below
    // can fail, so a consumed voucher always yields exactly one lease.
    this.nullifiers.add(nullifier);
    const record = buildRecord(active);
    const lease = { ...record, shards: active ? [...active.shards] : [] };
    lease.ttlMs = lease.expiresAt - lease.issuedAt;
    this.leases.set(lease.leaseId, lease);
    this.leaseBySubject.set(lease.subjectNodeId, lease.leaseId);
    return Object.freeze({ ok: true, renewed: !!active, lease: this.#leaseView(lease) });
  }
  /**
   * Redeem a voucher whose proof is bound to one peer handshake. The
   * handshake peer must be the voucher subject, and the challenge is
   * derived here from the handshake fields — never accepted from the
   * presenter — so a proof captured on another session, network or TLS
   * channel cannot redeem. Rejections mutate nothing (see redeem()).
   */
  redeemFromHandshake({ voucher, subjectPublicKeyPem, proof, requestedBytes,
    failureDomain, renewLease, handshake } = {}) {
    const reject = reason => Object.freeze({ ok: false, reason });
    if (!handshake || typeof handshake !== 'object' || Array.isArray(handshake) ||
        !ID.test(handshake.peerNodeId ?? '')) return reject('invalid-handshake-binding');
    if (voucher?.subjectNodeId !== handshake.peerNodeId) {
      return reject('handshake-subject-mismatch');
    }
    let challenge;
    try {
      challenge = handshakeRedemptionChallenge({
        networkId: handshake.networkId, proverNonce: handshake.proverNonce,
        verifierNonce: handshake.verifierNonce,
        channelBinding: handshake.channelBinding ?? null,
        subjectNodeId: handshake.peerNodeId, voucherId: voucher.id });
    } catch { return reject('invalid-handshake-binding'); }
    return this.redeem({ voucher, subjectPublicKeyPem, challenge, proof,
      requestedBytes, failureDomain, renewLease });
  }

  #leaseView(lease) {
    return Object.freeze({
      leaseId: lease.leaseId, subjectNodeId: lease.subjectNodeId,
      issuerNodeId: lease.issuerNodeId ?? null,
      failureDomain: lease.failureDomain, quotaBytes: lease.quotaBytes,
      usedBytes: lease.usedBytes, creditedBytes: lease.creditedBytes,
      earnedQuotaBytes: Math.min(lease.quotaBytes, lease.creditedBytes),
      issuedAt: lease.issuedAt, expiresAt: lease.expiresAt, ttlMs: lease.ttlMs,
      revoked: this.revokedSubjects.has(lease.subjectNodeId),
      issuerRevoked: lease.issuerNodeId != null && this.revokedIssuers.has(lease.issuerNodeId),
      shards: Object.freeze(lease.shards.map(s => Object.freeze({ ...s }))),
    });
  }

  leaseOf(subjectNodeId) {
    if (!this.enabled) return null;
    if (!this.#syncFromStore()) return null;
    const lease = this.leases.get(this.leaseBySubject.get(subjectNodeId));
    return lease ? this.#leaseView(lease) : null;
  }

  // Admitted peers eligible to hold shards: active lease, not locally
  // dropped, one per failure domain, deterministic hash order.
  #eligibleTargets(now, orderKey, { excludeNodeIds = new Set(), excludeDomains = new Set() } = {}) {
    const candidates = [];
    for (const lease of this.leases.values()) {
      if (lease.expiresAt <= now || this.unavailable.has(lease.subjectNodeId) ||
          this.revokedSubjects.has(lease.subjectNodeId)) continue;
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
    if (!this.enabled) return null;
    if (!ID.test(manifestId ?? '') || !Number.isSafeInteger(epoch) || epoch < 0) return null;
    if (!this.#syncFromStore()) return null;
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
    if (!this.#syncFromStore()) return reject('admission-store-unavailable');
    const now = this.#timestamp();
    const lease = this.leases.get(leaseId);
    if (!lease || lease.expiresAt <= now || this.revokedSubjects.has(lease.subjectNodeId)) {
      return reject('lease-not-active');
    }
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
    if (this.admissionStore) {
      // Commit manifest + quota charge in one transaction against fresh
      // on-disk state: a peer process may have spent the quota or placed
      // the same content while shards were being stored. Any failure
      // charges nothing and records no manifest. Stored shards are
      // deleted only when the transaction definitively rejected and no
      // committed manifest references them; on busy/unavailable or a
      // peer's identical manifest, deleting could remove shards the
      // peer's manifest references (same content-addressed placement),
      // so they are left as harmless unreferenced orphans instead.
      let outcome;
      try {
        outcome = this.admissionStore.transact(state => {
          if (state.manifests[manifestId]) {
            return { commit: false, result: { reason: 'manifest-exists', state } };
          }
          const record = state.leases[leaseId];
          if (!record || record.expiresAt <= now ||
              state.revokedSubjects.includes(record.subjectNodeId)) {
            return { commit: false, result: { reason: 'lease-not-active', state } };
          }
          if (records.some(r => state.revokedSubjects.includes(r.nodeId))) {
            return { commit: false, result: { reason: 'subject-revoked', state } };
          }
          if (record.usedBytes + data.length > record.quotaBytes) {
            return { commit: false, result: { reason: 'quota-exceeded', state } };
          }
          record.usedBytes += data.length;
          state.manifests[manifestId] = structuredClone(manifest);
          return { commit: true, result: { reason: null, state } };
        });
      } catch (e) {
        outcome = { reason: e?.code === 'admission-store-busy'
          ? 'admission-store-busy' : 'admission-store-unavailable', state: null };
      }
      if (outcome.state) this.#adoptState(outcome.state);
      if (outcome.reason) {
        if (outcome.state && outcome.reason !== 'manifest-exists') {
          for (const record of records) {
            try { await this.transport.deleteShard?.(record.nodeId, { manifestId, index: record.index }); } catch {}
          }
        }
        return reject(outcome.reason, { manifestId });
      }
    } else {
      this.manifests.set(manifestId, manifest);
      lease.usedBytes += data.length;
      for (const record of records) {
        this.leases.get(this.leaseBySubject.get(record.nodeId))?.shards.push({ manifestId, index: record.index });
      }
    }
    return Object.freeze({ ok: true, manifestId, k, n, shardBytes: encoded.shardBytes,
      placed: records.length,
      holders: Object.freeze(records.map(r => r.nodeId)),
      failureDomains: Object.freeze(records.map(r => r.failureDomain)),
      coordinatorNodeId: this.electCoordinator(manifestId, 0) });
  }

  manifest(manifestId) {
    if (!this.enabled) return null;
    if (!this.#syncFromStore()) return null;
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
    if (!this.#syncFromStore()) {
      return Object.freeze({ ok: false, manifestId, reason: 'admission-store-unavailable' });
    }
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
      if (this.admissionStore) {
        // Credit exactly once across processes/restarts: the sample key
        // and the creditedBytes increment commit together, or not at
        // all (store failure grants no credit).
        try {
          const state = this.admissionStore.transact(fresh => {
            if (fresh.creditedSamples.includes(creditKey)) {
              return { commit: false, result: fresh };
            }
            if (fresh.revokedSubjects.includes(record.nodeId)) {
              return { commit: false, result: fresh };
            }
            const holder = Object.values(fresh.leases)
              .filter(l => l.subjectNodeId === record.nodeId)
              .sort((a, b) => a.issuedAt - b.issuedAt).at(-1);
            if (!holder) return { commit: false, result: fresh };
            fresh.creditedSamples.push(creditKey);
            holder.creditedBytes += length;
            return { commit: true, result: fresh };
          });
          this.#adoptState(state);
        } catch { /* fail closed: no credit */ }
      } else if (!this.revokedSubjects.has(record.nodeId) && !this.creditedSamples.has(creditKey)) {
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
    if (!this.#syncFromStore()) {
      return Object.freeze({ ok: false, manifestId, reason: 'admission-store-unavailable' });
    }
    const manifest = this.manifests.get(manifestId);
    const record = manifest?.shards.find(s => s.index === index);
    if (!record || !CHALLENGE.test(challenge ?? '')) {
      return Object.freeze({ ok: false, reason: 'invalid-sample-request' });
    }
    if (this.revokedSubjects.has(record.nodeId)) {
      return Object.freeze({ ok: false, manifestId, index, nodeId: record.nodeId,
        reason: 'subject-revoked', sampledBytes: 0, creditedBytes: 0 });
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
    if (!Number.isSafeInteger(epoch) || epoch < 0) return reject('invalid-epoch');
    if (!this.#syncFromStore()) return reject('admission-store-unavailable');
    const manifest = this.manifests.get(manifestId);
    if (!manifest) return reject('manifest-not-found');
    const elected = this.electCoordinator(manifestId, epoch);
    if (!elected || coordinatorNodeId !== elected) {
      return reject('not-coordinator', { coordinatorNodeId: elected });
    }
    const now = this.#timestamp();
    // Claim the attempt before probing: probing every holder is the work
    // being limited, so a claimed attempt counts even if the set turns
    // out complete or the repair then fails. With the store the claim is
    // one locked transaction against fresh state, so restarts and peer
    // coordinators share the window; a rate-limited or busy/unavailable
    // claim mutates nothing and consumes no attempt. Instances sharing
    // one store must share the window/max configuration (the claim
    // prunes this manifest's expired timestamps under its own window).
    if (this.admissionStore) {
      let outcome;
      try {
        outcome = this.admissionStore.transact(state => {
          if (!state.manifests[manifestId]) {
            return { commit: false, result: { reason: 'manifest-not-found', state } };
          }
          const live = (state.repairAttempts[manifestId] ?? [])
            .filter(t => now - t < this.repairWindowMs);
          if (live.length >= this.repairMaxPerWindow) {
            return { commit: false, result: { reason: 'repair-rate-limited', state } };
          }
          state.repairAttempts[manifestId] = [...live, now];
          return { commit: true, result: { reason: null, state } };
        });
      } catch (e) {
        return reject(e?.code === 'admission-store-busy'
          ? 'admission-store-busy' : 'admission-store-unavailable');
      }
      this.#adoptState(outcome.state);
      if (outcome.reason) return reject(outcome.reason);
    } else {
      const live = (this.repairAttempts.get(manifestId) ?? [])
        .filter(t => now - t < this.repairWindowMs);
      if (live.length >= this.repairMaxPerWindow) return reject('repair-rate-limited');
      this.repairAttempts.set(manifestId, [...live, now]);
    }

    let transferredBytes = 0;
    const liveRecords = [], missingRecords = [];
    for (const record of manifest.shards) {
      if (this.revokedSubjects.has(record.nodeId)) { missingRecords.push(record); continue; }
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
    // All new shards hash-verified: only now swap the manifest records.
    // With the store, the swap commits transactionally and only if the
    // on-disk records still match the ones this repair probed; a peer
    // repair that landed meanwhile (or a busy/unavailable store) keeps
    // the old records authoritative. Newly stored shards are not
    // deleted on commit failure: a peer's committed manifest may
    // reference the same node/index, so they stay as unreferenced
    // orphans rather than risk removing a referenced shard.
    if (this.admissionStore) {
      let outcome;
      try {
        outcome = this.admissionStore.transact(state => {
          const fresh = state.manifests[manifestId];
          const unchanged = fresh && stored.every(({ record }) => {
            const current = fresh.shards.find(s => s.index === record.index);
            return current?.nodeId === record.nodeId &&
              current?.failureDomain === record.failureDomain &&
              current?.digest === record.digest;
          });
          if (!unchanged) {
            return { commit: false, result: { reason: 'manifest-changed', state } };
          }
          if (stored.some(({ target }) => state.revokedSubjects.includes(target.subjectNodeId))) {
            return { commit: false, result: { reason: 'subject-revoked', state } };
          }
          for (const { record, target } of stored) {
            const current = fresh.shards.find(s => s.index === record.index);
            current.nodeId = target.subjectNodeId;
            current.failureDomain = target.failureDomain;
          }
          fresh.epoch = epoch;
          return { commit: true, result: { reason: null, state } };
        });
      } catch (e) {
        outcome = { reason: e?.code === 'admission-store-busy'
          ? 'admission-store-busy' : 'admission-store-unavailable', state: null };
      }
      if (outcome.state) this.#adoptState(outcome.state);
      if (outcome.reason) return reject(outcome.reason, { transferredBytes });
    } else {
      for (const { record, target } of stored) {
        const oldLease = this.leases.get(this.leaseBySubject.get(record.nodeId));
        if (oldLease) oldLease.shards = oldLease.shards.filter(
          s => !(s.manifestId === manifestId && s.index === record.index));
        target.shards.push({ manifestId, index: record.index });
        record.nodeId = target.subjectNodeId;
        record.failureDomain = target.failureDomain;
      }
      manifest.epoch = epoch;
    }
    const theoreticalBytes = (manifest.k + missingRecords.length) * manifest.shardBytes;
    return Object.freeze({ ok: true, manifestId, repaired: stored.length,
      validShards: manifest.n, coordinatorNodeId: elected, transferredBytes,
      theoreticalBytes, transferRatio: transferredBytes / theoreticalBytes });
  }

  /** Digest of admission/quota/manifest state, for no-mutation assertions. */
  stateDigest() {
    const leases = [...this.leases.values()].map(l => [l.leaseId, l.subjectNodeId, l.issuerNodeId ?? null,
      l.quotaBytes, l.usedBytes, l.creditedBytes, l.expiresAt,
      l.shards.map(s => `${s.manifestId}:${s.index}`).sort()]).sort();
    const manifests = [...this.manifests.values()].map(m => [m.manifestId, m.epoch,
      m.shards.map(s => `${s.index}:${s.nodeId}:${s.failureDomain}`).sort()]).sort();
    const repairAttempts = [...this.repairAttempts.entries()]
      .map(([id, attempts]) => [id, [...attempts]]).sort();
    return sha256(JSON.stringify({ nullifiers: [...this.nullifiers].sort(), leases, manifests,
      repairAttempts, revokedSubjects: [...this.revokedSubjects].sort(),
      revokedIssuers: [...this.revokedIssuers].sort() }));
  }
}
