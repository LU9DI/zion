import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import { readBoundedFile } from './bounded-file-read.js';
import { verifySocialIdentityRegistrationCompactDual } from './social-identity-compact-dual.js';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

const SCHEMA = 1;
const USERNAME = /^[a-z0-9_]{3,24}$/;
const MAX_PROOF_AGE_MS = 10 * 60 * 1000;
// Strict v1 wire conformance (docs/SOCIAL_MESSAGING_PROTOCOL.md steps 1-2,
// docs/WHITEPAPER.md section 12): closed registration field set, Ed25519
// signing / X25519 encryption keys only, canonical base64 proof. Bounds
// match the social envelope verifier: an Ed25519 or X25519 SPKI PEM is
// ~113 chars and an Ed25519 signature is 64 bytes.
const MAX_KEY_PEM_CHARS = 512;
const MAX_PROOF_CHARS = 128;
const REGISTRATION_FIELDS = ['version', 'username', 'signingPublicKeyPem',
  'encryptionPublicKeyPem', 'createdAt', 'identityId', 'proof'];
// Stored compact-dual v3 (optimization cycle 4): the binary frame plus the
// pinned ML-DSA key it references; reload re-verifies both signatures.
const COMPACT_REGISTRATION_FIELDS = ['version', 'username', 'signingPublicKeyPem',
  'encryptionPublicKeyPem', 'createdAt', 'identityId', 'mlDsaPublicKeyPem',
  'mlDsaKeyId', 'compactFrame'];
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function decodeCanonicalProof(value) {
  if (typeof value !== 'string' || value.length > MAX_PROOF_CHARS) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function publicKeyOfType(pem, field, type) {
  if (typeof pem !== 'string' || pem.length > MAX_KEY_PEM_CHARS) throw new TypeError(`${field} must be a bounded ${type === 'ed25519' ? 'Ed25519' : 'X25519'} public key PEM`);
  let key;
  try { key = createPublicKey(pem); } catch { throw new TypeError(`${field} is invalid`); }
  if (key.asymmetricKeyType !== type) throw new TypeError(`${field} must use ${type === 'ed25519' ? 'Ed25519' : 'X25519'}`);
  return key;
}
function identityId(signingPublicKeyPem) {
  const der = publicKeyOfType(signingPublicKeyPem, 'signingPublicKeyPem', 'ed25519').export({ type: 'spki', format: 'der' });
  return `zion:${createHash('sha256').update(der).digest('hex')}`;
}
function registrationPayload({ username, signingPublicKeyPem, encryptionPublicKeyPem, createdAt }) {
  return { version: SCHEMA, username, signingPublicKeyPem, encryptionPublicKeyPem, createdAt };
}
function validUsername(username) {
  if (typeof username !== 'string' || !USERNAME.test(username)) throw new TypeError('username must be 3-24 lowercase ASCII letters, digits, or underscores');
  return username;
}

/** Create a proof-of-possession profile. This proves key control, not a real-world identity. */
export function createSocialIdentityRegistration({ username, signingPrivateKeyPem, signingPublicKeyPem, encryptionPublicKeyPem, createdAt = Date.now() }) {
  validUsername(username);
  const signingPublicKey = publicKeyOfType(signingPublicKeyPem, 'signingPublicKeyPem', 'ed25519');
  publicKeyOfType(encryptionPublicKeyPem, 'encryptionPublicKeyPem', 'x25519');
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative safe integer');
  let signingPrivateKey;
  try { signingPrivateKey = createPrivateKey(signingPrivateKeyPem); }
  catch { throw new TypeError('signingPrivateKeyPem is invalid'); }
  // Refuse to mint a registration its own verifier would reject: the
  // private key must be Ed25519 and match the claimed public key.
  if (signingPrivateKey.asymmetricKeyType !== 'ed25519' ||
      !createPublicKey(signingPrivateKey).export({ type: 'spki', format: 'der' })
        .equals(signingPublicKey.export({ type: 'spki', format: 'der' }))) {
    throw new TypeError('signingPrivateKeyPem does not match signingPublicKeyPem');
  }
  const payload = registrationPayload({ username, signingPublicKeyPem, encryptionPublicKeyPem, createdAt });
  const proof = sign(null, Buffer.from(canonical(payload)), signingPrivateKey).toString('base64');
  return Object.freeze({ ...payload, identityId: identityId(signingPublicKeyPem), proof });
}

export function verifySocialIdentityRegistration(registration, { now = Date.now(), maxAgeMs = MAX_PROOF_AGE_MS } = {}) {
  try {
    if (!exactFields(registration, REGISTRATION_FIELDS) || registration.version !== SCHEMA) return false;
    validUsername(registration.username);
    const signingPublicKey = publicKeyOfType(registration.signingPublicKeyPem, 'signingPublicKeyPem', 'ed25519');
    publicKeyOfType(registration.encryptionPublicKeyPem, 'encryptionPublicKeyPem', 'x25519');
    if (registration.identityId !== identityId(registration.signingPublicKeyPem)) return false;
    if (!Number.isSafeInteger(registration.createdAt) || registration.createdAt < 0 || registration.createdAt > now + 30_000 || now - registration.createdAt > maxAgeMs) return false;
    const proof = decodeCanonicalProof(registration.proof);
    if (!proof) return false;
    const payload = registrationPayload(registration);
    return verify(null, Buffer.from(canonical(payload)), signingPublicKey, proof);
  } catch { return false; }
}


// --- Dual-signature registration v2 (opt-in, cycle 3 of
// docs/SAFETY_HARDENING_CYCLES.md): Ed25519 + ML-DSA-65 proofs over one
// canonical payload. V1 verifier rejects v2 and vice versa (exact field
// sets + version pin), so neither downgrades into the other.
const DUAL_PROTOCOL = 'zion-social-registration-v2-dual-ed25519-mldsa65';
const MAX_MLDSA_KEY_PEM_CHARS = 4096;
const MAX_MLDSA_PROOF_CHARS = 4420;
const MLDSA_SIGNATURE_BYTES = 3309;
const DUAL_REGISTRATION_FIELDS = ['version', 'username', 'signingPublicKeyPem',
  'encryptionPublicKeyPem', 'mlDsaPublicKeyPem', 'mlDsaKeyId', 'createdAt',
  'identityId', 'proof', 'mlDsaProof'];
function mlDsaPublicKey(pem) {
  if (typeof pem !== 'string' || pem.length > MAX_MLDSA_KEY_PEM_CHARS) {
    throw new TypeError('mlDsaPublicKeyPem must be a bounded ML-DSA-65 public key PEM');
  }
  let key;
  try { key = createPublicKey(pem); } catch { throw new TypeError('mlDsaPublicKeyPem is invalid'); }
  if (key.asymmetricKeyType !== 'ml-dsa-65') throw new TypeError('mlDsaPublicKeyPem must use ML-DSA-65');
  return key;
}
const mlDsaKeyIdOf = pem => createHash('sha256')
  .update(mlDsaPublicKey(pem).export({ type: 'spki', format: 'der' })).digest('hex');
function dualRegistrationPayload({ username, signingPublicKeyPem, encryptionPublicKeyPem,
  mlDsaPublicKeyPem, mlDsaKeyId, createdAt }) {
  return { version: 2, protocol: DUAL_PROTOCOL, username, signingPublicKeyPem,
    encryptionPublicKeyPem, mlDsaPublicKeyPem, mlDsaKeyId, createdAt };
}
export function createSocialIdentityRegistrationDual({ username, signingPrivateKeyPem,
  signingPublicKeyPem, encryptionPublicKeyPem, mlDsaPrivateKeyPem, mlDsaPublicKeyPem,
  createdAt = Date.now() }) {
  validUsername(username);
  const signingPublicKey = publicKeyOfType(signingPublicKeyPem, 'signingPublicKeyPem', 'ed25519');
  publicKeyOfType(encryptionPublicKeyPem, 'encryptionPublicKeyPem', 'x25519');
  const mlDsaPub = mlDsaPublicKey(mlDsaPublicKeyPem);
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative safe integer');
  let signingPrivateKey; let mlDsaPrivateKey;
  try { signingPrivateKey = createPrivateKey(signingPrivateKeyPem); }
  catch { throw new TypeError('signingPrivateKeyPem is invalid'); }
  try { mlDsaPrivateKey = createPrivateKey(mlDsaPrivateKeyPem); }
  catch {
    throw Object.assign(new TypeError('mlDsaPrivateKeyPem is invalid or ML-DSA unsupported'),
      { code: 'ZION_MLDSA_UNSUPPORTED' });
  }
  if (signingPrivateKey.asymmetricKeyType !== 'ed25519' ||
      !createPublicKey(signingPrivateKey).export({ type: 'spki', format: 'der' })
        .equals(signingPublicKey.export({ type: 'spki', format: 'der' }))) {
    throw new TypeError('signingPrivateKeyPem does not match signingPublicKeyPem');
  }
  if (mlDsaPrivateKey.asymmetricKeyType !== 'ml-dsa-65' ||
      !createPublicKey(mlDsaPrivateKey).export({ type: 'spki', format: 'der' })
        .equals(mlDsaPub.export({ type: 'spki', format: 'der' }))) {
    throw new TypeError('mlDsaPrivateKeyPem does not match mlDsaPublicKeyPem');
  }
  const mlDsaKeyId = mlDsaKeyIdOf(mlDsaPublicKeyPem);
  const payload = dualRegistrationPayload({ username, signingPublicKeyPem,
    encryptionPublicKeyPem, mlDsaPublicKeyPem, mlDsaKeyId, createdAt });
  const bytes = Buffer.from(canonical(payload));
  const { protocol: _protocol, ...record } = payload;
  return Object.freeze({ ...record,
    identityId: identityId(signingPublicKeyPem),
    proof: sign(null, bytes, signingPrivateKey).toString('base64'),
    mlDsaProof: sign(null, bytes, mlDsaPrivateKey).toString('base64') });
}
/**
 * Cheap shape pre-check (optimization cycle 2): field set, types,
 * length bounds, id formats and freshness only — no key parsing, no
 * hashing, no signature work. Anything this rejects, full dual
 * verification also rejects; it exists so malformed floods are turned
 * away before the expensive ML-DSA SPKI parse/verify. Same boolean
 * for every failure (no oracle distinguishing shape from crypto).
 */
export function dualRegistrationShapeOk(registration, { now, maxAgeMs = MAX_PROOF_AGE_MS } = {}) {
  if (!exactFields(registration, DUAL_REGISTRATION_FIELDS) || registration.version !== 2) return false;
  if (typeof registration.username !== 'string' || !USERNAME.test(registration.username)) return false;
  if (typeof registration.signingPublicKeyPem !== 'string' ||
      registration.signingPublicKeyPem.length > MAX_KEY_PEM_CHARS ||
      typeof registration.encryptionPublicKeyPem !== 'string' ||
      registration.encryptionPublicKeyPem.length > MAX_KEY_PEM_CHARS ||
      typeof registration.mlDsaPublicKeyPem !== 'string' ||
      registration.mlDsaPublicKeyPem.length > MAX_MLDSA_KEY_PEM_CHARS) return false;
  if (typeof registration.mlDsaKeyId !== 'string' ||
      !/^[a-f0-9]{64}$/.test(registration.mlDsaKeyId) ||
      typeof registration.identityId !== 'string' ||
      !/^zion:[a-f0-9]{64}$/.test(registration.identityId)) return false;
  if (!Number.isSafeInteger(registration.createdAt) || registration.createdAt < 0) return false;
  if (now !== undefined &&
      (registration.createdAt > now + 30_000 || now - registration.createdAt > maxAgeMs)) return false;
  // Exact canonical base64 lengths: 64 B -> 88 chars, 3309 B -> 4412.
  if (typeof registration.proof !== 'string' || registration.proof.length !== 88 ||
      typeof registration.mlDsaProof !== 'string' ||
      registration.mlDsaProof.length !== 4412) return false;
  return true;
}
function verifyDualRegistration(registration, { now, maxAgeMs }) {
  try {
    if (!dualRegistrationShapeOk(registration, { now, maxAgeMs })) return false;
    const proof = decodeCanonicalProof(registration.proof);
    if (!proof) return false;
    const mlDsaProof = Buffer.from(registration.mlDsaProof, 'base64');
    if (mlDsaProof.length !== MLDSA_SIGNATURE_BYTES ||
        mlDsaProof.toString('base64') !== registration.mlDsaProof) return false;
    const signingPublicKey = publicKeyOfType(registration.signingPublicKeyPem, 'signingPublicKeyPem', 'ed25519');
    publicKeyOfType(registration.encryptionPublicKeyPem, 'encryptionPublicKeyPem', 'x25519');
    const mlDsaPub = mlDsaPublicKey(registration.mlDsaPublicKeyPem);
    if (registration.mlDsaKeyId !== mlDsaKeyIdOf(registration.mlDsaPublicKeyPem)) return false;
    if (registration.identityId !== identityId(registration.signingPublicKeyPem)) return false;
    const bytes = Buffer.from(canonical(dualRegistrationPayload(registration)));
    return verify(null, bytes, signingPublicKey, proof) &&
      verify(null, bytes, mlDsaPub, mlDsaProof);
  } catch { return false; }
}
export function verifySocialIdentityRegistrationDual(registration,
  { now = Date.now(), maxAgeMs = MAX_PROOF_AGE_MS } = {}) {
  return verifyDualRegistration(registration, { now, maxAgeMs });
}

/**
 * Small persistent profile directory. Identity IDs are fingerprints of signing keys;
 * usernames are unique labels, not proof of a person's real-world identity.
 * This is a local trust directory, not global consensus or a Sybil-resistant registry.
 */
export class SocialIdentityDirectory {
  #records = new Map();
  #usernames = new Map();
  #sortedIds = []; // identityIds in list() order, maintained on insert (M3)
  #loaded = false;
  #writeChain = Promise.resolve();

  constructor(options = {}) {
    const known = ['filePath', 'now', 'maxProfiles', 'maxFileBytes', 'allowDualSignature', 'requireDualSignature', 'allowCompactDual', 'dualVerifier', 'revokedProfilePolicy'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown social identity directory option');
    const { filePath, now = () => Date.now(), maxProfiles = 100_000, maxFileBytes = 64 * 1024 * 1024,
      allowDualSignature = false, requireDualSignature = false, allowCompactDual = false,
      dualVerifier = null, revokedProfilePolicy = 'keep' } = options;
    if (typeof allowDualSignature !== 'boolean' || typeof requireDualSignature !== 'boolean' ||
        typeof allowCompactDual !== 'boolean' ||
        (requireDualSignature && options.allowDualSignature === false)) {
      throw new TypeError('invalid dual-signature directory configuration');
    }
    this.allowDualSignature = allowDualSignature || requireDualSignature;
    this.requireDualSignature = requireDualSignature;
    this.allowCompactDual = allowCompactDual;
    // Opt-in (optimization cycle 12): 'keep' (default) serves stored
    // profiles whose ML-DSA key was later revoked; 'delete' purges
    // them from memory and disk on revoke and on init when the
    // verifier already carries restored revocations.
    if (!['keep', 'delete'].includes(revokedProfilePolicy)) {
      throw new TypeError('invalid revokedProfilePolicy');
    }
    this.revokedProfilePolicy = revokedProfilePolicy;
    // Opt-in verify cache/rate/revocation (optimization cycle 6). The
    // verifier owns its clock; share `now` with the directory when
    // constructing it so freshness checks agree.
    if (dualVerifier !== null &&
        (typeof dualVerifier.verify !== 'function' ||
         typeof dualVerifier.revokeMlDsaKeyId !== 'function' ||
         typeof dualVerifier.isRevoked !== 'function')) {
      throw new TypeError('dualVerifier must be a DualRegistrationVerifier');
    }
    this.dualVerifier = dualVerifier;
    if (typeof filePath !== 'string' || !filePath) throw new TypeError('filePath is required');
    if (typeof now !== 'function' || !Number.isSafeInteger(maxProfiles) || maxProfiles < 1 || maxProfiles > 1_000_000 || !Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1024 || maxFileBytes > 1024 * 1024 * 1024) throw new TypeError('invalid directory configuration');
    this.filePath = resolve(filePath);
    this.now = now;
    this.maxProfiles = maxProfiles;
    this.maxFileBytes = maxFileBytes;
  }

  async init() {
    if (this.#loaded) return this;
    await mkdir(dirname(this.filePath), { recursive: true });
    try {
      // Byte ceiling before parse (B5); the profile-count cap below then
      // bounds entry validation. Owners with more/larger profiles raise
      // maxFileBytes together with maxProfiles.
      const parsed = JSON.parse((await readBoundedFile(this.filePath, this.maxFileBytes, { noFollow: false })).toString('utf8'));
      if (!exactFields(parsed, ['schema', 'profiles']) || parsed.schema !== SCHEMA || !Array.isArray(parsed.profiles)) throw new Error('invalid directory schema');
      if (parsed.profiles.length > this.maxProfiles) throw new Error('directory profile limit exceeded');
      for (const profile of parsed.profiles) {
        // Version-pinned stored verification; dual policy fail-closed:
        // default directory refuses stored v2, require-dual refuses v1.
        const storedOk = profile?.version === 3
          ? this.allowCompactDual && verifyStoredCompact(profile)
          : profile?.version === 2
            ? this.allowDualSignature && verifyDualRegistration(profile, {})
            : profile?.version === 1 && !this.requireDualSignature && verifyStoredProof(profile);
        if (!profile || profile.identityId !== identityId(profile.signingPublicKeyPem) || !storedOk) throw new Error('invalid stored identity profile');
        if (this.#records.has(profile.identityId) || this.#usernames.has(profile.username)) throw new Error('duplicate stored identity profile');
        this.#records.set(profile.identityId, Object.freeze(structuredClone(profile)));
        this.#usernames.set(profile.username, profile.identityId);
        this.#sortedIds.push(profile.identityId);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw new Error(`Unable to load identity directory: ${error.message}`);
    }
    this.#sortedIds.sort();
    if (this.revokedProfilePolicy === 'delete' && this.dualVerifier) {
      const records = new Map(this.#records);
      const usernames = new Map(this.#usernames);
      const sortedIds = [...this.#sortedIds];
      if (this.#purgeRevoked(null) > 0) {
        try { await this.#persist(); }
        catch (error) {
          this.#records = records; this.#usernames = usernames;
          this.#sortedIds = sortedIds;
          throw new Error(`Unable to purge revoked profiles: ${error.message}`);
        }
      }
    }
    this.#loaded = true;
    return this;
  }

  async register(registration, { peerId } = {}) {
    await this.init();
    if (registration?.version === 2) {
      if (!this.allowDualSignature) throw new TypeError('dual-signature registration not enabled');
      const ok = this.dualVerifier
        ? this.dualVerifier.verify(registration, { peerId })
        : verifySocialIdentityRegistrationDual(registration, { now: this.now() });
      if (!ok) throw new TypeError('invalid or expired identity proof');
    } else {
      if (this.requireDualSignature) throw new TypeError('dual-signature registration required');
      if (!verifySocialIdentityRegistration(registration, { now: this.now() })) throw new TypeError('invalid or expired identity proof');
    }
    return this.#mutate(() => this.#insert(registration));
  }

  #insert(registration) {
    const existing = this.#records.get(registration.identityId);
    if (existing) {
      if (existing.username !== registration.username || existing.encryptionPublicKeyPem !== registration.encryptionPublicKeyPem || existing.signingPublicKeyPem !== registration.signingPublicKeyPem) throw new Error('identity already registered with different profile data');
      if (existing.version >= 2 && registration.version < 2) {
        throw Object.assign(new Error('dual-signature downgrade rejected'),
          { code: 'DUAL_SIGNATURE_DOWNGRADE' });
      }
      if (existing.version < 2 && registration.version >= 2) {
        const record = Object.freeze(structuredClone(registration));
        this.#records.set(record.identityId, record);
        return { created: false, upgraded: true, profile: publicProfile(record) };
      }
      if (existing.version >= 2 && registration.version >= 2 &&
          (existing.mlDsaPublicKeyPem !== registration.mlDsaPublicKeyPem ||
           existing.mlDsaKeyId !== registration.mlDsaKeyId)) {
        throw new Error('identity already registered with different profile data');
      }
      return { created: false, profile: publicProfile(existing), unchanged: true };
    }
    if (this.#usernames.has(registration.username)) throw Object.assign(new Error('username already taken'), { code: 'USERNAME_TAKEN' });
    if (this.#records.size >= this.maxProfiles) throw new Error('identity directory capacity reached');
    const record = Object.freeze(structuredClone(registration));
    this.#records.set(record.identityId, record);
    this.#usernames.set(record.username, record.identityId);
    let lo = 0; let hi = this.#sortedIds.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (this.#sortedIds[mid] < record.identityId) lo = mid + 1; else hi = mid; }
    this.#sortedIds.splice(lo, 0, record.identityId);
    return { created: true, profile: publicProfile(record) };
  
  }

  /**
   * Compact dual v3 registration (optimization cycle 4, opt-in via
   * allowCompactDual). The frame references the ML-DSA key by
   * fingerprint; the caller pins the key PEM once here and the
   * directory persists frame+key, re-verifies both signatures on
   * reload, and can re-export the exact frame for transport/gossip.
   */
  async registerCompactDual(frame, { mlDsaPublicKeyPem } = {}) {
    await this.init();
    if (!this.allowCompactDual) throw new TypeError('compact dual registration not enabled');
    const profile = verifySocialIdentityRegistrationCompactDual(frame,
      { resolveMlDsaPublicKeyPem: () => mlDsaPublicKeyPem, now: this.now() });
    if (!profile) throw new TypeError('invalid or expired identity proof');
    if (this.dualVerifier?.isRevoked(profile.mlDsaKeyId)) {
      throw new TypeError('invalid or expired identity proof');
    }
    const registration = { ...profile, mlDsaPublicKeyPem,
      compactFrame: Buffer.from(frame).toString('base64') };
    return this.#mutate(() => this.#insert(registration));
  }

  /**
   * Revoke an ML-DSA keyId through the opt-in verifier: subsequent v2
   * and v3 registrations with that key are rejected and cached
   * verifications purged. Validation and revocation are synchronous
   * (fail-closed immediately, as before); the returned Promise
   * resolves the stored-profile policy: 'keep' (default) leaves
   * already-stored profiles served, 'delete' purges every stored
   * v2/v3 profile with that key, frees its username and persists
   * atomically (memory rolls back if the write fails; the revocation
   * itself stands). Await it before reusing a freed username.
   */
  revokeMlDsaKeyId(mlDsaKeyId) {
    if (!this.dualVerifier) throw new TypeError('dualVerifier not enabled');
    this.dualVerifier.revokeMlDsaKeyId(mlDsaKeyId);
    const policy = this.revokedProfilePolicy;
    if (policy === 'keep') {
      return Promise.resolve(Object.freeze(
        { mlDsaKeyId, deletedProfiles: 0, policy }));
    }
    return (async () => {
      await this.init(); // init purge may already have removed them
      const { deletedProfiles } = await this.#mutate(() => {
        const deleted = this.#purgeRevoked(mlDsaKeyId);
        return deleted === 0
          ? { unchanged: true, deletedProfiles: 0 }
          : { deletedProfiles: deleted };
      });
      return Object.freeze({ mlDsaKeyId, deletedProfiles, policy });
    })();
  }

  /** Remove stored profiles with a revoked ML-DSA key (one keyId, or
   * every revoked key when null). v1 profiles have no ML-DSA key and
   * are never touched. Returns how many profiles were removed. */
  #purgeRevoked(mlDsaKeyId) {
    let deleted = 0;
    for (const [id, record] of this.#records) {
      if (!record.mlDsaKeyId) continue;
      const match = mlDsaKeyId !== null
        ? record.mlDsaKeyId === mlDsaKeyId
        : this.dualVerifier.isRevoked(record.mlDsaKeyId);
      if (!match) continue;
      this.#records.delete(id);
      if (this.#usernames.get(record.username) === id) {
        this.#usernames.delete(record.username);
      }
      deleted++;
    }
    if (deleted > 0) {
      this.#sortedIds = this.#sortedIds.filter(id => this.#records.has(id));
    }
    return deleted;
  }

  /** Exact stored v3 frame for re-export, or null (v1/v2/unknown). */
  async getCompactDualFrame(id) {
    if (typeof id !== 'string' || id.length < 1 || id.length > 128) return null;
    await this.init();
    const record = this.#records.get(id);
    return record?.version === 3 ? Buffer.from(record.compactFrame, 'base64') : null;
  }

  async getById(id) { if (typeof id !== 'string' || id.length < 1 || id.length > 128) return null; await this.init(); const record = this.#records.get(id); return record ? publicProfile(record) : null; }
  async getByUsername(username) { if (typeof username !== 'string' || !USERNAME.test(username)) return null; await this.init(); const id = this.#usernames.get(username); return id ? publicProfile(this.#records.get(id)) : null; }
  async list(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => k !== 'limit' && k !== 'after')) {
      throw new TypeError('Unknown social identity directory list option');
    }
    const { limit = 50, after = '' } = options;
    await this.init();
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new RangeError('limit must be between 1 and 100');
    if (typeof after !== 'string' || after.length > 128) throw new RangeError('after cursor must be a string of at most 128 characters');
    // Binary-search the maintained index instead of sorting every profile
    // on each public list request (M3).
    let lo = 0; let hi = this.#sortedIds.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (this.#sortedIds[mid] <= after) lo = mid + 1; else hi = mid; }
    return this.#sortedIds.slice(lo, lo + limit).map(id => publicProfile(this.#records.get(id)));
  }
  async stats() { await this.init(); return Object.freeze({ profiles: this.#records.size, usernames: this.#usernames.size }); }

  #mutate(operation) {
    const task = this.#writeChain.then(async () => {
      // Snapshot before mutating: if persistence fails (including the
      // maxFileBytes write ceiling below), memory must not keep serving a
      // profile that was never durably stored.
      const records = new Map(this.#records);
      const usernames = new Map(this.#usernames);
      const sortedIds = [...this.#sortedIds];
      try {
        const result = operation();
        // Idempotent re-registration changed nothing: skip the file
        // rewrite (durability is unaffected, state is identical).
        if (result?.unchanged) { const { unchanged, ...rest } = result; return rest; }
        await this.#persist();
        return result;
      } catch (error) {
        this.#records = records;
        this.#usernames = usernames;
        this.#sortedIds = sortedIds;
        throw error;
      }
    });
    this.#writeChain = task.catch(() => {});
    return task;
  }
  async #persist() {
    const serialized = JSON.stringify({ schema: SCHEMA, profiles: [...this.#records.values()] });
    // Mirror the load ceiling on write: init() refuses a file larger than
    // maxFileBytes, so persisting one would brick the directory on the
    // next restart even though register() reported success.
    if (Buffer.byteLength(serialized, 'utf8') > this.maxFileBytes) {
      throw Object.assign(new Error('identity directory storage capacity reached'), { code: 'DIRECTORY_STORAGE_CAPACITY' });
    }
    const temp = `${this.filePath}.${randomBytes(8).toString('hex')}.tmp`;
    try {
      await writeFile(temp, serialized, { mode: 0o600, flag: 'wx' });
      await rename(temp, this.filePath);
    } catch (error) {
      try { await unlink(temp); } catch {}
      throw error;
    }
  }
}

function verifyStoredProof(profile) {
  try {
    // Same strict v1 shape as a fresh registration, minus the freshness
    // window: a stored record with unknown fields, wrong key types or a
    // non-canonical proof fails closed on load instead of being served.
    if (!exactFields(profile, REGISTRATION_FIELDS) || profile.version !== SCHEMA || !USERNAME.test(profile.username)) return false;
    if (!Number.isSafeInteger(profile.createdAt) || profile.createdAt < 0) return false;
    const signingPublicKey = publicKeyOfType(profile.signingPublicKeyPem, 'signingPublicKeyPem', 'ed25519');
    publicKeyOfType(profile.encryptionPublicKeyPem, 'encryptionPublicKeyPem', 'x25519');
    const proof = decodeCanonicalProof(profile.proof);
    if (!proof) return false;
    const payload = registrationPayload(profile);
    return verify(null, Buffer.from(canonical(payload)), signingPublicKey, proof);
  } catch { return false; }
}
function publicProfile(record) {
  const base = { identityId: record.identityId, username: record.username, signingPublicKeyPem: record.signingPublicKeyPem, encryptionPublicKeyPem: record.encryptionPublicKeyPem, createdAt: record.createdAt };
  return Object.freeze(record.version >= 2
    ? { ...base, version: record.version, mlDsaPublicKeyPem: record.mlDsaPublicKeyPem, mlDsaKeyId: record.mlDsaKeyId }
    : base);
}

function verifyStoredCompact(profile) {
  try {
    if (!exactFields(profile, COMPACT_REGISTRATION_FIELDS) || profile.version !== 3) return false;
    if (typeof profile.compactFrame !== 'string' || profile.compactFrame.length > 8192) return false;
    const frame = Buffer.from(profile.compactFrame, 'base64');
    if (frame.toString('base64') !== profile.compactFrame) return false;
    // Freshness is a registration-time check; stored verification pins
    // `now` to the frame's own createdAt and re-checks both signatures
    // plus every stored field against the verified frame profile.
    const verified = verifySocialIdentityRegistrationCompactDual(frame,
      { resolveMlDsaPublicKeyPem: () => profile.mlDsaPublicKeyPem,
        now: profile.createdAt, maxAgeMs: 0 });
    return !!verified && verified.username === profile.username &&
      verified.identityId === profile.identityId &&
      verified.createdAt === profile.createdAt &&
      verified.signingPublicKeyPem === profile.signingPublicKeyPem &&
      verified.encryptionPublicKeyPem === profile.encryptionPublicKeyPem &&
      verified.mlDsaKeyId === profile.mlDsaKeyId;
  } catch { return false; }
}
