// Opt-in witness cosigning (anti-rollback), promoted from
// pesquisa/witness-cosigning/ (IDEIA-WITNESS-COSIGNING-ANTI-ROLLBACK).
// Not wired into any default path: callers opt in explicitly.
// A witness cosigns only a checkpoint that is a consistent extension
// (RFC 6962/9162 consistency proof) of the last checkpoint it saw;
// fork or rollback is refused fail-closed. Limits: consistency, not
// completeness; no transport or disk persistence here -- the caller
// persists `witness.last` before replying, as in the prototype.
import { createHash, KeyObject, sign, verify } from 'node:crypto';
import { requireMlDsaSupport } from './peer-security.js';

const H = (buf) => createHash('sha256').update(buf).digest();
const nodeHash = (l, r) => H(Buffer.concat([Buffer.from([1]), l, r]));
const largestPow2Less = (n) => 1 << (31 - Math.clz32(n - 1));
export const MAX_CHECKPOINT_SIZE = 2 ** 31 - 1;
export const MAX_PROOF_NODES = 64;
export const MAX_LEAVES = 2 ** 20;

export const MAX_LEAF_BYTES = 1024 * 1024;
export const leafHash = (data) => {
  // Fail closed on coercible junk (number/array/object): Buffer.from
  // would silently wrap/truncate it into a leaf nobody declared.
  // Bounded too: an unbounded leaf is a hashing/memory DoS.
  if (!(typeof data === 'string' || data instanceof Uint8Array) ||
      data.length > MAX_LEAF_BYTES) throw new Error('invalid leaf data');
  const bytes = typeof data === 'string' ? Buffer.from(data) : Buffer.from(data);
  if (bytes.length > MAX_LEAF_BYTES) throw new Error('invalid leaf data');
  return H(Buffer.concat([Buffer.from([0]), bytes]));
};

function checkCheckpoint(cp) {
  // Unknown fields reject: an extra key (e.g. a second root/size
  // spelling) must not ride along silently in a signed checkpoint.
  if (!cp || typeof cp !== 'object' || Array.isArray(cp) ||
      Reflect.ownKeys(cp).some((k) => !['size', 'root'].includes(k)))
    throw new Error('invalid checkpoint');
  // Read each field exactly once into locals: a getter returning a
  // different size/root on re-read must not split validation from use.
  const { size, root } = cp;
  if (!Number.isSafeInteger(size) || size < 0 ||
      size > MAX_CHECKPOINT_SIZE) throw new Error('invalid checkpoint size');
  if (!Buffer.isBuffer(root) || root.length !== 32)
    throw new Error('invalid checkpoint root');
  // Snapshot copy: later mutation of the caller's root cannot rewrite
  // the checkpoint that was validated/signed/stored (TOCTOU).
  return { size, root: Buffer.from(root) };
}
function checkProof(proof) {
  if (!Array.isArray(proof) || proof.length > MAX_PROOF_NODES ||
      proof.some((p) => !Buffer.isBuffer(p) || p.length !== 32))
    throw new Error('invalid consistency proof');
  // Snapshot copies: getters/mutation after validation must not swap
  // proof nodes mid-verification (same TOCTOU class as checkpoints).
  return proof.map((p) => Buffer.from(p));
}

function checkLeaves(leaves) {
  // Tree building is O(n) memory/recursion: cap leaves well below the
  // checkpoint-size ceiling so a huge array cannot DoS the witness.
  if (!Array.isArray(leaves) || leaves.length > MAX_LEAVES)
    throw new Error('invalid leaves');
  // Snapshot each element exactly once: a getter swapping a leaf
  // after validation must not change the tree that was checked.
  const snap = leaves.map((l) => l);
  if (snap.some((l) => !Buffer.isBuffer(l) || l.length !== 32))
    throw new Error('invalid leaves');
  return snap.map((l) => Buffer.from(l));
}
export function merkleRoot(rawLeaves) {
  const leaves = checkLeaves(rawLeaves);
  if (!leaves.length) return H(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  const k = largestPow2Less(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

function subproof(m, leaves, b) {
  const n = leaves.length;
  if (m === n) return b ? [] : [merkleRoot(leaves)];
  const k = largestPow2Less(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), b), merkleRoot(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), merkleRoot(leaves.slice(0, k))];
}
export const consistencyProof = (oldSize, rawLeaves) => {
  const leaves = checkLeaves(rawLeaves);
  if (!Number.isSafeInteger(oldSize) || oldSize < 0 || oldSize > leaves.length)
    throw new Error('invalid old size');
  return oldSize === 0 ? [] : subproof(oldSize, leaves, true);
};

export function verifyConsistency(m, rawOldRoot, n, rawNewRoot, rawProof) {
  const oldRoot = checkCheckpoint({ size: m, root: rawOldRoot }).root;
  const newRoot = checkCheckpoint({ size: n, root: rawNewRoot }).root;
  let proof = checkProof(rawProof);
  if (m > n) return false;
  if (m === n) return proof.length === 0 && oldRoot.equals(newRoot);
  if (m === 0) return proof.length === 0;
  // An empty proof for a non-trivial extension is a refusal, not a
  // crash on proof[0] (fail closed, never throw on attacker input).
  if (proof.length === 0 && (m & (m - 1)) !== 0) return false;
  if ((m & (m - 1)) === 0) proof = [oldRoot, ...proof];
  let fn = m - 1, sn = n - 1;
  while (fn & 1) { fn >>= 1; sn >>= 1; }
  let fr = proof[0], sr = proof[0];
  for (const p of proof.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      fr = nodeHash(p, fr); sr = nodeHash(p, sr);
      while (fn !== 0 && !(fn & 1)) { fn >>= 1; sn >>= 1; }
    } else sr = nodeHash(sr, p);
    fn >>= 1; sn >>= 1;
  }
  return fr.equals(oldRoot) && sr.equals(newRoot) && sn === 0;
}

export const checkpointBytes = (cp) => {
  const snap = checkCheckpoint(cp);
  return Buffer.from(`zion-checkpoint-v1\n${snap.size}\n${snap.root.toString('base64')}\n`);
};

// Bounded memoization of pure Ed25519 operations. Ed25519 signing is
// deterministic (RFC 8032): same key object + same bytes always yield
// the identical signature, and verify is a pure function of (key,
// bytes, signature). KeyObjects are immutable, so caching by object
// identity cannot change any result; it only avoids re-paying the
// curve math when the same keys sign/verify the same checkpoints
// repeatedly (the seeded witness experiments do this thousands of
// times). Non-Ed25519 keys (e.g. ML-DSA, whose signing is randomized)
// and non-KeyObject inputs bypass the cache entirely, preserving
// their exact behavior including thrown errors. Maps are bounded and
// cleared wholesale at the cap; cached signatures are copied out so
// caller mutation cannot poison later hits.
const signCache = new WeakMap(); // privateKey -> Map<sha256(bytes), Buffer>
const verifyCache = new WeakMap(); // publicKey -> Map<sha256(bytes\0sig), bool>
const CACHE_CAP = 2048;
const cacheFor = (cache, key) => {
  let m = cache.get(key);
  if (!m) { m = new Map(); cache.set(key, m); }
  if (m.size >= CACHE_CAP) m.clear();
  return m;
};
export function cachedEd25519Sign(privateKey, bytes) {
  if (!(privateKey instanceof KeyObject) ||
      privateKey.asymmetricKeyType !== 'ed25519' ||
      !(bytes instanceof Uint8Array))
    return sign(null, bytes, privateKey);
  const m = cacheFor(signCache, privateKey);
  const id = H(bytes).toString('hex');
  let sig = m.get(id);
  if (!sig) { sig = sign(null, bytes, privateKey); m.set(id, sig); }
  return Buffer.from(sig);
}
export function cachedEd25519Verify(publicKey, bytes, signature) {
  if (!(publicKey instanceof KeyObject) ||
      !(bytes instanceof Uint8Array) || !(signature instanceof Uint8Array))
    return verify(null, bytes, publicKey, signature);
  const m = cacheFor(verifyCache, publicKey);
  const id = createHash('sha256').update(bytes).update('\0')
    .update(signature).digest('hex');
  let ok = m.get(id);
  if (ok === undefined) {
    ok = verify(null, bytes, publicKey, signature); m.set(id, ok);
  }
  return ok;
}

// Dual cosigning (opt-in, docs/DUAL_SAFETY_WITNESS_CYCLES.md cycle 3):
// both signatures cover domain-separated bytes binding protocol, both
// key ids, size and root; a v1 checkpoint signature cannot replay as
// the Ed25519 half, and neither half alone is the dual claim.
const spkiId = key => createHash('sha256')
  .update(key.export({ type: 'spki', format: 'der' })).digest('hex');
export const dualCheckpointBytes = (cp, ed25519KeyId, mlDsaKeyId) => {
  const snap = checkCheckpoint(cp);
  if (!/^[a-f0-9]{64}$/.test(ed25519KeyId ?? '') ||
      !/^[a-f0-9]{64}$/.test(mlDsaKeyId ?? '')) {
    throw new Error('invalid witness key id');
  }
  return Buffer.from('zion-checkpoint-v2-dual-ed25519-mldsa65\n' +
    `${ed25519KeyId}\n${mlDsaKeyId}\n${snap.size}\n${snap.root.toString('base64')}\n`);
};

export class WitnessCosigner {
  // last: previously persisted checkpoint {size, root} or null.
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['privateKey','publicKey','last','mlDsaPrivateKey','mlDsaPublicKey'].includes(k))) throw new TypeError('Unknown witness cosigner option');
    const { privateKey, publicKey, last = null, mlDsaPrivateKey, mlDsaPublicKey } = options;
    if (!privateKey || !publicKey) throw new Error('witness keys required');
    // A mismatched pair cosigns signatures no quorum can ever verify;
    // prove the pair matches at construction, fail closed otherwise.
    try {
      const probe = Buffer.from('zion-witness-keypair-check');
      if (!cachedEd25519Verify(publicKey, probe, cachedEd25519Sign(privateKey, probe)))
        throw new Error('mismatch');
    } catch { throw new Error('witness keypair mismatch'); }
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.last = last ? checkCheckpoint(last) : null;
    // Optional ML-DSA-65 pair for dual cosigning: both or neither,
    // matching pair proven now, Ed25519 main key pinned for dual.
    if ((mlDsaPrivateKey === undefined) !== (mlDsaPublicKey === undefined)) {
      throw new Error('dual witness requires both ML-DSA keys');
    }
    this.mlDsaPrivateKey = null;
    this.mlDsaPublicKey = null;
    this.mlDsaKeyId = null;
    if (mlDsaPrivateKey !== undefined) {
      requireMlDsaSupport();
      try {
        if (privateKey.asymmetricKeyType !== 'ed25519' ||
            publicKey.asymmetricKeyType !== 'ed25519' ||
            mlDsaPrivateKey.asymmetricKeyType !== 'ml-dsa-65' ||
            mlDsaPublicKey.asymmetricKeyType !== 'ml-dsa-65') throw new Error('type');
        const probe = Buffer.from('zion-witness-mldsa-keypair-check');
        if (!verify(null, probe, mlDsaPublicKey, sign(null, probe, mlDsaPrivateKey))) {
          throw new Error('mismatch');
        }
      } catch { throw new Error('dual witness keypair mismatch'); }
      this.mlDsaPrivateKey = mlDsaPrivateKey;
      this.mlDsaPublicKey = mlDsaPublicKey;
      this.mlDsaKeyId = spkiId(mlDsaPublicKey);
    }
  }
  #checkConsistent(rawCp, rawProof) {
    const cp = checkCheckpoint(rawCp); const proof = checkProof(rawProof);
    if (this.last) {
      if (cp.size < this.last.size) throw new Error('rollback refused');
      if (!verifyConsistency(this.last.size, this.last.root, cp.size, cp.root, proof))
        throw new Error('fork/inconsistent checkpoint refused');
    }
    return cp;
  }
  cosign(rawCp, proof) {
    const cp = this.#checkConsistent(rawCp, proof);
    // Sign before advancing state: a signing failure (bad key) must
    // not leave `last` pointing at a checkpoint never cosigned.
    const signature = cachedEd25519Sign(this.privateKey, checkpointBytes(cp));
    this.last = { size: cp.size, root: Buffer.from(cp.root) }; // cp already snapshot
    return signature;
  }
  cosignDual(rawCp, proof) {
    if (!this.mlDsaPrivateKey) throw new Error('dual witness keys not configured');
    requireMlDsaSupport();
    const cp = this.#checkConsistent(rawCp, proof);
    const bytes = dualCheckpointBytes(cp, spkiId(this.publicKey), this.mlDsaKeyId);
    const ed25519Signature = cachedEd25519Sign(this.privateKey, bytes);
    const mlDsaSignature = sign(null, bytes, this.mlDsaPrivateKey);
    this.last = { size: cp.size, root: Buffer.from(cp.root) };
    return Object.freeze({ version: 2, mlDsaKeyId: this.mlDsaKeyId,
      ed25519Signature, mlDsaSignature });
  }
}

// KeyObject identity -> SPKI hex, computed via the prototype export
// (own-property export spoofing stays defeated; KeyObjects immutable).
const spkiIdCache = new WeakMap();
// Optional witness tombstone seed (opt-in/default-off,
// docs/witness-cosigning-tombstone-seed.md): revokedWitnessKeyIds are
// sha256(SPKI DER) hex (the dual key-id form); a seeded witness never
// counts toward quorum even if its key is still pinned. Array snapshot
// or live Set read per call, <=4096; malformed seed fails closed.
function revokedWitnessSeed(options) {
  if (options === undefined) return new Set();
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => k !== 'revokedWitnessKeyIds'))
    throw new Error('invalid quorum inputs');
  const seed = options.revokedWitnessKeyIds ?? null;
  if (seed === null) return new Set();
  const ids = seed instanceof Set ? [...seed] : seed;
  if (!Array.isArray(ids) || ids.length > 4096 ||
      ids.some(id => !/^[a-f0-9]{64}$/.test(id ?? '')))
    throw new Error('invalid quorum inputs');
  return new Set(ids);
}
export function countCosigningQuorum(rawCp, rawCosignatures, rawPublicKeys, options) {
  const revoked = revokedWitnessSeed(options);
  const cp = checkCheckpoint(rawCp);
  // Snapshot array elements once: getters swapping a signature/key
  // mid-count must not change what was validated/counted.
  // Snapshot signature bytes too, bounded: an oversized/coercible
  // signature is a verify() DoS and never counts (fail closed).
  // Bound before snapshotting: mapping a huge attacker array first
  // would run every element getter/copy before the length check.
  if ((Array.isArray(rawCosignatures) && rawCosignatures.length > 64) ||
      (Array.isArray(rawPublicKeys) && rawPublicKeys.length > 64))
    throw new Error('invalid quorum inputs');
  const cosignatures = Array.isArray(rawCosignatures) ? rawCosignatures.map((s) => s instanceof Uint8Array && s.length <= 1024 ? Buffer.from(s) : null) : rawCosignatures;
  const publicKeys = Array.isArray(rawPublicKeys) ? rawPublicKeys.map((k) => k) : rawPublicKeys;
  if (!Array.isArray(cosignatures) || !Array.isArray(publicKeys) ||
      cosignatures.length > 64 || publicKeys.length > 64 ||
      // A throwing type/export getter is invalid input, not a crash
      // with the attacker's error escaping the fail-closed check.
      publicKeys.some((key) => {
        try {
          return !key || key.type !== 'public' ||
            typeof key.export !== 'function';
        } catch { return true; }
      }))
    throw new Error('invalid quorum inputs');
  // Distinct keys only: one witness must not fill the quorum alone.
  const seen = new Set();
  const bytes = checkpointBytes(cp);
  let ok = 0;
  // The verifier's key set may be larger than the envelope: a
  // deployment rotating witnesses holds old+new keys while an
  // envelope carries only the cosignatures it collected. Match each
  // cosignature to a distinct key instead of requiring positional
  // equality, which made such envelopes unverifiable.
  for (const sig of cosignatures) {
    if (!sig) continue;
    for (const key of publicKeys) {
      // Only a real KeyObject counts, and its identity comes from
      // the prototype export: an own-property export() returning
      // fresh bytes per call let one witness fill the quorum alone.
      if (!(key instanceof KeyObject)) continue;
      let id = spkiIdCache.get(key);
      if (id === undefined) {
        try {
          id = Object.getPrototypeOf(key).export.call(
            key, { type: 'spki', format: 'der' }).toString('hex');
        } catch { continue; }
        spkiIdCache.set(key, id);
      }
      if (seen.has(id)) continue;
      if (revoked.size && revoked.has(
        createHash('sha256').update(Buffer.from(id, 'hex')).digest('hex')))
        continue;
      // A public key of the wrong type makes verify() throw; that
      // is a non-counting pair, not a crash on attacker input.
      // Mark the key seen only once it counts: an invalid first
      // entry for a key must not shadow a valid later cosignature.
      try {
        if (cachedEd25519Verify(key, bytes, sig)) {
          seen.add(id);
          ok++;
          break;
        }
      } catch { /* invalid key/signature pair: does not count */ }
    }
  }
  return ok;
}

export function verifyCosigningQuorum(cp, cosignatures, rawPublicKeys, k, options) {
  // Bound k/array before snapshotting: mapping first would run every
  // element getter of a huge attacker array before refusing it.
  if (!Number.isSafeInteger(k) || k < 1 || k > 64 ||
      (Array.isArray(rawPublicKeys) && rawPublicKeys.length > 64))
    throw new Error('invalid quorum inputs');
  const publicKeys = Array.isArray(rawPublicKeys) ? rawPublicKeys.map((x) => x) : rawPublicKeys;
  if (!Number.isSafeInteger(k) || k < 1 ||
      !Array.isArray(publicKeys) || k > publicKeys.length)
    throw new Error('invalid quorum inputs');
  return countCosigningQuorum(cp, cosignatures, publicKeys, options) >= k;
}

// Dual quorum: a witness counts only when BOTH signatures verify
// against its pinned Ed25519+ML-DSA pair; distinct by Ed25519 SPKI.
export function countDualCosigningQuorum(rawCp, rawCosignatures, rawWitnesses, options) {
  const revoked = revokedWitnessSeed(options);
  const cp = checkCheckpoint(rawCp);
  if ((Array.isArray(rawCosignatures) && rawCosignatures.length > 64) ||
      (Array.isArray(rawWitnesses) && rawWitnesses.length > 64)) {
    throw new Error('invalid quorum inputs');
  }
  const cosignatures = Array.isArray(rawCosignatures)
    ? rawCosignatures.map(c => c) : rawCosignatures;
  const witnesses = Array.isArray(rawWitnesses)
    ? rawWitnesses.map(w => w) : rawWitnesses;
  if (!Array.isArray(cosignatures) || !Array.isArray(witnesses)) {
    throw new Error('invalid quorum inputs');
  }
  const pinned = [];
  for (const witness of witnesses) {
    try {
      const { publicKey, mlDsaPublicKey } = witness ?? {};
      if (!(publicKey instanceof KeyObject) || !(mlDsaPublicKey instanceof KeyObject) ||
          publicKey.type !== 'public' || mlDsaPublicKey.type !== 'public' ||
          publicKey.asymmetricKeyType !== 'ed25519' ||
          mlDsaPublicKey.asymmetricKeyType !== 'ml-dsa-65' ||
          Reflect.ownKeys(witness).some(k => !['publicKey', 'mlDsaPublicKey'].includes(k))) {
        throw new Error('invalid witness');
      }
      pinned.push({ publicKey, mlDsaPublicKey, edId: spkiId(publicKey),
        mlDsaKeyId: spkiId(mlDsaPublicKey) });
    } catch { throw new Error('invalid quorum inputs'); }
  }
  const seen = new Set();
  const bytes = checkpointBytes(cp);
  let ok = 0;
  for (const cosig of cosignatures) {
    // Exact shape, bounded snapshot of both halves; anything else
    // (incl. an Ed25519-only v1 signature) simply never counts.
    if (!cosig || typeof cosig !== 'object' || Array.isArray(cosig) ||
        Reflect.ownKeys(cosig).length !== 4 ||
        Reflect.ownKeys(cosig).some(k => !['version', 'mlDsaKeyId',
          'ed25519Signature', 'mlDsaSignature'].includes(k)) ||
        cosig.version !== 2 ||
        !(cosig.ed25519Signature instanceof Uint8Array) ||
        cosig.ed25519Signature.length !== 64 ||
        !(cosig.mlDsaSignature instanceof Uint8Array) ||
        cosig.mlDsaSignature.length !== 3309) continue;
    const edSig = Buffer.from(cosig.ed25519Signature);
    const mlSig = Buffer.from(cosig.mlDsaSignature);
    for (const witness of pinned) {
      if (seen.has(witness.edId) || revoked.has(witness.edId) ||
          revoked.has(witness.mlDsaKeyId) ||
          cosig.mlDsaKeyId !== witness.mlDsaKeyId) continue;
      const bytes = dualCheckpointBytes(cp, witness.edId, witness.mlDsaKeyId);
      try {
        if (cachedEd25519Verify(witness.publicKey, bytes, edSig) &&
            verify(null, bytes, witness.mlDsaPublicKey, mlSig)) {
          seen.add(witness.edId);
          ok++;
          break;
        }
      } catch { /* invalid pair: does not count */ }
    }
  }
  return ok;
}
export function verifyDualCosigningQuorum(cp, cosignatures, witnesses, k, options) {
  if (!Number.isSafeInteger(k) || k < 1 || k > 64 ||
      (Array.isArray(witnesses) && witnesses.length > 64)) {
    throw new Error('invalid quorum inputs');
  }
  if (!Array.isArray(witnesses) || k > witnesses.length) {
    throw new Error('invalid quorum inputs');
  }
  return countDualCosigningQuorum(cp, cosignatures, witnesses, options) >= k;
}

// Durable last-checkpoint persistence (opt-in). The witness anti-rollback
// guarantee only survives restarts if `last` is persisted before replying;
// these helpers make that the easy path: atomic replace, mode 0600, and a
// monotonic guard so a stale writer cannot roll the file back.
import { closeSync, fsyncSync, openSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { dirname } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';

function checkCheckpointPath(path) {
  // Direct load/save callers bypass WitnessGate's path check; a
  // non-string/empty/NUL path must fail closed with our error, not
  // a downstream fs TypeError (or worse, a coerced path).
  if (typeof path !== 'string' || !path.trim() || path.length > 4096 || path.includes('\0'))
    throw new Error('checkpoint path required');
}
export function loadWitnessCheckpoint(path) {
  checkCheckpointPath(path);
  let raw;
  // Bounded, no-follow read like the other persisted-state stores: a
  // checkpoint file is ~90 bytes; a symlink or oversized file planted
  // at the path must fail closed, not be followed/read whole.
  try { raw = readBoundedFileSync(path, 4096).toString('utf8'); }
  catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new Error('corrupt witness checkpoint'); }
  if (!parsed || typeof parsed !== 'object' ||
      Object.keys(parsed).sort().join() !== 'root,size' ||
      typeof parsed.root !== 'string' || !/^[0-9a-f]{64}$/.test(parsed.root))
    throw new Error('corrupt witness checkpoint');
  return checkCheckpoint({ size: parsed.size, root: Buffer.from(parsed.root, 'hex') });
}

// Loop until the whole record is written; a writer returning 0 (or a
// negative count) must fail closed instead of spinning forever while
// holding the anti-rollback update.
export function writeAllSync(fd, record, write = writeSync) {
  for (let off = 0; off < record.length;) {
    const n = write(fd, record, off, record.length - off);
    // A writer claiming more bytes than requested (or a fractional
    // count) would silently truncate the record: fail closed.
    if (!Number.isInteger(n) || n <= 0 || n > record.length - off)
      throw new Error('checkpoint write made no progress');
    off += n;
  }
}

export function saveWitnessCheckpoint(path, rawCp) {
  checkCheckpointPath(path);
  const cp = checkCheckpoint(rawCp);
  const existing = loadWitnessCheckpoint(path);
  if (existing) {
    if (cp.size < existing.size) throw new Error('checkpoint rollback refused');
    if (cp.size === existing.size && !cp.root.equals(existing.root))
      throw new Error('checkpoint equivocation refused');
  }
  const tmp = `${path}.tmp-${process.pid}`;
  // 'wx': never follow a pre-planted symlink at the predictable tmp
  // path; a stale tmp from a crash fails closed instead of truncating
  // whatever it points at.
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    // writeSync may write fewer bytes than requested; a truncated
    // checkpoint would fail load (fail-closed) but lose anti-rollback
    // state, so loop until the whole record is on disk.
    const record = Buffer.from(
      JSON.stringify({ size: cp.size, root: cp.root.toString('hex') }) + '\n');
    writeAllSync(fd, record);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    try { unlinkSync(tmp); } catch {}
    throw e;
  }
  closeSync(fd);
  renameSync(tmp, path);
  // fsync the directory so the rename itself survives a crash;
  // without it the anti-rollback record can silently revert.
  const dfd = openSync(dirname(path), 'r');
  try { fsyncSync(dfd); } finally { closeSync(dfd); }
}

// Opt-in gate wiring cosigner + durable persistence in the only safe
// order: persist the new checkpoint BEFORE returning the cosignature,
// so a crash cannot leave a cosigned checkpoint the witness forgot.
export class WitnessGate {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['privateKey','publicKey','checkpointPath','mlDsaPrivateKey','mlDsaPublicKey'].includes(k))) throw new TypeError('Unknown witness gate option');
    const { privateKey, publicKey, checkpointPath, mlDsaPrivateKey, mlDsaPublicKey } = options;
    if (typeof checkpointPath !== 'string' || !checkpointPath.trim() ||
        checkpointPath.includes('\0'))
      throw new Error('checkpoint path required');
    this.checkpointPath = checkpointPath;
    this.cosigner = new WitnessCosigner({
      privateKey, publicKey, mlDsaPrivateKey, mlDsaPublicKey,
      last: loadWitnessCheckpoint(checkpointPath),
    });
  }
  cosign(cp, proof) { return this.#run(cp, () => this.cosigner.cosign(cp, proof)); }
  cosignDual(cp, proof) { return this.#run(cp, () => this.cosigner.cosignDual(cp, proof)); }
  #run(cp, signFn) {
    // Reload before signing: a stale twin instance (same key/file,
    // e.g. a duplicated process) still holding an old `last` could
    // cosign a fork diverging after that point and jump over the
    // newer honest checkpoint persisted by the primary, since the
    // save guard only refuses rollback/equal-size equivocation.
    // Any divergence between disk and memory fails closed; the
    // operator restarts the gate to reload. The reload->save window
    // is held under an exclusive lock file ('wx', fail-closed: a
    // pre-existing/stale lock refuses signing rather than racing).
    const lockPath = `${this.checkpointPath}.lock`;
    let lockFd;
    try { lockFd = openSync(lockPath, 'wx', 0o600); }
    catch { throw new Error('witness checkpoint locked: concurrent cosign refused'); }
    try {
    const persisted = loadWitnessCheckpoint(this.checkpointPath);
    const last = this.cosigner.last;
    if ((persisted === null) !== (last === null) ||
        (persisted && (persisted.size !== last.size ||
          !persisted.root.equals(last.root))))
      throw new Error('stale witness state: checkpoint changed on disk, restart gate');
    const previous = this.cosigner.last;
    const signature = signFn();
    try {
      saveWitnessCheckpoint(this.checkpointPath, cp);
    } catch (e) {
      this.cosigner.last = previous;
      throw e;
    }
    return signature;
    } finally {
      closeSync(lockFd);
      try { unlinkSync(lockPath); } catch {}
    }
  }
  get last() { return this.cosigner.last; }
}
