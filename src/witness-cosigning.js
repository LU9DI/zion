// Opt-in witness cosigning (anti-rollback), promoted from
// pesquisa/witness-cosigning/ (IDEIA-WITNESS-COSIGNING-ANTI-ROLLBACK).
// Not wired into any default path: callers opt in explicitly.
// A witness cosigns only a checkpoint that is a consistent extension
// (RFC 6962/9162 consistency proof) of the last checkpoint it saw;
// fork or rollback is refused fail-closed. Limits: consistency, not
// completeness; no transport or disk persistence here -- the caller
// persists `witness.last` before replying, as in the prototype.
import { createHash, sign, verify } from 'node:crypto';

const H = (buf) => createHash('sha256').update(buf).digest();
const nodeHash = (l, r) => H(Buffer.concat([Buffer.from([1]), l, r]));
const largestPow2Less = (n) => 1 << (31 - Math.clz32(n - 1));
export const MAX_CHECKPOINT_SIZE = 2 ** 31 - 1;
export const MAX_PROOF_NODES = 64;

export const leafHash = (data) =>
  H(Buffer.concat([Buffer.from([0]), Buffer.from(data)]));

function checkCheckpoint(cp) {
  if (!cp || !Number.isSafeInteger(cp.size) || cp.size < 0 ||
      cp.size > MAX_CHECKPOINT_SIZE) throw new Error('invalid checkpoint size');
  if (!Buffer.isBuffer(cp.root) || cp.root.length !== 32)
    throw new Error('invalid checkpoint root');
  return cp;
}
function checkProof(proof) {
  if (!Array.isArray(proof) || proof.length > MAX_PROOF_NODES ||
      proof.some((p) => !Buffer.isBuffer(p) || p.length !== 32))
    throw new Error('invalid consistency proof');
  return proof;
}

export function merkleRoot(leaves) {
  if (!Array.isArray(leaves) || leaves.length > MAX_CHECKPOINT_SIZE ||
      leaves.some((l) => !Buffer.isBuffer(l) || l.length !== 32))
    throw new Error('invalid leaves');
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
export const consistencyProof = (oldSize, leaves) => {
  if (!Number.isSafeInteger(oldSize) || oldSize < 0 || oldSize > leaves.length)
    throw new Error('invalid old size');
  return oldSize === 0 ? [] : subproof(oldSize, leaves, true);
};

export function verifyConsistency(m, oldRoot, n, newRoot, proof) {
  checkCheckpoint({ size: m, root: oldRoot });
  checkCheckpoint({ size: n, root: newRoot });
  checkProof(proof);
  if (m > n) return false;
  if (m === n) return proof.length === 0 && oldRoot.equals(newRoot);
  if (m === 0) return proof.length === 0;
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
  checkCheckpoint(cp);
  return Buffer.from(`zion-checkpoint-v1\n${cp.size}\n${cp.root.toString('base64')}\n`);
};

export class WitnessCosigner {
  // last: previously persisted checkpoint {size, root} or null.
  constructor({ privateKey, publicKey, last = null }) {
    if (!privateKey || !publicKey) throw new Error('witness keys required');
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.last = last ? { size: last.size, root: Buffer.from(checkCheckpoint(last).root) } : null;
  }
  cosign(cp, proof) {
    checkCheckpoint(cp); checkProof(proof);
    if (this.last) {
      if (cp.size < this.last.size) throw new Error('rollback refused');
      if (!verifyConsistency(this.last.size, this.last.root, cp.size, cp.root, proof))
        throw new Error('fork/inconsistent checkpoint refused');
    }
    this.last = { size: cp.size, root: Buffer.from(cp.root) };
    return sign(null, checkpointBytes(cp), this.privateKey);
  }
}

export function verifyCosigningQuorum(cp, cosignatures, publicKeys, k) {
  checkCheckpoint(cp);
  if (!Array.isArray(cosignatures) || !Array.isArray(publicKeys) ||
      cosignatures.length !== publicKeys.length ||
      !Number.isSafeInteger(k) || k < 1 || k > publicKeys.length)
    throw new Error('invalid quorum inputs');
  // Distinct keys only: one witness must not fill the quorum alone.
  const seen = new Set();
  let ok = 0;
  cosignatures.forEach((sig, i) => {
    const id = publicKeys[i].export({ type: 'spki', format: 'der' }).toString('hex');
    if (seen.has(id)) return;
    seen.add(id);
    if (sig && verify(null, checkpointBytes(cp), publicKeys[i], sig)) ok++;
  });
  return ok >= k;
}
