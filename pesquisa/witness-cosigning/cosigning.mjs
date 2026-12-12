// Research prototype (pesquisa/IDEIA-WITNESS-COSIGNING-ANTI-ROLLBACK):
// Merkle checkpoint + RFC 6962 consistency proof + Ed25519 witness
// cosignatures with k-of-n quorum. NOT production runtime code.
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';

const H = (buf) => createHash('sha256').update(buf).digest();
export const leafHash = (data) => H(Buffer.concat([Buffer.from([0]), Buffer.from(data)]));
const nodeHash = (l, r) => H(Buffer.concat([Buffer.from([1]), l, r]));
const largestPow2Less = (n) => 1 << (31 - Math.clz32(n - 1));

export function merkleRoot(leaves) {
  if (!leaves.length) return H(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  const k = largestPow2Less(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

// RFC 6962 SUBPROOF(m, D_n, b)
function subproof(m, leaves, b) {
  const n = leaves.length;
  if (m === n) return b ? [] : [merkleRoot(leaves)];
  const k = largestPow2Less(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), b), merkleRoot(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), merkleRoot(leaves.slice(0, k))];
}
export const consistencyProof = (oldSize, leaves) =>
  oldSize === 0 ? [] : subproof(oldSize, leaves, true);

// Verify proof binds oldRoot (size m) to newRoot (size n), RFC 6962 2.1.4.2.
export function verifyConsistency(m, oldRoot, n, newRoot, proof) {
  if (m > n || m < 0) return false;
  if (m === n) return proof.length === 0 && oldRoot.equals(newRoot);
  if (m === 0) return proof.length === 0;
  if ((m & (m - 1)) === 0) proof = [oldRoot, ...proof]; // RFC 9162 2.1.4.2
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

export const checkpointBytes = (cp) =>
  Buffer.from(`zion-checkpoint-v1\n${cp.size}\n${cp.root.toString('base64')}\n`);

export class Witness {
  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    this.publicKey = publicKey; this.privateKey = privateKey;
    this.last = null; // persisted checkpoint {size, root}
  }
  // Cosign only a consistent extension of the last seen checkpoint.
  cosign(cp, proof) {
    if (this.last) {
      if (cp.size < this.last.size) throw new Error('rollback refused');
      if (!verifyConsistency(this.last.size, this.last.root, cp.size, cp.root, proof))
        throw new Error('fork/inconsistent checkpoint refused');
    }
    this.last = { size: cp.size, root: Buffer.from(cp.root) }; // persist before reply
    return sign(null, checkpointBytes(cp), this.privateKey);
  }
}

export function verifyQuorum(cp, cosignatures, witnesses, k) {
  let ok = 0;
  cosignatures.forEach((sig, i) => {
    if (sig && verify(null, checkpointBytes(cp), witnesses[i].publicKey, sig)) ok++;
  });
  return ok >= k;
}
