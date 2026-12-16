import { createHash } from 'node:crypto';

// Systematic Reed-Solomon erasure coding over GF(256), polynomial 0x11d.
// Any k of n shards reconstruct the input; default k=10, n=20 tolerates
// loss/corruption of any 10 shards at 2x storage overhead (vs 3x for
// triple replication tolerating only 2 losses). Shards carry a SHA-256
// digest so corrupted shards are detected and treated as missing rather
// than silently poisoning reconstruction. This codes whatever bytes it is
// given (callers should pass ciphertext envelopes, never plaintext keys);
// it provides durability, not confidentiality or proof of possession.

export const ERASURE_DEFAULTS = Object.freeze({ k: 10, n: 20 });
const MAX_N = 64;
const MAX_INPUT_BYTES = 64 * 1024 * 1024;

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x; LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}
const mul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
const div = (a, b) => {
  if (b === 0) throw new RangeError('GF division by zero');
  return a === 0 ? 0 : EXP[LOG[a] - LOG[b] + 255];
};
const pow = (a, p) => (p === 0 ? 1 : a === 0 ? 0 : EXP[(LOG[a] * p) % 255]);

function invertMatrix(matrix) {
  const size = matrix.length;
  const aug = matrix.map((row, i) => [...row, ...Array.from({ length: size }, (_, j) => (i === j ? 1 : 0))]);
  for (let col = 0; col < size; col++) {
    let pivot = -1;
    for (let r = col; r < size; r++) if (aug[r][col] !== 0) { pivot = r; break; }
    if (pivot === -1) throw new Error('Erasure matrix is singular');
    [aug[col], aug[pivot]] = [aug[pivot], aug[col]];
    const invPivot = div(1, aug[col][col]);
    aug[col] = aug[col].map(v => mul(v, invPivot));
    for (let r = 0; r < size; r++) {
      if (r === col || aug[r][col] === 0) continue;
      const factor = aug[r][col];
      aug[r] = aug[r].map((v, c) => v ^ mul(factor, aug[col][c]));
    }
  }
  return aug.map(row => row.slice(size));
}

// Generator rows: Vandermonde (distinct evaluation points 0..n-1) made
// systematic, so shards 0..k-1 are the data itself and any k rows invert.
function generatorRows(k, n) {
  const vandermonde = Array.from({ length: n }, (_, i) =>
    Array.from({ length: k }, (_, j) => pow(i, j)));
  const invTop = invertMatrix(vandermonde.slice(0, k));
  return vandermonde.map(row =>
    Array.from({ length: k }, (_, j) =>
      row.reduce((acc, v, t) => acc ^ mul(v, invTop[t][j]), 0)));
}

function validateParams(k, n) {
  if (!Number.isSafeInteger(k) || !Number.isSafeInteger(n) || k < 1 || n <= k || n > MAX_N) {
    throw new RangeError(`erasure parameters must satisfy 1 <= k < n <= ${MAX_N}`);
  }
}

const digest = data => createHash('sha256').update(data).digest('hex');

export function erasureEncode(input, { k = ERASURE_DEFAULTS.k, n = ERASURE_DEFAULTS.n } = {}) {
  validateParams(k, n);
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (data.length > MAX_INPUT_BYTES) throw new RangeError('erasure input exceeds 64 MiB bound');
  const shardBytes = Math.max(1, Math.ceil(data.length / k));
  const padded = Buffer.alloc(shardBytes * k);
  data.copy(padded);
  const rows = generatorRows(k, n);
  const shards = rows.map((row, index) => {
    const shard = Buffer.alloc(shardBytes);
    for (let j = 0; j < k; j++) {
      if (row[j] === 0) continue;
      const src = padded.subarray(j * shardBytes, (j + 1) * shardBytes);
      if (row[j] === 1) {
        for (let b = 0; b < shardBytes; b++) shard[b] ^= src[b];
      } else {
        const logCoef = LOG[row[j]];
        for (let b = 0; b < shardBytes; b++) {
          if (src[b] !== 0) shard[b] ^= EXP[logCoef + LOG[src[b]]];
        }
      }
    }
    return Object.freeze({ index, data: shard, digest: digest(shard) });
  });
  return Object.freeze({
    k, n, originalLength: data.length, shardBytes,
    originalDigest: digest(data),
    shards: Object.freeze(shards),
  });
}

// shards: iterable of {index, data, digest?}. Corrupted (digest mismatch),
// duplicate, or malformed shards are excluded; reconstruction needs >= k
// valid distinct shards and verifies the result against originalDigest
// when the caller supplies it in meta.
export function erasureDecode(shards, { k, n, originalLength, shardBytes, originalDigest } = {}) {
  validateParams(k, n);
  if (!Number.isSafeInteger(originalLength) || originalLength < 0 || originalLength > MAX_INPUT_BYTES ||
      !Number.isSafeInteger(shardBytes) || shardBytes !== Math.max(1, Math.ceil(originalLength / k))) {
    throw new RangeError('invalid erasure metadata');
  }
  const valid = new Map();
  for (const shard of shards ?? []) {
    if (!shard || !Number.isSafeInteger(shard.index) || shard.index < 0 || shard.index >= n) continue;
    if (valid.has(shard.index)) continue;
    const data = Buffer.isBuffer(shard.data) ? shard.data : null;
    if (!data || data.length !== shardBytes) continue;
    if (shard.digest !== undefined && shard.digest !== digest(data)) continue;
    valid.set(shard.index, data);
    if (valid.size === k) break;
  }
  if (valid.size < k) {
    const error = new Error(`erasure reconstruction needs ${k} valid shards, got ${valid.size}`);
    error.code = 'REA_ERASURE_INSUFFICIENT_SHARDS';
    error.validShards = valid.size;
    throw error;
  }
  const chosen = [...valid.entries()];
  const rows = generatorRows(k, n);
  const inv = invertMatrix(chosen.map(([index]) => rows[index]));
  const out = Buffer.alloc(shardBytes * k);
  for (let j = 0; j < k; j++) {
    const dst = out.subarray(j * shardBytes, (j + 1) * shardBytes);
    for (let t = 0; t < k; t++) {
      const coef = inv[j][t];
      if (coef === 0) continue;
      const src = chosen[t][1];
      if (coef === 1) {
        for (let b = 0; b < shardBytes; b++) dst[b] ^= src[b];
      } else {
        const logCoef = LOG[coef];
        for (let b = 0; b < shardBytes; b++) {
          if (src[b] !== 0) dst[b] ^= EXP[logCoef + LOG[src[b]]];
        }
      }
    }
  }
  const result = Buffer.from(out.subarray(0, originalLength));
  if (originalDigest !== undefined && digest(result) !== originalDigest) {
    const error = new Error('erasure reconstruction failed original digest check');
    error.code = 'REA_ERASURE_DIGEST_MISMATCH';
    throw error;
  }
  return result;
}
