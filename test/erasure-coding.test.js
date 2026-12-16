import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtemp, readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { erasureEncode, erasureDecode, ERASURE_DEFAULTS } from '../src/erasure-coding.js';
import { EncryptedChunkStore } from '../src/crypto-store.js';

const meta = e => ({ k: e.k, n: e.n, originalLength: e.originalLength, shardBytes: e.shardBytes, originalDigest: e.originalDigest });

test('defaults k=10/n=20: any 10 of 20 shards reconstruct, overhead 2x', () => {
  assert.deepEqual(ERASURE_DEFAULTS, { k: 10, n: 20 });
  const data = randomBytes(100_003);
  const enc = erasureEncode(data);
  assert.equal(enc.shards.length, 20);
  const stored = enc.shards.reduce((a, s) => a + s.data.length, 0);
  assert.ok(stored / data.length < 2.01, `overhead ${stored / data.length}`);
  // systematic: first k shards are the padded data
  assert.ok(Buffer.concat(enc.shards.slice(0, 10).map(s => s.data)).subarray(0, data.length).equals(data));
  for (const pick of [
    enc.shards.slice(10),                       // parity only
    enc.shards.filter((_, i) => i % 2 === 0),   // every other
    enc.shards.filter((_, i) => i % 2 === 1),
    [...enc.shards].reverse().slice(0, 10),
  ]) assert.ok(erasureDecode(pick, meta(enc)).equals(data));
});

test('exhaustive: every k-subset of k=4/n=7 reconstructs (35 subsets)', () => {
  const data = randomBytes(4097);
  const enc = erasureEncode(data, { k: 4, n: 7 });
  let count = 0;
  const idx = [0, 1, 2, 3];
  while (true) {
    assert.ok(erasureDecode(idx.map(i => enc.shards[i]), meta(enc)).equals(data), `subset ${idx}`);
    count++;
    let p = 3;
    while (p >= 0 && idx[p] === 7 - 4 + p) p--;
    if (p < 0) break;
    idx[p]++;
    for (let j = p + 1; j < 4; j++) idx[j] = idx[j - 1] + 1;
  }
  assert.equal(count, 35);
});

test('corrupt/duplicate/malformed shards excluded; <k valid fails closed', () => {
  const data = randomBytes(5000);
  const enc = erasureEncode(data);
  const corrupt = { ...enc.shards[0], data: Buffer.from(enc.shards[0].data) };
  corrupt.data[0] ^= 0xff; // digest no longer matches
  const pool = [corrupt, enc.shards[1], enc.shards[1], { index: 99, data: enc.shards[2].data },
    { index: 3, data: Buffer.alloc(3) }, ...enc.shards.slice(4, 14)];
  assert.ok(erasureDecode(pool, meta(enc)).equals(data)); // 10 valid remain
  assert.throws(() => erasureDecode(enc.shards.slice(0, 9), meta(enc)),
    e => e.code === 'REA_ERASURE_INSUFFICIENT_SHARDS' && e.validShards === 9);
  // forged shard with recomputed digest but wrong bytes -> original digest check catches it
  const forgedData = randomBytes(enc.shardBytes);
  const forged = { index: 0, data: forgedData, digest: createHash('sha256').update(forgedData).digest('hex') };
  assert.throws(() => erasureDecode([forged, ...enc.shards.slice(1, 10)], meta(enc)),
    e => e.code === 'REA_ERASURE_DIGEST_MISMATCH');
});

test('edge sizes and parameter validation', () => {
  for (const size of [0, 1, 9, 10, 11]) {
    const data = randomBytes(size);
    const enc = erasureEncode(data);
    assert.ok(erasureDecode(enc.shards.slice(10), meta(enc)).equals(data), `size ${size}`);
  }
  for (const bad of [{ k: 0, n: 2 }, { k: 5, n: 5 }, { k: 5, n: 4 }, { k: 1, n: 65 }, { k: 2.5, n: 4 }]) {
    assert.throws(() => erasureEncode(Buffer.from('x'), bad), RangeError);
  }
  const enc = erasureEncode(Buffer.from('hello world'));
  assert.throws(() => erasureDecode(enc.shards, { ...meta(enc), shardBytes: 999 }), RangeError);
});

test('E2E: encrypted chunk -> 20 shard dirs -> lose 9, corrupt 1 -> decrypt original', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-erasure-'));
  try {
    const key = randomBytes(32);
    const plaintext = randomBytes(256 * 1024 + 13);
    const store = new EncryptedChunkStore(path.join(root, 'owner'), key);
    await store.init();
    const { id } = await store.put(plaintext);
    const envelope = await readFile(store.chunkPath(id)); // ciphertext only leaves the owner
    const enc = erasureEncode(envelope);
    const nodeDirs = [];
    for (const shard of enc.shards) {
      const dir = path.join(root, `node-${shard.index}`);
      await mkdir(dir);
      await writeFile(path.join(dir, 'shard.bin'), shard.data);
      nodeDirs.push(dir);
    }
    // Disaster: 9 nodes gone entirely, 1 returns corrupted bytes.
    for (let i = 0; i < 9; i++) await rm(nodeDirs[i], { recursive: true });
    const badPath = path.join(nodeDirs[9], 'shard.bin');
    const bad = await readFile(badPath); bad[0] ^= 0xff; await writeFile(badPath, bad);
    const collected = [];
    for (let i = 9; i < 20; i++) {
      collected.push({ index: i, data: await readFile(path.join(nodeDirs[i], 'shard.bin')), digest: enc.shards[i].digest });
    }
    const recovered = erasureDecode(collected, meta(enc));
    assert.ok(recovered.equals(envelope));
    // Fresh owner store holding only the recovered envelope decrypts it.
    const restored = new EncryptedChunkStore(path.join(root, 'restored'), key);
    await restored.init();
    await mkdir(path.dirname(restored.chunkPath(id)), { recursive: true });
    await writeFile(restored.chunkPath(id), recovered);
    assert.ok((await restored.get(id)).equals(plaintext));
  } finally { await rm(root, { recursive: true, force: true }); }
});
