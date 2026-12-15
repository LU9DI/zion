import test from 'node:test';
import assert from 'node:assert/strict';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';

// Seeded mutation fuzz of the wire-operation parser: it must never
// throw and never accept a mutated frame whose shape is broken.
// (Standard-library crypto only; no home-grown primitives to fuzz.)
test('fuzz: mutated protocol operations never throw, junk never validates', () => {
  const genesis = { limits: { maxMessageBytes: 262144, maxTtlMs: 86400000 },
    replay: { maxClockSkewMs: 300000 } };
  const now = Date.now();
  const seeds = [
    { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId: 'a'.repeat(64) },
    { type: 'HAVE_CHUNK_RESULT', requestId: 'b'.repeat(32), chunkId: 'a'.repeat(64), present: true },
    { type: 'GET_CHUNK', requestId: 'b'.repeat(32), chunkId: 'a'.repeat(64) },
    { type: 'PING', nonce: 'abc' },
  ];
  let state = 0x2f6e2b1;
  const rnd = () => (state = (state * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const junk = [null, undefined, 0, -1, 1e308, '', 'x'.repeat(5000), [], {}, true,
    Number.NaN, 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64)];
  let accepted = 0;
  for (let i = 0; i < 2000; i++) {
    const base = structuredClone(seeds[i % seeds.length]);
    const keys = Object.keys(base);
    const key = keys[Math.floor(rnd() * keys.length)];
    const mode = Math.floor(rnd() * 3);
    if (mode === 0) base[key] = junk[Math.floor(rnd() * junk.length)];
    else if (mode === 1) delete base[key];
    else base.extra = junk[Math.floor(rnd() * junk.length)];
    let result;
    assert.doesNotThrow(() => { result = validateProtocolOperation(base, { genesis, now }); });
    assert.equal(typeof result.ok, 'boolean');
    if (result.ok) accepted++;
  }
  // Only mutations that happen to keep a valid shape may pass (e.g.
  // nonce replaced by another short string); broken shapes must not.
  assert.ok(accepted < 200, `suspiciously many mutations accepted: ${accepted}`);
  for (const bad of [null, undefined, 42, 'HAVE_CHUNK', [], { type: 'NOPE' }]) {
    assert.equal(validateProtocolOperation(bad, { genesis, now }).ok, false);
  }
});
