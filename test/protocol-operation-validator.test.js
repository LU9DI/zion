import test from 'node:test';
import assert from 'node:assert/strict';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';

const genesis = {
  protocolMajor: 1,
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
};

test('official operation validator accepts a well-formed ping and rejects unknown types', () => {
  assert.equal(validateProtocolOperation({ type: 'PING', nonce: 'n1' }, { genesis }).ok, true);
  assert.equal(validateProtocolOperation({ type: 'RUN_CODE', code: 'x' }, { genesis }).reason, 'unsupported-operation');
});

test('official operation validator rejects an invalid clock before timestamp comparisons', () => {
  const request = { type: 'STORE_REQUEST', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64), targetNodeId: 'c'.repeat(64), bytes: 1024, createdAt: 1, expiresAt: 1000 };
  for (const now of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.equal(validateProtocolOperation({ type: 'PING', nonce: 'n1' }, { genesis, now }).reason, 'invalid-clock');
    assert.equal(validateProtocolOperation(request, { genesis, now }).reason, 'invalid-clock');
  }
});

test('official operation validator rejects malformed chunk segments before handlers see them', () => {
  const bad = { type: 'CHUNK_DATA', transferId: 'a'.repeat(32), requestId: 'b'.repeat(32), chunkId: 'c'.repeat(64), totalBytes: 33, partIndex: 0, partCount: 1, data: 'YQ==' };
  assert.equal(validateProtocolOperation(bad, { genesis }).ok, true, 'canonical base64 is structurally valid; final digest is checked by storage');
  assert.equal(validateProtocolOperation({ ...bad, data: 'not base64!' }, { genesis }).reason, 'invalid-chunk-segment');
  assert.equal(validateProtocolOperation({ ...bad, partIndex: 1 }, { genesis }).reason, 'invalid-chunk-segment');
  assert.equal(validateProtocolOperation({ ...bad, requestId: 'bad' }, { genesis }).reason, 'invalid-chunk-request-id');
});

test('official operation validator validates signed receipt payload shape', () => {
  const valid = { type: 'STORE_RECEIPT', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64), storedBytes: 1024, storedAt: Date.now() };
  assert.equal(validateProtocolOperation(valid, { genesis }).ok, true);
  assert.equal(validateProtocolOperation({ ...valid, storedBytes: -1 }, { genesis }).reason, 'invalid-store-receipt');
});

test('B8: MANIFEST requires the closed signed-manifest schema, not any object', async () => {
  const { createNodeIdentity } = await import('../src/peer-security.js');
  const { createSignedManifest } = await import('../src/signed-manifest.js');
  const identity = createNodeIdentity();
  const manifest = createSignedManifest(identity, [
    { id: 'a'.repeat(64), bytes: 100 },
    { id: 'b'.repeat(64), bytes: 50 }
  ]);
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest }, { genesis }).ok, true);
  // Opaque/extra/missing fields are refused.
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { anything: true } }, { genesis }).ok, false);
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { ...manifest, injected: 1 } }, { genesis }).ok, false);
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest, extra: 1 }, { genesis }).ok, false);
  const { signature, ...unsigned } = manifest;
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: unsigned }, { genesis }).ok, false);
  // Size accounting and chunk descriptors are checked.
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { ...manifest, totalBytes: 999 } }, { genesis }).reason, 'invalid-manifest-size');
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { ...manifest, chunks: [manifest.chunks[0], manifest.chunks[0]], totalBytes: 200 } }, { genesis }).reason, 'invalid-manifest-chunk');
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { ...manifest, chunks: [{ id: 'a'.repeat(64), bytes: 100, path: '/etc/passwd' }, manifest.chunks[1]] } }, { genesis }).reason, 'invalid-manifest-chunk');
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { ...manifest, signature: 'not base64!' } }, { genesis }).ok, false);
  assert.equal(validateProtocolOperation({ type: 'MANIFEST', manifest: { ...manifest, createdAt: Date.now() + 10 * 60_000 } }, { genesis }).ok, false);
});

// Closed schemas for every operation, not only MANIFEST
// (docs/WHITEPAPER.md section 12; AUDIT_CURRENT_ZION P2-17 parser
// adversarial tests). Reproduced before fixing: unknown fields were
// accepted on PING/GET_CHUNK/STORE_REQUEST/STORE_RECEIPT/STORE_REJECTED/
// CHUNK_DATA, storedBytes below the 33-byte floor passed, and a malformed
// genesis threw instead of failing closed.
test('closed schema rejects unknown fields on every operation type', () => {
  const now = 1_000_000;
  const valid = [
    { type: 'PING', nonce: 'n1' },
    { type: 'GET_CHUNK', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64) },
    { type: 'STORE_REQUEST', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64), targetNodeId: 'c'.repeat(64), bytes: 100, createdAt: now, expiresAt: now + 1000 },
    { type: 'STORE_RECEIPT', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64), storedBytes: 100, storedAt: now },
    { type: 'STORE_REJECTED', chunkId: 'b'.repeat(64), code: 'CAPACITY_EXHAUSTED', availableBytes: 0 },
    { type: 'STORE_REJECTED', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64), code: 'FAIR_USE_LIMIT', availableBytes: 0 },
    { type: 'CHUNK_DATA', transferId: 'a'.repeat(32), requestId: 'b'.repeat(32), chunkId: 'c'.repeat(64), totalBytes: 33, partIndex: 0, partCount: 1, data: 'YQ==' },
  ];
  for (const payload of valid) {
    assert.equal(validateProtocolOperation(payload, { genesis, now }).ok, true, payload.type);
    assert.equal(validateProtocolOperation({ ...payload, admin: true }, { genesis, now }).ok, false, `${payload.type} extra field`);
  }
  assert.equal(validateProtocolOperation({ ...valid[3], storedBytes: 32 }, { genesis, now }).ok, false);
  assert.equal(validateProtocolOperation(valid[0], { genesis: {}, now }).reason, 'invalid-genesis');
  assert.equal(validateProtocolOperation(valid[0], { genesis: null, now }).reason, 'invalid-genesis');
});

test('seeded adversarial mutations never throw and extra fields never validate', () => {
  const now = 1_000_000;
  const base = { type: 'STORE_RECEIPT', requestId: 'a'.repeat(32), chunkId: 'b'.repeat(64), storedBytes: 100, storedAt: now };
  let state = 0x85ebca6b;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  const junk = [null, undefined, 0, -1, 1.5, 'x', [], {}, Number.NaN, 'f'.repeat(5000)];
  for (let i = 0; i < 500; i += 1) {
    const mutated = { ...base };
    const keys = Object.keys(mutated);
    mutated[keys[next() % keys.length]] = junk[next() % junk.length];
    if (i % 2 === 0) mutated.injected = junk[next() % junk.length];
    const result = validateProtocolOperation(mutated, { genesis, now });
    assert.equal(typeof result.ok, 'boolean');
    if (i % 2 === 0) assert.equal(result.ok, false, `injected field at ${i}`);
  }
});

test('rejects hidden extra operation fields outside the exact shape', () => {
  const plain = { type: 'PING', nonce: 'n1' };
  assert.equal(validateProtocolOperation(plain, { genesis }).ok, true);
  const hidden = { ...plain }; Object.defineProperty(hidden, 'extra', { value: 1, enumerable: false });
  assert.equal(validateProtocolOperation(hidden, { genesis }).ok, false);
  const sym = { ...plain }; sym[Symbol('extra')] = 1;
  assert.equal(validateProtocolOperation(sym, { genesis }).ok, false);
});
