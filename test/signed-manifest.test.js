import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createSignedManifest, verifySignedManifest } from '../src/signed-manifest.js';

const chunks = [
  { id: 'a'.repeat(64), bytes: 120 },
  { id: 'b'.repeat(64), bytes: 80 },
];

test('signed manifest verifies owner identity, chunk list, and total size', () => {
  const identity = createNodeIdentity();
  const manifest = createSignedManifest(identity, chunks, { createdAt: 1234 });
  assert.deepEqual(verifySignedManifest(manifest), { ok: true, ownerNodeId: identity.nodeId, totalBytes: 200, chunkCount: 2 });
});

test('signed manifest rejects tampered chunk descriptors and size', () => {
  const manifest = createSignedManifest(createNodeIdentity(), chunks, { createdAt: 1234 });
  assert.equal(verifySignedManifest({ ...manifest, totalBytes: 999 }).reason, 'size-mismatch');
  assert.equal(verifySignedManifest({ ...manifest, chunks: [{ ...chunks[0], bytes: 121 }, chunks[1]] }).reason, 'size-mismatch');
});

test('signed manifest rejects duplicate and malformed chunks', () => {
  const identity = createNodeIdentity();
  assert.throws(() => createSignedManifest(identity, [chunks[0], chunks[0]]), /Duplicate/);
  const manifest = createSignedManifest(identity, chunks, { createdAt: 1234 });
  assert.equal(verifySignedManifest({ ...manifest, chunks: [{ id: 'bad', bytes: 200 }, chunks[1]] }).reason, 'invalid-chunk');
});

// Limits ceiling: a non-integer limit (NaN, Infinity, string) makes every
// `>` comparison false, silently disabling the chunk/size ceilings before
// the verifier loops over and canonicalises peer-supplied chunks.
test('signed manifest verification fails closed on invalid limits', () => {
  const manifest = createSignedManifest(createNodeIdentity(), chunks, { createdAt: 1234 });
  for (const limits of [
    { maxChunks: NaN }, { maxChunks: Infinity }, { maxChunks: '2' },
    { maxChunks: -1 }, { maxChunks: 1.5 },
    { maxTotalBytes: NaN }, { maxTotalBytes: Infinity }, { maxTotalBytes: '200' },
    { maxTotalBytes: -1 }, { maxTotalBytes: 1.5 },
  ]) {
    assert.deepEqual(verifySignedManifest(manifest, limits), { ok: false, reason: 'invalid-limits' });
  }
  assert.equal(verifySignedManifest(manifest, { maxChunks: 2, maxTotalBytes: 200 }).ok, true);
  assert.equal(verifySignedManifest(manifest, { maxChunks: 1 }).reason, 'invalid-manifest');
  assert.equal(verifySignedManifest(manifest, { maxTotalBytes: 199 }).reason, 'invalid-size');
});

test('signed manifest rejects signature tampering and identity substitution', () => {
  const manifest = createSignedManifest(createNodeIdentity(), chunks, { createdAt: 1234 });
  assert.equal(verifySignedManifest({ ...manifest, fileId: 'c'.repeat(64) }).reason, 'bad-signature');
  assert.equal(verifySignedManifest({ ...manifest, ownerNodeId: 'd'.repeat(64) }).reason, 'identity-mismatch');
});


test('signed manifest rejects hidden extra manifest and chunk fields', () => {
  const manifest = createSignedManifest(createNodeIdentity(), chunks, { createdAt: 1234 });
  const hidden = { ...manifest }; Object.defineProperty(hidden, 'extra', { value: 1, enumerable: false });
  const symbol = { ...manifest, [Symbol('extra')]: 1 };
  const chunkHidden = { ...manifest, chunks: [Object.defineProperty({ ...chunks[0] }, 'extra', { value: 1, enumerable: false }), chunks[1]] };
  assert.equal(verifySignedManifest(hidden).ok, false);
  assert.equal(verifySignedManifest(symbol).ok, false);
  assert.equal(verifySignedManifest(chunkHidden).reason, 'invalid-chunk');
});
