import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { createSignedManifest, verifySignedManifest } from '../src/signed-manifest.js';

// Public test vector + adversarial mutations of malformed signed metadata:
// docs/WHITEPAPER.md section 12 (explicit version, limit extensions, keep
// public test vectors) and pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17.
// The seed in the vector file is a public test-only value.
const vector = JSON.parse(readFileSync(new URL('../docs/signed-manifest-v1-test-vectors.json', import.meta.url), 'utf8'));

function testIdentity() {
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(vector.identity.seedHex, 'hex'),
  ]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    nodeId: createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
  };
}

test('signed manifest v1 vector pins canonical bytes, identity and signature', () => {
  const identity = testIdentity();
  assert.equal(identity.publicKeyPem, vector.identity.publicKeyPem);
  assert.equal(identity.nodeId, vector.identity.nodeId);
  assert.equal(createHash('sha256').update(vector.canonicalCore).digest('hex'), vector.canonicalCoreSha256);
  // Signature verifies over the published canonical bytes directly, without
  // going through this implementation's serialiser.
  assert.equal(
    verify(null, Buffer.from(vector.canonicalCore), vector.identity.publicKeyPem, Buffer.from(vector.manifest.signature, 'base64')),
    true,
  );
  const reproduced = createSignedManifest(identity, vector.manifest.chunks, { createdAt: vector.manifest.createdAt });
  assert.deepEqual({ ...reproduced }, vector.manifest);
  assert.deepEqual(verifySignedManifest(vector.manifest), {
    ok: true, ownerNodeId: vector.identity.nodeId, totalBytes: 200, chunkCount: 3,
  });
});

test('verify rejects unknown fields even when the owner signed them', () => {
  const identity = testIdentity();
  const { signature, ...core } = vector.manifest;
  const canonical = value => {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  };
  const resign = mutatedCore => ({
    ...mutatedCore,
    signature: sign(null, Buffer.from(canonical(mutatedCore)), identity.privateKey).toString('base64'),
  });
  assert.equal(verifySignedManifest(resign({ ...core, admin: true })).reason, 'invalid-manifest');
  assert.equal(verifySignedManifest(resign({
    ...core,
    chunks: [{ ...core.chunks[0], path: '/etc/passwd' }, ...core.chunks.slice(1)],
  })).reason, 'invalid-chunk');
  const { fileId, ...missing } = core;
  assert.equal(verifySignedManifest(resign(missing)).reason, 'invalid-manifest');
});

test('verify pins Ed25519 and canonical bounded signature encoding', () => {
  const { manifest } = vector;
  // Non-canonical base64 encodings of the same signature bytes.
  for (const signature of [
    `${manifest.signature.slice(0, 10)} \n${manifest.signature.slice(10)}`,
    manifest.signature.replace(/=+$/, ''),
    `${manifest.signature}!!!`,
    'A'.repeat(5_000_000),
  ]) {
    assert.equal(verifySignedManifest({ ...manifest, signature }).reason, 'bad-signature');
  }
  assert.equal(
    verifySignedManifest({ ...manifest, publicKeyPem: 'A'.repeat(5_000_000) }).reason,
    'invalid-identity',
  );
  // A hand-signed EC manifest: nodeId and signature are self-consistent,
  // but the key type is not the protocol identity type.
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ecPem = ec.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const ecCore = {
    ...manifest,
    ownerNodeId: createHash('sha256').update(ec.publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
    publicKeyPem: ecPem,
  };
  delete ecCore.signature;
  const canonical = value => {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  };
  const ecManifest = {
    ...ecCore,
    signature: sign(null, Buffer.from(canonical(ecCore)), ec.privateKey).toString('base64'),
  };
  assert.equal(verifySignedManifest(ecManifest).reason, 'invalid-key-type');
});

test('create refuses identities and fileIds verify would reject', () => {
  const identity = testIdentity();
  assert.throws(
    () => createSignedManifest({ ...identity, nodeId: 'd'.repeat(64) }, vector.manifest.chunks),
    /do not agree/,
  );
  const other = generateKeyPairSync('ed25519');
  assert.throws(
    () => createSignedManifest(
      { ...identity, publicKeyPem: other.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
      vector.manifest.chunks,
    ),
    /do not agree/,
  );
  assert.throws(
    () => createSignedManifest(identity, vector.manifest.chunks, { fileId: 'not-hex' }),
    /Invalid fileId/,
  );
});

test('seeded mutations of a signed manifest never verify and never throw', () => {
  // Deterministic LCG so failures reproduce exactly; a bounded adversarial
  // sweep, not a substitute for a coverage-guided fuzzer (P2-17).
  let state = 0x5eed5678;
  const next = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state;
  };
  const flip = text => {
    const index = next() % text.length;
    const replacement = text[index] === 'A' ? 'B' : 'A';
    return text.slice(0, index) + replacement + text.slice(index + 1);
  };
  for (let round = 0; round < 500; round += 1) {
    const mutated = JSON.parse(JSON.stringify(vector.manifest));
    switch (next() % 9) {
      case 0: mutated.signature = flip(mutated.signature); break;
      case 1: mutated.chunks[next() % mutated.chunks.length].bytes += 1 + (next() % 1000); break;
      case 2: mutated.chunks[next() % mutated.chunks.length].id = flip(mutated.chunks[0].id); break;
      case 3: mutated.createdAt += 1 + (next() % 1000); break;
      case 4: mutated.fileId = flip(mutated.fileId); break;
      case 5: mutated.ownerNodeId = flip(mutated.ownerNodeId); break;
      case 6: mutated.publicKeyPem = flip(mutated.publicKeyPem); break;
      case 7: mutated.totalBytes += 1 + (next() % 1000); break;
      default: mutated.version = 2 + (next() % 100); break;
    }
    let result;
    assert.doesNotThrow(() => { result = verifySignedManifest(mutated); });
    assert.equal(result.ok, false, `round ${round}`);
  }
  for (const junk of [null, undefined, 42, 'manifest', [], { version: 1 }, { ...vector.manifest, chunks: 'x' }]) {
    assert.equal(verifySignedManifest(junk).ok, false);
  }
});
