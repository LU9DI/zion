import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ContentSafetyLayer, EncryptedQuarantineStore } from '../src/content-safety.js';
import { MemoryCiphertextAdapter, ZionClient } from '../src/zion-client.js';

// Cycle 2 (docs/SAFETY_HARDENING_CYCLES.md): durable encrypted quarantine.
const dir = () => mkdtempSync(join(tmpdir(), 'zion-quarantine-'));
const key = () => randomBytes(32);
const elf = seed => { const b = Buffer.alloc(64, seed);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(b); return b; };

test('encrypted quarantine: restart durability 20/20, no plaintext/hash on disk', () => {
  const filePath = join(dir(), 'quarantine.json');
  const k = key();
  const marker = 'PLAINTEXT-MARKER-NAO-PODE-VAZAR';
  const store = new EncryptedQuarantineStore({ filePath, encryptionKey: k });
  const ids = [];
  for (let i = 0; i < 20; i++) {
    const content = Buffer.concat([Buffer.from(`${marker}-${i}`), elf(i)]);
    ids.push(store.quarantine(content,
      { reasons: ['executable-disguised'], detectedType: 'elf' }).quarantineId);
  }
  const onDisk = readFileSync(filePath);
  assert.ok(!onDisk.includes(Buffer.from(marker)), 'plaintext marker on disk');
  assert.ok(!onDisk.includes(Buffer.from(
    createHash('sha256').update(elf(0)).digest('hex'))), 'content hash on disk');
  assert.equal(statSync(filePath).mode & 0o777, 0o600);
  const reopened = new EncryptedQuarantineStore({ filePath, encryptionKey: k });
  assert.equal(reopened.size, 20);
  assert.deepEqual(reopened.list().map(i => i.quarantineId).sort(), [...ids].sort());
  assert.ok(reopened.list().every(i => i.detectedType === 'elf' &&
    i.reasons.includes('executable-disguised') && !('ciphertext' in i)));
  // No content egress surface.
  for (const name of ['get', 'download', 'catalog', 'replicate', 'release', 'read']) {
    assert.equal(typeof reopened[name], 'undefined', `egress API ${name} exists`);
  }
});

test('encrypted quarantine: tamper/wrong-key fail closed, nothing served', () => {
  const filePath = join(dir(), 'quarantine.json');
  const k = key();
  const store = new EncryptedQuarantineStore({ filePath, encryptionKey: k });
  store.quarantine(elf(1), { reasons: ['executable-content'], detectedType: 'elf' });
  const original = readFileSync(filePath, 'utf8');
  const flip = value => (value[0] === 'A' ? 'B' : 'A') + value.slice(1);
  const cases = {
    ciphertext: d => { d.items[0].ciphertext = flip(d.items[0].ciphertext); },
    tag: d => { d.items[0].tag = flip(d.items[0].tag); },
    'aad-reasons': d => { d.items[0].reasons = ['tampered']; },
    'aad-expiry': d => { d.items[0].expiresAt += 1000; },
  };
  for (const [name, mutate] of Object.entries(cases)) {
    const data = JSON.parse(original); mutate(data);
    writeFileSync(filePath, JSON.stringify(data));
    assert.throws(() => new EncryptedQuarantineStore({ filePath, encryptionKey: k }),
      error => error.code === 'ZION_QUARANTINE_STORE_INVALID', name);
  }
  writeFileSync(filePath, original);
  assert.throws(() => new EncryptedQuarantineStore({ filePath, encryptionKey: key() }),
    error => error.code === 'ZION_QUARANTINE_STORE_INVALID', 'wrong key');
  assert.throws(() => new EncryptedQuarantineStore(
    { filePath: join(dir(), 'x.json'), encryptionKey: Buffer.alloc(16) }), TypeError);
  // Untouched file still loads.
  assert.equal(new EncryptedQuarantineStore({ filePath, encryptionKey: k }).size, 1);
});

test('encrypted quarantine: TTL/dispose persist, capacity fail-closed, layer integration', async () => {
  const filePath = join(dir(), 'quarantine.json');
  const k = key().toString('hex'); // hex key form
  let now = 1_000_000;
  const opts = { filePath, encryptionKey: k, ttlMs: 1000, maxItems: 2, now: () => now };
  const store = new EncryptedQuarantineStore(opts);
  const a = store.quarantine(elf(1), { reasons: ['x'], detectedType: 'elf' });
  store.quarantine(elf(2), { reasons: ['x'], detectedType: 'elf' });
  assert.throws(() => store.quarantine(elf(3), { reasons: ['x'], detectedType: 'elf' }),
    error => error.code === 'ZION_QUARANTINE_FULL');
  assert.equal(store.dispose(a.quarantineId), true);
  assert.equal(new EncryptedQuarantineStore(opts).size, 1, 'dispose persisted');
  now += 2000; // past TTL
  assert.equal(new EncryptedQuarantineStore(opts).size, 0, 'expiry persisted on load');

  // Layer + client: quarantined upload touches no storage, yields no CID.
  const inner = new MemoryCiphertextAdapter();
  let puts = 0;
  const adapter = { async putChunk(c) { puts++; return inner.putChunk(c); },
    async getChunk(id) { return inner.getChunk(id); },
    async rollbackChunk(id) { return inner.rollbackChunk(id); },
    async releaseChunk(id) { return inner.releaseChunk(id); } };
  const layer = new ContentSafetyLayer({ quarantine: new EncryptedQuarantineStore(
    { filePath: join(dir(), 'q.json'), encryptionKey: key() }) });
  const client = new ZionClient({ storageAdapter: adapter, contentSafety: layer });
  await assert.rejects(client.upload(elf(7), { fileName: 'foto.png', declaredMimeType: 'image/png' }),
    error => error.code === 'ZION_CONTENT_QUARANTINED');
  assert.equal(puts, 0);
  assert.equal(layer.quarantine.size, 1);
});
