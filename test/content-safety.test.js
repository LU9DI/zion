import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  ContentRevocationRegistry, ContentSafetyLayer, LocalHashBlocklist,
  QuarantineManager, createContentRevocation, inspectContent,
} from '../src/content-safety.js';
import { MemoryCiphertextAdapter, ZionClient } from '../src/zion-client.js';

const sha256 = b => createHash('sha256').update(b).digest('hex');
function countingAdapter() {
  const inner = new MemoryCiphertextAdapter();
  const wrapper = { puts: 0,
    async putChunk(chunk) { wrapper.puts++; return inner.putChunk(chunk); },
    async getChunk(id) { return inner.getChunk(id); },
    async rollbackChunk(id) { return inner.rollbackChunk(id); },
    async releaseChunk(id) { return inner.releaseChunk(id); } };
  return wrapper;
}
// --- synthetic corpus builders (no real malware / external files) ---
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = buf => { let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function png(seed = 0, { badCrc = false, truncate = false, append = null } = {}) {
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(1 + seed, 0); ihdr.writeUInt32BE(1, 4);
  ihdr[8] = 8; ihdr[9] = 2;
  const chunk = (name, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(badCrc && name === 'IHDR' ? 0 : crc32(Buffer.concat([Buffer.from(name), data])));
    return Buffer.concat([len, Buffer.from(name), data, crc]);
  };
  const parts = [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr), chunk('IDAT', Buffer.from([seed, 1, 2, 3]))];
  if (!truncate) parts.push(chunk('IEND', Buffer.alloc(0)));
  if (append) parts.push(append);
  return Buffer.concat(parts);
}
const jpeg = (seed = 0, truncate = false) => Buffer.concat([
  Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16]), Buffer.from('JFIF\0'), Buffer.alloc(9, seed),
  ...(truncate ? [] : [Buffer.from([0xff, 0xd9])])]);
const gif = (seed = 0, truncate = false) => Buffer.concat([
  Buffer.from('GIF89a'), Buffer.from([1, 0, 1, 0, 0x80, 0, 0, seed, seed, seed, 0, 0, 0]),
  ...(truncate ? [] : [Buffer.from([0x3b])])]);
const webp = (seed = 0) => { const body = Buffer.concat([Buffer.from('WEBPVP8 '), Buffer.alloc(10, seed)]);
  const riff = Buffer.alloc(8); riff.write('RIFF'); riff.writeUInt32LE(body.length, 4);
  return Buffer.concat([riff, body]); };
const pdf = (seed = 0, truncate = false) => Buffer.from(
  `%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n%seed${seed}\n${truncate ? '' : '%%EOF\n'}`);
const zip = (seed = 0, truncate = false) => Buffer.concat([
  Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(26, seed),
  ...(truncate ? [] : [Buffer.from([0x50, 0x4b, 0x05, 0x06]), Buffer.alloc(18)])]);
const gzip = (seed = 0) => Buffer.concat([
  Buffer.from([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]), Buffer.alloc(10, seed), Buffer.alloc(8)]);
const mp4 = (seed = 0) => { const b = Buffer.alloc(24); b.writeUInt32BE(24, 0);
  b.write('ftypisom', 4); b[16] = seed; return b; };
const elf = (seed = 0) => { const b = Buffer.alloc(64, seed);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(b); return b; };
const pe = (seed = 0) => { const b = Buffer.alloc(128, seed);
  b.write('MZ', 0); b[2] = 0x90; b.writeUInt32LE(64, 0x3c); b.write('PE\0\0', 64, 'latin1'); return b; };
const macho = (seed = 0) => Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.alloc(28, seed)]);
const script = (seed = 0) => Buffer.from(`#!/bin/sh\necho synthetic-${seed}\n`);
const text = (seed = 0) => Buffer.from(`relatório benigno ${seed} — olá\n`.repeat(3));

function benignCorpus() {
  const items = [];
  for (let i = 0; i < 5; i++) items.push([png(i), `foto${i}.png`, 'image/png']);
  for (let i = 0; i < 5; i++) items.push([jpeg(i), `foto${i}.jpg`, 'image/jpeg']);
  for (let i = 0; i < 4; i++) items.push([gif(i), `anim${i}.gif`, 'image/gif']);
  for (let i = 0; i < 3; i++) items.push([webp(i), `img${i}.webp`, 'image/webp']);
  for (let i = 0; i < 5; i++) items.push([pdf(i), `doc${i}.pdf`, 'application/pdf']);
  for (let i = 0; i < 4; i++) items.push([zip(i), `arq${i}.zip`, 'application/zip']);
  for (let i = 0; i < 3; i++) items.push([gzip(i), `arq${i}.gz`, 'application/gzip']);
  for (let i = 0; i < 3; i++) items.push([mp4(i), `vid${i}.mp4`, 'video/mp4']);
  for (let i = 0; i < 5; i++) items.push([text(i), `nota${i}.txt`, 'text/plain']);
  for (let i = 0; i < 2; i++) items.push([Buffer.from(JSON.stringify({ a: i })), `d${i}.json`, 'application/json']);
  for (let i = 0; i < 3; i++) { const b = randomBytes(64); b[0] = 0; // unknown binary, honest .bin
    items.push([b, `blob${i}.bin`, 'application/octet-stream']); }
  return items; // 42
}
function hostileCorpus(blocklisted) {
  const items = [];
  for (let i = 0; i < 5; i++) items.push([elf(i), `foto${i}.png`, 'image/png']);
  for (let i = 0; i < 5; i++) items.push([pe(i), `doc${i}.pdf`, 'application/pdf']);
  for (let i = 0; i < 4; i++) items.push([script(i), `nota${i}.txt`, 'text/plain']);
  for (let i = 0; i < 3; i++) items.push([macho(i), `anim${i}.gif`, 'image/gif']);
  for (let i = 0; i < 3; i++) items.push([elf(10 + i), `prog${i}.elf`, 'application/x-executable']); // honest exe
  for (let i = 0; i < 3; i++) items.push([pe(10 + i), `prog${i}.exe`, 'application/x-msdownload']);
  items.push([png(1, { badCrc: true }), 'a.png', 'image/png']);
  items.push([png(2, { truncate: true }), 'b.png', 'image/png']);
  items.push([jpeg(1, true), 'c.jpg', 'image/jpeg']);
  items.push([gif(1, true), 'd.gif', 'image/gif']);
  items.push([pdf(1, true), 'e.pdf', 'application/pdf']);
  items.push([zip(1, true), 'f.zip', 'application/zip']);
  items.push([png(3, { append: zip(9) }), 'g.png', 'image/png']);       // polyglot
  items.push([png(4, { append: elf(9) }), 'h.png', 'image/png']);       // polyglot
  items.push([pdf(9), 'i.png', 'image/png']);                            // type mismatch
  items.push([png(9), 'j.pdf', 'application/pdf']);                      // type mismatch
  items.push([text(9), 'k.png', 'image/png']);                           // type mismatch
  items.push([Buffer.alloc(0), 'l.txt', 'text/plain']);                  // empty
  items.push([blocklisted, 'm.txt', 'text/plain']);                      // blocklisted hash
  items.push([script(9), 'n.jpg', 'image/jpeg']);
  items.push([elf(9), 'o.txt', 'text/plain']);
  items.push([pe(9), 'p.jpg', 'image/jpeg']);
  items.push([macho(9), 'q.pdf', 'application/pdf']);
  items.push([gzip(9), 'r.png', 'image/png']); // type mismatch
  return items; // 41
}

test('safety: synthetic corpus FP/FN measured vs pre-fixed threshold', () => {
  const blocklisted = text(777);
  const layer = new ContentSafetyLayer({
    blocklist: new LocalHashBlocklist([sha256(blocklisted)]),
    quarantine: new QuarantineManager({ maxItems: 500 }),
  });
  const benign = benignCorpus();
  const hostile = hostileCorpus(blocklisted);
  let fp = 0;
  for (const [content, fileName, declaredMimeType] of benign) {
    if (layer.inspectBeforeEncryption(content, { fileName, declaredMimeType }).decision !== 'admit') fp++;
  }
  let fn = 0;
  for (const [content, fileName, declaredMimeType] of hostile) {
    if (layer.inspectBeforeEncryption(content, { fileName, declaredMimeType }).decision === 'admit') fn++;
  }
  console.log(`corpus benign=${benign.length} hostile=${hostile.length} FP=${fp} ` +
    `(${(100 * fp / benign.length).toFixed(1)}%) FN=${fn} (0%)`);
  assert.equal(fn, 0, 'false negatives must be 0');
  assert.ok(fp / benign.length <= 0.10, `FP rate ${fp}/${benign.length} above 10%`);
  // Inspector sanity: disguised executable named as such.
  const insp = inspectContent(elf(1), { fileName: 'x.png', declaredMimeType: 'image/png' });
  assert.equal(insp.detectedType, 'elf');
  assert.ok(insp.findings.includes('executable-disguised'));
  // Audit minimality: no content, filename or hash serialized.
  const auditText = JSON.stringify(layer.audit.entries());
  assert.ok(!auditText.includes(sha256(blocklisted)));
  assert.ok(!auditText.includes('foto0.png'));
  assert.ok(!auditText.includes('relatório'));
});

test('safety: quarantine isolated/non-replicable, TTL + dispose, no egress API', async () => {
  const layer = new ContentSafetyLayer();
  const adapter = countingAdapter();
  const client = new ZionClient({ storageAdapter: adapter, contentSafety: layer });
  await assert.rejects(
    client.upload(elf(1), { fileName: 'foto.png', declaredMimeType: 'image/png' }),
    err => err.code === 'ZION_CONTENT_QUARANTINED' && !!err.quarantineId);
  assert.equal(adapter.puts, 0, 'quarantined content must never reach storage');
  assert.equal(layer.quarantine.size, 1);
  const [meta] = layer.quarantine.list();
  assert.equal(meta.detectedType, 'elf');
  assert.ok(!('buffer' in meta) && !('content' in meta));
  for (const egress of ['get', 'download', 'catalog', 'replicate', 'release', 'read']) {
    assert.equal(typeof layer.quarantine[egress], 'undefined', `quarantine must not expose ${egress}`);
  }
  // TTL expiry + secure dispose.
  let now = 1_000_000;
  const q = new QuarantineManager({ ttlMs: 1000, now: () => now });
  const { quarantineId } = q.quarantine(Buffer.from('segredo'), { reasons: ['x'] });
  assert.equal(q.has(quarantineId), true);
  now += 1001;
  assert.equal(q.has(quarantineId), false);
  assert.equal(q.size, 0);
  const second = q.quarantine(Buffer.from('outro'), { reasons: ['y'] });
  assert.equal(q.dispose(second.quarantineId), true);
  assert.equal(q.dispose(second.quarantineId), false);
  // Capacity fail-closed.
  const tiny = new QuarantineManager({ maxItems: 1 });
  tiny.quarantine(Buffer.from('a'), {});
  assert.throws(() => tiny.quarantine(Buffer.from('b'), {}),
    err => err.code === 'ZION_QUARANTINE_FULL');
});

test('safety: receiver rescan withholds, default client intact (control)', async () => {
  const adapter = countingAdapter();
  const senderNoLayer = new ZionClient({ storageAdapter: adapter });
  const stored = await senderNoLayer.upload(elf(2), { fileName: 'foto.png' });
  // Control: default download returns it (default behaviour intact).
  const plain = await senderNoLayer.download({ manifest: stored.manifest, fileKey: stored.fileKey });
  assert.ok(plain.equals(elf(2)));
  // Receiver with layer: withheld post-decryption, never returned.
  const layer = new ContentSafetyLayer();
  const receiver = new ZionClient({ storageAdapter: adapter, contentSafety: layer });
  await assert.rejects(
    receiver.download({ manifest: stored.manifest, fileKey: stored.fileKey, fileName: 'foto.png' }),
    err => err.code === 'ZION_CONTENT_QUARANTINED');
  // Benign through layered client both ways.
  const okStored = await receiver.upload(png(5), { fileName: 'ok.png', declaredMimeType: 'image/png' });
  const okPlain = await receiver.download(
    { manifest: okStored.manifest, fileKey: okStored.fileKey, fileName: 'ok.png' });
  assert.ok(okPlain.equals(png(5)));
  // Blocklisted hash rejected pre-encryption, adapter untouched for it.
  const blockedLayer = new ContentSafetyLayer({
    blocklist: new LocalHashBlocklist([sha256(text(42))]) });
  const blockedClient = new ZionClient({ storageAdapter: adapter, contentSafety: blockedLayer });
  const before = adapter.puts;
  await assert.rejects(blockedClient.upload(text(42), { fileName: 'x.txt' }),
    err => err.code === 'ZION_CONTENT_REJECTED');
  assert.equal(adapter.puts, before);
});

test('safety: signed local revocation; forged/untrusted/expired/replay/report', async () => {
  const revoker = generateKeyPairSync('ed25519');
  const attacker = generateKeyPairSync('ed25519');
  const pem = k => k.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const priv = k => k.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const registry = new ContentRevocationRegistry({ trustedRevokerPublicKeyPems: [pem(revoker)] });
  const layer = new ContentSafetyLayer({ revocations: registry });
  const adapter = countingAdapter();
  const client = new ZionClient({ storageAdapter: adapter, contentSafety: layer });
  const stored = await client.upload(png(7), { fileName: 'a.png' });
  const now = Date.now();
  const mk = (key, extra = {}) => createContentRevocation({
    cid: stored.cid, contentSha256: sha256(png(7)), reasonCode: 'policy',
    issuedAt: now, expiresAt: now + 60_000,
    revokerPublicKeyPem: pem(key), privateKeyPem: priv(key), ...extra });
  // Unverified report blocks nothing.
  assert.deepEqual(registry.reportContent({ cid: stored.cid }),
    { recorded: true, verified: false, action: 'none' });
  assert.equal(registry.isRevokedCid(stored.cid), false);
  // Untrusted revoker + forged signature + expired + wrong scope.
  assert.equal(registry.apply(mk(attacker)).valid, false);
  const forged = { ...mk(revoker), cid: sha256(Buffer.from('outro')) };
  assert.equal(registry.apply(forged).valid, false);
  assert.equal(registry.apply(mk(revoker, { issuedAt: now - 120_000, expiresAt: now - 60_000 })).valid, false);
  assert.equal(registry.apply({ ...mk(revoker), scope: 'global' }).valid, false);
  assert.equal(registry.isRevokedCid(stored.cid), false);
  // Valid trusted revocation applies locally; replay rejected.
  const valid = mk(revoker);
  assert.equal(registry.apply(valid).applied, true);
  assert.equal(registry.apply(valid).valid, false, 'replayed nonce must be rejected');
  assert.equal(registry.isRevokedCid(stored.cid), true);
  await assert.rejects(
    client.download({ manifest: stored.manifest, fileKey: stored.fileKey, fileName: 'a.png' }),
    err => err.code === 'ZION_CONTENT_REVOKED');
  await assert.rejects(client.upload(png(7), { fileName: 'a.png' }),
    err => err.code === 'ZION_CONTENT_REJECTED');
});
