import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync, gzipSync } from 'node:zlib';
import { ContentSafetyLayer, evaluateSafetyPolicy, inspectContent }
  from '../src/content-safety.js';

// Container interior corpus (docs/DIRECTORY_DUAL_ACK_INTERIOR_CYCLES.md
// cycle 3): >=120 benign + >=120 hostile, FN=0, FP<=1%, opt-in only.
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = buf => { let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

function zip(entries) {
  const locals = []; const centrals = []; let offset = 0;
  for (const e of entries) {
    const method = e.method ?? 0;
    const stored = e.corrupt ? Buffer.from([0xff, 0xff, 0xff, 0xff])
      : method === 8 ? deflateRawSync(e.data) : e.data;
    const nameBuf = Buffer.from(e.name);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(e.flags ?? 0, 6); local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc32(e.data), 14);
    local.writeUInt32LE(stored.length, 18);
    local.writeUInt32LE(e.uncompOverride ?? e.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, stored);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(e.flags ?? 0, 8); central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc32(e.data), 16);
    central.writeUInt32LE(stored.length, 20);
    central.writeUInt32LE(e.uncompOverride ?? e.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + stored.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}
function tar(entries) {
  const blocks = [];
  for (const e of entries) {
    const h = Buffer.alloc(512, 0); h.write(e.name, 0); h.write('0000644\0', 100);
    h.write(e.data.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('ustar\0', 257);
    blocks.push(h, e.data,
      Buffer.alloc((512 - (e.data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}
function cab(names) {
  const files = names.map(name => {
    const head = Buffer.alloc(16);
    return Buffer.concat([head, Buffer.from(name + '\0')]);
  });
  const total = 36 + files.reduce((a, b) => a + b.length, 0);
  const head = Buffer.alloc(36);
  head.write('MSCF', 0); head.writeUInt32LE(total, 8);
  head.writeUInt32LE(36, 16); head.writeUInt16LE(1, 26);
  head.writeUInt16LE(names.length, 28);
  return Buffer.concat([head, ...files]);
}
const sqlite = body => Buffer.concat([
  Buffer.from('SQLite format 3\0', 'latin1'), Buffer.alloc(84, 0x20), body]);
const parquet = body => Buffer.concat([
  Buffer.from('PAR1'), body, Buffer.from([4, 0, 0, 0]), Buffer.from('PAR1')]);
const text = s => Buffer.from(`relatório benigno ${s} — conteúdo comum\n`.repeat(3));
const elf = s => { const b = Buffer.alloc(64, s);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(b); return b; };
const pe = s => { const b = Buffer.alloc(128, s); b.write('MZ'); b[2] = 0x90;
  b.writeUInt32LE(64, 0x3c); b.write('PE\0\0', 64, 'latin1'); return b; };
const payloads = [
  elf, pe,
  s => Buffer.from(`#!/bin/sh\necho ${s}\n`),
  s => Buffer.from(`<html><script>alert(${s})</script></html>`),
  s => Buffer.concat([Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]),
    Buffer.alloc(32, s)]),
  s => Buffer.concat([Buffer.from('dex\n035\0'), Buffer.alloc(64, s)]),
  s => Buffer.from(`<?php system($_GET['c']); /* ${s} */`),
];
const payload = i => payloads[i % payloads.length](i);

function benignCorpus() {
  const items = [];
  const add = (n, make, name, mime) => {
    for (let i = 0; i < n; i++) items.push([make(i), name(i), mime]);
  };
  add(30, i => zip([{ name: `nota${i}.txt`, data: text(i) },
    { name: `dados${i}.csv`, data: text(i + 100) }]),
    i => `arq${i}.zip`, 'application/zip');
  add(30, i => zip([{ name: `nota${i}.txt`, data: text(i), method: 8 }]),
    i => `arq${i}.zip`, 'application/zip');
  add(25, i => tar([{ name: `nota${i}.txt`, data: text(i) }]),
    i => `arq${i}.tar`, 'application/x-tar');
  add(10, i => gzipSync(text(i)), i => `nota${i}.gz`, 'application/gzip');
  add(15, i => gzipSync(tar([{ name: `nota${i}.txt`, data: text(i) }])),
    i => `backup${i}.tar.gz`, 'application/gzip');
  add(10, i => cab([`documento${i}.txt`, `foto${i}.jpg`]),
    i => `pacote${i}.cab`, 'application/vnd.ms-cab-compressed');
  add(10, i => sqlite(Buffer.concat([text(i), Buffer.alloc(256, 0x41)])),
    i => `banco${i}.sqlite`, 'application/vnd.sqlite3');
  add(10, i => parquet(Buffer.concat([text(i), Buffer.alloc(256, 0x42)])),
    i => `dados${i}.parquet`, 'application/vnd.apache.parquet');
  return items;
}
function hostileCorpus() {
  const items = [];
  const add = (n, make, name, mime) => {
    for (let i = 0; i < n; i++) items.push([make(i), name(i), mime]);
  };
  add(25, i => zip([{ name: `foto${i}.txt`, data: payload(i) }]),
    i => `arq${i}.zip`, 'application/zip');
  add(25, i => zip([{ name: `documento${i}.txt`, data: payload(i + 3), method: 8 }]),
    i => `arq${i}.zip`, 'application/zip');
  add(20, i => tar([{ name: `nota${i}.txt`, data: payload(i + 1) }]),
    i => `arq${i}.tar`, 'application/x-tar');
  add(15, i => gzipSync(tar([{ name: `nota${i}.txt`, data: payload(i + 2) }])),
    i => `backup${i}.tar.gz`, 'application/gzip');
  add(10, i => zip([{ name: `interno${i}.zip`,
      data: zip([{ name: 'nota.txt', data: payload(i) }]) }]),
    i => `arq${i}.zip`, 'application/zip');
  add(10, i => cab(i % 2 ? [`../evil${i}.txt`] : [`setup${i}.exe`]),
    i => `pacote${i}.cab`, 'application/vnd.ms-cab-compressed');
  add(10, i => sqlite(Buffer.concat([Buffer.alloc(128, 0x41), payload(i)])),
    i => `banco${i}.sqlite`, 'application/vnd.sqlite3');
  add(10, i => parquet(Buffer.concat([Buffer.alloc(128, 0x42), payload(i + 2)])),
    i => `dados${i}.parquet`, 'application/vnd.apache.parquet');
  add(15, i => {
    if (i % 4 === 0) return zip([{ name: 'nota.txt', data: text(i), flags: 1 }]);
    if (i % 4 === 1) return zip([{ name: 'nota.txt', data: text(i), method: 99 }]);
    if (i % 4 === 2) return zip([{ name: 'nota.txt', data: text(i), method: 8, corrupt: true }]);
    return zip([{ name: 'nota.txt', data: text(i),
      uncompOverride: 5 * 1024 * 1024 }]);
  }, i => `arq${i}.zip`, 'application/zip');
  return items;
}
const decide = (buf, fileName, declaredMimeType, scan) =>
  evaluateSafetyPolicy(inspectContent(buf,
    { fileName, declaredMimeType, containerInteriorScan: scan })).decision;

test('cycle3: interior corpus FP/FN, default control measured', t => {
  const benign = benignCorpus();
  const hostile = hostileCorpus();
  assert.ok(benign.length >= 120 && hostile.length >= 120);
  const fp = benign.filter(([b, n, m]) => decide(b, n, m, true) !== 'admit').length;
  const fn = hostile.filter(([b, n, m]) => decide(b, n, m, true) === 'admit').length;
  const defaultAdmitted = hostile
    .filter(([b, n, m]) => decide(b, n, m, false) === 'admit').length;
  const defaultFp = benign
    .filter(([b, n, m]) => decide(b, n, m, false) !== 'admit').length;
  t.diagnostic(`interior benign=${benign.length} FP=${fp} ` +
    `(${(100 * fp / benign.length).toFixed(2)}%) hostile=${hostile.length} FN=${fn}; ` +
    `default control: hostile admitted ${defaultAdmitted}/${hostile.length}, ` +
    `benign FP=${defaultFp}`);
  assert.equal(fn, 0);
  assert.ok(fp / benign.length <= 0.01, `FP ${fp}/${benign.length}`);
  assert.equal(defaultFp, 0);
  assert.ok(defaultAdmitted > 0, 'interior blindness is the opt-in residual');
});

test('cycle3: layer plumbing, bounds, malformed containers', () => {
  const layer = new ContentSafetyLayer({ containerInteriorScan: true });
  const hostile = zip([{ name: 'foto.txt', data: elf(1) }]);
  const r = layer.inspectBeforeEncryption(hostile,
    { fileName: 'a.zip', declaredMimeType: 'application/zip' });
  assert.equal(r.decision, 'quarantine');
  assert.ok(r.reasons.includes('container-executable-entry'));
  const plainLayer = new ContentSafetyLayer();
  assert.equal(plainLayer.containerInteriorScan, false);
  assert.equal(plainLayer.inspectBeforeEncryption(hostile,
    { fileName: 'a.zip', declaredMimeType: 'application/zip' }).decision, 'admit');
  assert.throws(() => new ContentSafetyLayer({ containerInteriorScan: 'yes' }),
    /boolean/);
  assert.throws(() => inspectContent(hostile, { containerInteriorScan: 1 }), /boolean/);
  // Zip bomb: 5 MiB of zeros deflated, declared small — bounded inflate.
  const bomb = zip([{ name: 'nota.txt', data: Buffer.alloc(5 * 1024 * 1024),
    method: 8, uncompOverride: 100 }]);
  const start = performance.now();
  const bombInspection = inspectContent(bomb,
    { fileName: 'b.zip', containerInteriorScan: true });
  assert.ok(bombInspection.findings.includes('container-entry-uninspectable'));
  assert.ok(performance.now() - start < 5000);
  // Entry-count cap.
  const many = zip(Array.from({ length: 1001 },
    (_, i) => ({ name: `f${i}.txt`, data: text(i) })));
  assert.ok(inspectContent(many, { fileName: 'm.zip', containerInteriorScan: true })
    .findings.includes('container-entry-uninspectable'));
  // Malformed CAB file-table offset.
  const badCab = cab(['nota.txt']); badCab.writeUInt32LE(99999, 16);
  assert.ok(inspectContent(badCab, { fileName: 'x.cab', containerInteriorScan: true })
    .findings.includes('malformed-structure'));
  // Findings are specific per container kind.
  assert.ok(inspectContent(cab(['setup.exe']),
    { fileName: 'x.cab', containerInteriorScan: true })
    .findings.includes('archive-executable-entry'));
  assert.ok(inspectContent(sqlite(elf(2)),
    { fileName: 'x.sqlite', containerInteriorScan: true })
    .findings.includes('embedded-executable-signature'));
  assert.ok(inspectContent(parquet(elf(3)),
    { fileName: 'x.parquet', containerInteriorScan: true })
    .findings.includes('embedded-executable-signature'));
});
