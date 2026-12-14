import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  ContentSafetyLayer, LocalHashBlocklist, evaluateSafetyPolicy, inspectContent,
} from '../src/content-safety.js';

const fill = n => Buffer.alloc(n, 0x61);
const sized = (head, total, tail = Buffer.alloc(0)) =>
  Buffer.concat([head, fill(Math.max(0, total - head.length - tail.length)), tail]);
const aiff = total => {
  const buf = sized(Buffer.from('FORM\0\0\0\0AIFF', 'latin1'), total);
  buf.writeUInt32BE(total - 8, 4); return buf;
};
const woff = (magic, total) => {
  const buf = sized(Buffer.from(magic), total);
  buf.writeUInt32BE(total, 8); return buf;
};
const FORMATS = [
  ['qoi', 'qoi', 'image/qoi', n => sized(Buffer.from('qoif'), n)],
  ['jpegxl', 'jxl', 'image/jxl', n => sized(Buffer.from(
    [0x00, 0x00, 0x00, 0x0c, 0x4a, 0x58, 0x4c, 0x20, 0x0d, 0x0a, 0x87, 0x0a]), n)],
  ['psd', 'psd', 'image/vnd.adobe.photoshop', n => sized(Buffer.from('8BPS'), n)],
  ['midi', 'mid', 'audio/midi', n => sized(Buffer.from('MThd'), n)],
  ['aiff', 'aiff', 'audio/aiff', aiff],
  ['amr', 'amr', 'audio/amr', n => sized(Buffer.from('#!AMR\n'), n)],
  ['sqlite', 'sqlite', 'application/vnd.sqlite3',
    n => sized(Buffer.from('SQLite format 3\0', 'latin1'), Math.max(n, 100))],
  ['parquet', 'parquet', 'application/vnd.apache.parquet',
    n => sized(Buffer.from('PAR1'), n, Buffer.from('PAR1'))],
  ['cab', 'cab', 'application/vnd.ms-cab-compressed', n => sized(Buffer.from('MSCF'), n)],
  ['pcap', 'pcap', 'application/vnd.tcpdump.pcap',
    n => sized(Buffer.from([0xd4, 0xc3, 0xb2, 0xa1]), n)],
  ['pcapng', 'pcapng', 'application/x-pcapng',
    n => sized(Buffer.from([0x0a, 0x0d, 0x0d, 0x0a]), n)],
  ['woff', 'woff', 'font/woff', n => woff('wOFF', n)],
  ['woff2', 'woff2', 'font/woff2', n => woff('wOF2', n)],
  ['ttf', 'ttf', 'font/ttf', n => sized(Buffer.from([0, 1, 0, 0]), n)],
  ['otf', 'otf', 'font/otf', n => sized(Buffer.from('OTTO'), n)],
];
const decide = (buf, fileName, mime) =>
  evaluateSafetyPolicy(inspectContent(buf, { fileName, declaredMimeType: mime })).decision;

test('cycle2: new-format corpus FP/FN measured', (t) => {
  let benign = 0; let fp = 0;
  for (const [type, ext, mime, build] of FORMATS) {
    for (const size of [64, 100, 128, 200, 256, 512, 1024, 4096]) {
      const buf = build(size);
      const insp = inspectContent(buf, { fileName: `a.${ext}`, declaredMimeType: mime });
      assert.equal(insp.detectedType, type, `${type} detection`);
      benign++;
      if (evaluateSafetyPolicy(insp).decision !== 'admit') fp++;
    }
  }
  const elf = sized(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), 128);
  const hostilePayloads = [elf, Buffer.from('#!/bin/sh\necho x\n'.repeat(8)),
    Buffer.from('<html><script>alert(1)</script></html>'),
    sized(Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), 64)];
  let hostile = 0; let fn = 0;
  for (const [, ext, mime, build] of FORMATS) {
    for (const payload of hostilePayloads) { // disguised as new format
      hostile++;
      if (decide(payload, `evil.${ext}`, mime) === 'admit') fn++;
    }
    for (const wrong of ['png', 'pdf', 'txt']) { // new format, wrong claim
      hostile++;
      if (decide(build(256), `a.${wrong}`) === 'admit') fn++;
    }
    hostile++; // truncated new format
    if (decide(build(256).subarray(0, 4), `a.${ext}`, mime) === 'admit') fn++;
  }
  t.diagnostic(`corpus benign ${benign} FP ${fp} (${(100 * fp / benign).toFixed(2)}%); ` +
    `hostile ${hostile} FN ${fn}`);
  assert.ok(benign >= 120 && hostile >= 120);
  assert.equal(fn, 0);
  assert.ok(fp / benign <= 0.01, `FP ${fp}/${benign}`);
});

test('cycle2: operator type policy narrows only, invalid config throws', () => {
  const qoi = FORMATS[0][3](128);
  const pdfLike = inspectContent(qoi, { fileName: 'a.qoi' });
  assert.equal(evaluateSafetyPolicy(pdfLike).decision, 'admit'); // default control
  assert.equal(evaluateSafetyPolicy(pdfLike, { allowedTypes: ['qoi', 'png'] }).decision, 'admit');
  const unlisted = evaluateSafetyPolicy(pdfLike, { allowedTypes: ['png'] });
  assert.equal(unlisted.decision, 'quarantine');
  assert.ok(unlisted.reasons.includes('type-not-allowed-by-policy'));
  const denied = evaluateSafetyPolicy(pdfLike, { deniedTypes: ['qoi'] });
  assert.equal(denied.decision, 'quarantine');
  assert.ok(denied.reasons.includes('type-denied-by-policy'));
  // Allowlisting an executable type never admits it.
  const elf = sized(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), 128);
  assert.notEqual(evaluateSafetyPolicy(
    inspectContent(elf, { fileName: 'a.elf' }), { allowedTypes: ['elf'] }).decision, 'admit');
  // Allowlist never overrides blocklist.
  const hash = createHash('sha256').update(qoi).digest('hex');
  const layer = new ContentSafetyLayer({
    blocklist: new LocalHashBlocklist([hash]), allowedTypes: ['qoi'] });
  assert.equal(layer.inspectBeforeEncryption(qoi, { fileName: 'a.qoi' }).decision, 'reject');
  const mediaOnly = new ContentSafetyLayer({ allowedTypes: ['qoi', 'png'] });
  assert.equal(mediaOnly.inspectBeforeEncryption(qoi, { fileName: 'a.qoi' }).decision, 'admit');
  assert.equal(mediaOnly.inspectBeforeEncryption(
    FORMATS[6][3](128), { fileName: 'a.sqlite' }).decision, 'quarantine');
  for (const bad of [{ allowedTypes: [] }, { allowedTypes: ['nope'] },
    { deniedTypes: ['qoi', 'qoi'] }, { allowedTypes: ['qoi'], deniedTypes: ['qoi'] },
    { allowedTypes: 'qoi' }]) {
    assert.throws(() => new ContentSafetyLayer(bad), TypeError);
    assert.throws(() => evaluateSafetyPolicy(pdfLike, bad), TypeError);
  }
});
