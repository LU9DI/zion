import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { ContentSafetyLayer, QuarantineManager, inspectContent } from '../src/content-safety.js';

// Adversarial synthetic corpus (docs/SAFETY_HARDENING_CYCLES.md cycle 1):
// >=240 benign + >=240 hostile, FN=0, FP<=5%. No real malware.
const pad = (head, n, seed = 0) => Buffer.concat([head, Buffer.alloc(Math.max(0, n - head.length), seed)]);
const bmp = (seed = 0, extra = 0) => { const b = Buffer.alloc(54 + extra, seed);
  b.write('BM'); b.writeUInt32LE(54, 2); b.writeUInt32LE(0, 6); b.writeUInt32LE(40, 14); return b; };
const tiff = s => pad(Buffer.from([0x49, 0x49, 0x2a, 0x00, 8, 0, 0, 0]), 32, s);
const ico = s => { const b = pad(Buffer.from([0, 0, 1, 0, 1, 0]), 32, s); return b; };
const ftyp = (brand, s = 0) => { const b = Buffer.alloc(24, s);
  b.writeUInt32BE(24, 0); b.write(`ftyp${brand}`, 4); return b; };
const ebml = (doc, s) => pad(Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]),
  Buffer.from(`\x42\x82\x84${doc}`)]), 48, s);
const riff = (form, s, extra = 0) => { const body = Buffer.concat([Buffer.from(form), Buffer.alloc(16, s)]);
  const head = Buffer.alloc(8); head.write('RIFF'); head.writeUInt32LE(body.length, 4);
  return Buffer.concat([head, body, Buffer.alloc(extra, 0x41)]); };
const tar = (names, s = 0) => {
  const blocks = [];
  for (const name of names) {
    const h = Buffer.alloc(512, 0); h.write(name, 0); h.write('0000644\0', 100);
    h.write('00000000004\0', 124); h.write('ustar\0', 257);
    blocks.push(h, pad(Buffer.from(`seed${s}`), 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
};
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = buf => { let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function zipReal(names, seed = 0) {
  const locals = []; const centrals = []; let offset = 0;
  for (const name of names) {
    const data = Buffer.from(`conteudo-${seed}`); const nameBuf = Buffer.from(name);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt32LE(crc32(data), 14); local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, data);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt32LE(crc32(data), 16); central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24); central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(names.length, 8); eocd.writeUInt16LE(names.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}
const elf = s => { const b = Buffer.alloc(64, s); Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(b); return b; };
const pe = s => { const b = Buffer.alloc(128, s); b.write('MZ'); b[2] = 0x90;
  b.writeUInt32LE(64, 0x3c); b.write('PE\0\0', 64, 'latin1'); return b; };
const png = s => { // minimal: signature + IHDR + IEND with valid CRC
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(1 + s, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 2;
  const chunk = (name, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([Buffer.from(name), data])));
    return Buffer.concat([len, Buffer.from(name), data, crc]); };
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr), chunk('IEND', Buffer.alloc(0))]);
};
const svgClean = s => Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="${10 + s}"><rect width="5" height="5"/></svg>`);
const text = s => Buffer.from(`relatório benigno ${s} — olá\n`.repeat(2));

function benignCorpus() {
  const items = [];
  const add = (n, make, name, mime) => { for (let i = 0; i < n; i++) items.push([make(i), name(i), mime]); };
  add(12, bmp, i => `img${i}.bmp`, 'image/bmp');
  add(10, tiff, i => `img${i}.tiff`, 'image/tiff');
  add(8, ico, i => `icon${i}.ico`, 'image/x-icon');
  add(10, i => ftyp('avif', i), i => `img${i}.avif`, 'image/avif');
  add(10, i => ftyp('heic', i), i => `img${i}.heic`, 'image/heic');
  add(8, i => ftyp('qt  ', i), i => `vid${i}.mov`, 'video/quicktime');
  add(10, i => ftyp('isom', i), i => `vid${i}.mp4`, 'video/mp4');
  add(10, i => ebml('webm', i), i => `vid${i}.webm`, 'video/webm');
  add(8, i => ebml('matroska', i), i => `vid${i}.mkv`, undefined);
  add(8, i => pad(Buffer.from('OggS'), 48, i), i => `audio${i}.ogg`, 'audio/ogg');
  add(10, i => riff('WAVE', i), i => `audio${i}.wav`, 'audio/wav');
  add(8, i => riff('WEBP', i), i => `img${i}.webp`, 'image/webp');
  add(8, i => pad(Buffer.from('fLaC'), 48, i), i => `audio${i}.flac`, 'audio/flac');
  add(10, i => pad(Buffer.from('ID3'), 64, i), i => `audio${i}.mp3`, 'audio/mpeg');
  add(8, i => pad(Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00]), 48, i), i => `arq${i}.rar`, 'application/vnd.rar');
  add(8, i => pad(Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]), 48, i), i => `arq${i}.7z`, 'application/x-7z-compressed');
  add(8, i => pad(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), 48, i), i => `arq${i}.xz`, 'application/x-xz');
  add(8, i => pad(Buffer.from([0x28, 0xb5, 0x2f, 0xfd]), 48, i), i => `arq${i}.zst`, 'application/zstd');
  add(10, i => tar(['nota.txt', 'foto.png'], i), i => `arq${i}.tar`, 'application/x-tar');
  add(12, i => zipReal(['nota.txt', 'pasta/foto.png'], i), i => `arq${i}.zip`, 'application/zip');
  add(10, i => gzipSync(text(i)), i => `nota${i}.gz`, 'application/gzip');
  add(6, i => gzipSync(tar(['nota.txt'], i)), i => `backup${i}.tar.gz`, 'application/gzip');
  add(12, svgClean, i => `desenho${i}.svg`, 'image/svg+xml');
  add(6, i => Buffer.from(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><circle r="${i + 1}"/></svg>`),
    i => `desenho-x${i}.svg`, 'image/svg+xml');
  add(8, i => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`nota utf16 ${i}`, 'utf16le')]),
    i => `nota-u${i}.txt`, 'text/plain');
  add(10, png, i => `foto.2026.${i}.png`, 'image/png'); // multi-dot benign name
  add(10, text, i => `nota${i}.txt`, 'text/plain');
  add(8, i => { const b = Buffer.alloc(64, i); b[0] = 0; b[1] = 0xee; return b; },
    i => `blob${i}.bin`, 'application/octet-stream');
  return items;
}

function hostileCorpus() {
  const items = [];
  const execs = [
    ['elf', elf], ['pe', pe],
    ['mach-o', s => pad(Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), 32, s)],
    ['wasm', s => pad(Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), 32, s)],
    ['dex', s => pad(Buffer.from('dex\n035\0'), 64, s)],
    ['java', s => { const b = pad(Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]), 32, s); return b; }],
    ['ole', s => pad(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), 64, s)],
    ['script', s => Buffer.from(`#!/bin/sh\necho ${s}\n`)],
    ['php', s => Buffer.from(`<?php echo ${s}; ?>`)],
  ];
  const labels = [['foto.png', 'image/png'], ['doc.pdf', 'application/pdf'],
    ['nota.txt', 'text/plain'], ['img.jpg', 'image/jpeg'], ['desenho.svg', 'image/svg+xml'],
    ['audio.mp3', 'audio/mpeg'], ['img.bmp', 'image/bmp'], ['vid.mp4', 'video/mp4']];
  // disguised executables: 9 types x 8 labels x 2 seeds = 144
  for (const [, make] of execs) for (const [name, mime] of labels) {
    for (let i = 0; i < 2; i++) items.push([make(i), name, mime]);
  }
  // honest executables/scripts: 18
  for (let i = 0; i < 3; i++) {
    items.push([pad(Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), 32, i), `mod${i}.wasm`, 'application/wasm']);
    items.push([Buffer.from(`console.log(${i})`), `app${i}.js`, undefined]);
    items.push([Buffer.from(`Write-Host ${i}`), `run${i}.ps1`, undefined]);
    items.push([Buffer.from(`@echo ${i}`), `run${i}.bat`, undefined]);
    items.push([pad(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), 64, i), `inst${i}.msi`, undefined]);
    items.push([pad(Buffer.from('dex\n035\0'), 64, i), `classes${i}.dex`, undefined]);
  }
  // active markup: 24
  for (let i = 0; i < 4; i++) {
    items.push([Buffer.from(`<svg onload="alert(${i})"><rect/></svg>`), `a${i}.svg`, 'image/svg+xml']);
    items.push([Buffer.from(`<svg><script>alert(${i})</script></svg>`), `b${i}.svg`, 'image/svg+xml']);
    items.push([Buffer.from(`<svg><a href="javascript:alert(${i})"><text>x</text></a></svg>`), `c${i}.svg`, 'image/svg+xml']);
    items.push([Buffer.from(`<svg><foreignObject><body>${i}</body></foreignObject></svg>`), `d${i}.svg`, 'image/svg+xml']);
    items.push([Buffer.from(`<!DOCTYPE html><html><script>alert(${i})</script></html>`), `p${i}.html`, 'text/html']);
    items.push([Buffer.from(`<html><body>${i}</body></html>`), `p${i}.txt`, 'text/plain']);
  }
  // filename spoofing: 24 (benign bytes, hostile name)
  for (let i = 0; i < 4; i++) {
    items.push([png(i), `foto${i}.png.exe`, undefined]);
    items.push([png(i), `foto${i}.exe.png`, 'image/png']);
    items.push([png(i), `foto${i}\u202Egnp.exe`, undefined]);
    items.push([png(i), `foto${i}.png.`, undefined]);
    items.push([png(i), `foto${i}.png `, undefined]);
    items.push([png(i), `foto${i}.png:hidden`, undefined]);
  }
  // trailing/appended payload: 20
  for (let i = 0; i < 4; i++) {
    items.push([Buffer.concat([png(i), Buffer.from('payload')]), `t${i}.png`, 'image/png']);
    items.push([Buffer.from(`%PDF-1.7\n%%EOF\npayload${i}`), `t${i}.pdf`, 'application/pdf']);
    items.push([Buffer.concat([zipReal(['nota.txt'], i), Buffer.from('extra')]), `t${i}.zip`, 'application/zip']);
    items.push([riff('WEBP', i, 8), `t${i}.webp`, 'image/webp']);
    items.push([bmp(i, 8), `t${i}.bmp`, 'image/bmp']);
  }
  // archive members: 20
  for (let i = 0; i < 4; i++) {
    items.push([zipReal(['run.exe'], i), `z${i}.zip`, 'application/zip']);
    items.push([zipReal(['../evil.txt'], i), `z${i}.zip`, 'application/zip']);
    items.push([tar(['pasta/run.sh'], i), `z${i}.tar`, 'application/x-tar']);
    items.push([tar(['../evil.txt'], i), `z${i}.tar`, 'application/x-tar']);
    items.push([gzipSync(elf(i)), `z${i}.gz`, 'application/gzip']);
  }
  items.push([gzipSync(Buffer.from('#!/bin/sh\necho x\n')), 'z9.gz', 'application/gzip']);
  // malformed / unknown brand / mismatch: 20
  for (let i = 0; i < 4; i++) {
    items.push([ftyp('zzzz', i), `v${i}.mp4`, 'video/mp4']);
    const badBmp = bmp(i); badBmp.writeUInt32LE(9999, 2);
    items.push([badBmp, `v${i}.bmp`, 'image/bmp']);
    items.push([pad(Buffer.from([0x00, 0x61, 0x73, 0x6d, 2, 0, 0, 0]), 32, i), `v${i}.wasm`, 'application/wasm']);
    items.push([bmp(i), `v${i}.png`, 'image/png']);
    items.push([ftyp('avif', i), `v${i}.mp4`, 'video/mp4']);
  }
  return items;
}

test('safety cycle1: adversarial corpus FP/FN vs pre-fixed threshold', t => {
  const layer = new ContentSafetyLayer({ quarantine: new QuarantineManager({ maxItems: 5000, maxBytes: 64 * 1024 * 1024 }) });
  const benign = benignCorpus(); const hostile = hostileCorpus();
  assert.ok(benign.length >= 240, `benign ${benign.length} < 240`);
  assert.ok(hostile.length >= 240, `hostile ${hostile.length} < 240`);
  let fp = 0; const fpExamples = [];
  for (const [buf, name, mime] of benign) {
    const r = layer.inspectBeforeEncryption(buf, { fileName: name, declaredMimeType: mime });
    if (r.decision !== 'admit') { fp++; if (fpExamples.length < 5) fpExamples.push(`${name}:${r.reasons}`); }
  }
  let fn = 0; const fnExamples = [];
  for (const [buf, name, mime] of hostile) {
    const r = layer.inspectBeforeEncryption(buf, { fileName: name, declaredMimeType: mime });
    if (r.decision === 'admit') { fn++; if (fnExamples.length < 5) fnExamples.push(name); }
  }
  t.diagnostic(`adversarial benign=${benign.length} hostile=${hostile.length} ` +
    `FP=${fp} (${(100 * fp / benign.length).toFixed(1)}%) FN=${fn} fpExamples=${fpExamples} fnExamples=${fnExamples}`);
  assert.equal(fn, 0, `FN examples: ${fnExamples}`);
  assert.ok(fp / benign.length <= 0.05, `FP ${fp}/${benign.length}: ${fpExamples}`);
});

test('safety cycle1: new-format detection spot checks', () => {
  assert.equal(inspectContent(bmp(0), { fileName: 'a.bmp' }).detectedType, 'bmp');
  assert.equal(inspectContent(ftyp('avif'), { fileName: 'a.avif' }).detectedType, 'avif');
  assert.equal(inspectContent(svgClean(0), { fileName: 'a.svg' }).findings.length, 0);
  const fat = pad(Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]), 32, 0);
  assert.equal(inspectContent(fat, { fileName: 'a.bin' }).detectedType, 'mach-o');
});
