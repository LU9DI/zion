// Content Safety Layer (experimental, opt-in; docs/CONTENT_SAFETY_LAYER.md).
// Deterministic format/policy hygiene only: no AI classifier decides
// crime/illegality, no central authority, no hash/content transmission.
// Inspection is client-side pre-encryption and receiver-side
// post-decryption; storage nodes only ever see ciphertext.
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { gunzipSync, inflateRawSync } from 'node:zlib';

const sha256 = data => createHash('sha256').update(data).digest('hex');
const SHA256_RE = /^[a-f0-9]{64}$/;

// Memo keyed by Buffer identity, guarded by a byte snapshot: a hit is
// served only when the buffer still equals the snapshot byte for byte
// (native memcmp, far cheaper than re-hashing megabytes), so in-place
// mutation can never receive a stale hash/decision -- it falls back
// to the full content-hash path. WeakMap: entries die with the
// buffer. Snapshot size is capped so a huge buffer is not duplicated.
const IDENTITY_MEMO_MAX_BYTES = 8 * 1024 * 1024;
export class BufferIdentityMemo {
  #entries = new WeakMap();
  get(buf) {
    if (!Buffer.isBuffer(buf) || buf.length > IDENTITY_MEMO_MAX_BYTES)
      return undefined;
    const entry = this.#entries.get(buf);
    return entry && entry.snapshot.equals(buf) ? entry.value : undefined;
  }
  set(buf, value) {
    if (Buffer.isBuffer(buf) && buf.length <= IDENTITY_MEMO_MAX_BYTES)
      this.#entries.set(buf, { snapshot: Buffer.from(buf), value });
  }
}
function exactSubset(value, known, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return value;
}

// ---------- content-inspector ----------
const EXT_TYPE = {
  png: 'png', jpg: 'jpeg', jpeg: 'jpeg', gif: 'gif', webp: 'webp', pdf: 'pdf',
  zip: 'zip', docx: 'zip', xlsx: 'zip', pptx: 'zip', jar: 'zip', apk: 'zip',
  gz: 'gzip', tgz: 'gzip', mp4: 'mp4', m4v: 'mp4', txt: 'text', md: 'text',
  json: 'text', csv: 'text', log: 'text', exe: 'pe', dll: 'pe', elf: 'elf',
  bin: 'unknown', dat: 'unknown', sh: 'script', bash: 'script',
  bmp: 'bmp', tif: 'tiff', tiff: 'tiff', ico: 'ico', avif: 'avif', heic: 'heic',
  heif: 'heic', mov: 'mov', webm: 'webm', mkv: 'matroska', ogg: 'ogg',
  wav: 'wav', flac: 'flac', mp3: 'mp3', rar: 'rar', '7z': '7z', xz: 'xz',
  zst: 'zstd', tar: 'tar', wasm: 'wasm', dex: 'dex', class: 'java-class',
  svg: 'svg', html: 'html', htm: 'html', xml: 'text', msi: 'ole',
  js: 'script', mjs: 'script', ps1: 'script', bat: 'script', cmd: 'script',
  vbs: 'script', php: 'script', py: 'script', rb: 'script', pl: 'script',
  scr: 'pe', com: 'pe', avi: 'avi',
  qoi: 'qoi', jxl: 'jpegxl', psd: 'psd', mid: 'midi', midi: 'midi',
  aiff: 'aiff', aif: 'aiff', amr: 'amr', sqlite: 'sqlite',
  parquet: 'parquet', cab: 'cab', pcap: 'pcap', pcapng: 'pcapng',
  woff: 'woff', woff2: 'woff2', ttf: 'ttf', otf: 'otf',
};
const MIME_TYPE = {
  'image/png': 'png', 'image/jpeg': 'jpeg', 'image/gif': 'gif', 'image/webp': 'webp',
  'application/pdf': 'pdf', 'application/zip': 'zip', 'application/gzip': 'gzip',
  'video/mp4': 'mp4', 'text/plain': 'text', 'application/json': 'text',
  'application/octet-stream': 'unknown', 'application/x-executable': 'elf',
  'application/x-msdownload': 'pe', 'image/bmp': 'bmp', 'image/tiff': 'tiff',
  'image/x-icon': 'ico', 'image/avif': 'avif', 'image/heic': 'heic',
  'video/quicktime': 'mov', 'video/webm': 'webm', 'audio/ogg': 'ogg',
  'audio/wav': 'wav', 'audio/flac': 'flac', 'audio/mpeg': 'mp3',
  'application/vnd.rar': 'rar', 'application/x-7z-compressed': '7z',
  'application/x-xz': 'xz', 'application/zstd': 'zstd',
  'application/x-tar': 'tar', 'application/wasm': 'wasm',
  'image/svg+xml': 'svg', 'text/html': 'html',
  'image/qoi': 'qoi', 'image/jxl': 'jpegxl',
  'image/vnd.adobe.photoshop': 'psd', 'audio/midi': 'midi',
  'audio/aiff': 'aiff', 'audio/x-aiff': 'aiff', 'audio/amr': 'amr',
  'application/vnd.sqlite3': 'sqlite',
  'application/vnd.apache.parquet': 'parquet',
  'application/vnd.ms-cab-compressed': 'cab',
  'application/vnd.tcpdump.pcap': 'pcap', 'application/x-pcapng': 'pcapng',
  'font/woff': 'woff', 'font/woff2': 'woff2',
  'font/ttf': 'ttf', 'font/otf': 'otf',
};
const EXECUTABLE_TYPES = new Set(['elf', 'pe', 'mach-o', 'script', 'wasm', 'dex', 'java-class', 'ole']);
const startsWith = (buf, bytes, offset = 0) =>
  buf.length >= offset + bytes.length && bytes.every((b, i) => buf[offset + i] === b);

// CRC-32 (IEEE) for PNG chunk validation; table built once.
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const FTYP_BRANDS = {
  isom: 'mp4', iso2: 'mp4', iso5: 'mp4', avc1: 'mp4', mp41: 'mp4', mp42: 'mp4',
  dash: 'mp4', M4V: 'mp4', 'M4V ': 'mp4', avif: 'avif', avis: 'avif',
  heic: 'heic', heix: 'heic', hevc: 'heic', mif1: 'heic', msf1: 'heic',
  'qt  ': 'mov',
};
function detectType(buf) {
  if (startsWith(buf, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png';
  if (startsWith(buf, [0xff, 0xd8, 0xff])) return 'jpeg';
  if (startsWith(buf, [...Buffer.from('GIF87a')]) || startsWith(buf, [...Buffer.from('GIF89a')])) return 'gif';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('latin1') === 'RIFF') {
    const form = buf.subarray(8, 12).toString('latin1');
    if (form === 'WEBP') return 'webp';
    if (form === 'WAVE') return 'wav';
    if (form === 'AVI ') return 'avi';
  }
  if (startsWith(buf, [...Buffer.from('%PDF-')])) return 'pdf';
  if (startsWith(buf, [0x50, 0x4b, 0x03, 0x04]) || startsWith(buf, [0x50, 0x4b, 0x05, 0x06]) ||
      startsWith(buf, [0x50, 0x4b, 0x07, 0x08])) return 'zip';
  if (startsWith(buf, [0x1f, 0x8b])) return 'gzip';
  if (buf.length >= 12 && buf.subarray(4, 8).toString('latin1') === 'ftyp') {
    return FTYP_BRANDS[buf.subarray(8, 12).toString('latin1')] ?? 'isobmff-unknown-brand';
  }
  if (startsWith(buf, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (startsWith(buf, [0x4d, 0x5a])) return 'pe';
  if (startsWith(buf, [0xca, 0xfe, 0xba, 0xbe])) {
    // CAFEBABE: Mach-O fat (small arch count) vs Java class (major >= 45).
    return buf.length >= 8 && buf.readUInt32BE(4) > 32 ? 'java-class' : 'mach-o';
  }
  if (startsWith(buf, [0xfe, 0xed, 0xfa, 0xce]) || startsWith(buf, [0xfe, 0xed, 0xfa, 0xcf]) ||
      startsWith(buf, [0xce, 0xfa, 0xed, 0xfe]) || startsWith(buf, [0xcf, 0xfa, 0xed, 0xfe])) return 'mach-o';
  if (startsWith(buf, [0x00, 0x61, 0x73, 0x6d])) return 'wasm';
  if (startsWith(buf, [...Buffer.from('dex\n')])) return 'dex';
  if (startsWith(buf, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
  if (startsWith(buf, [...Buffer.from('#!AMR\n')])) return 'amr';
  if (startsWith(buf, [0x23, 0x21])) return 'script'; // shebang
  if (startsWith(buf, [...Buffer.from('qoif')])) return 'qoi';
  if (startsWith(buf, [0xff, 0x0a]) ||
      startsWith(buf, [0x00, 0x00, 0x00, 0x0c, 0x4a, 0x58, 0x4c, 0x20, 0x0d, 0x0a, 0x87, 0x0a])) return 'jpegxl';
  if (startsWith(buf, [...Buffer.from('8BPS')])) return 'psd';
  if (startsWith(buf, [...Buffer.from('MThd')])) return 'midi';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('latin1') === 'FORM' &&
      ['AIFF', 'AIFC'].includes(buf.subarray(8, 12).toString('latin1'))) return 'aiff';
  if (startsWith(buf, [...Buffer.from('SQLite format 3\0')])) return 'sqlite';
  if (startsWith(buf, [...Buffer.from('PAR1')])) return 'parquet';
  if (startsWith(buf, [...Buffer.from('MSCF')])) return 'cab';
  if (startsWith(buf, [0xd4, 0xc3, 0xb2, 0xa1]) || startsWith(buf, [0xa1, 0xb2, 0xc3, 0xd4]) ||
      startsWith(buf, [0x4d, 0x3c, 0xb2, 0xa1]) || startsWith(buf, [0xa1, 0xb2, 0x3c, 0x4d])) return 'pcap';
  if (startsWith(buf, [0x0a, 0x0d, 0x0d, 0x0a])) return 'pcapng';
  if (startsWith(buf, [...Buffer.from('wOFF')])) return 'woff';
  if (startsWith(buf, [...Buffer.from('wOF2')])) return 'woff2';
  if (startsWith(buf, [0x00, 0x01, 0x00, 0x00]) ||
      startsWith(buf, [...Buffer.from('true')])) return 'ttf';
  if (startsWith(buf, [...Buffer.from('OTTO')])) return 'otf';
  if (buf.length >= 26 && buf[0] === 0x42 && buf[1] === 0x4d &&
      buf.readUInt32LE(6) === 0 && buf.readUInt32LE(14) >= 12) return 'bmp';
  if (startsWith(buf, [0x49, 0x49, 0x2a, 0x00]) || startsWith(buf, [0x4d, 0x4d, 0x00, 0x2a])) return 'tiff';
  if (startsWith(buf, [0x00, 0x00, 0x01, 0x00]) || startsWith(buf, [0x00, 0x00, 0x02, 0x00])) return 'ico';
  if (startsWith(buf, [0x1a, 0x45, 0xdf, 0xa3])) {
    const head = buf.subarray(0, Math.min(buf.length, 256)).toString('latin1');
    return head.includes('matroska') ? 'matroska' : 'webm';
  }
  if (startsWith(buf, [...Buffer.from('OggS')])) return 'ogg';
  if (startsWith(buf, [...Buffer.from('fLaC')])) return 'flac';
  if (startsWith(buf, [...Buffer.from('ID3')]) ||
      (buf.length >= 2 && buf[0] === 0xff && [0xfb, 0xf3, 0xf2].includes(buf[1]))) return 'mp3';
  if (startsWith(buf, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return 'rar';
  if (startsWith(buf, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
  if (startsWith(buf, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return 'xz';
  if (startsWith(buf, [0x28, 0xb5, 0x2f, 0xfd])) return 'zstd';
  if (buf.length >= 265 && buf.subarray(257, 262).toString('latin1') === 'ustar') return 'tar';
  if (startsWith(buf, [0xff, 0xfe]) || startsWith(buf, [0xfe, 0xff])) return 'text'; // UTF-16 BOM
  // Scriptable / script text formats (bounded head scan).
  const head = buf.subarray(0, Math.min(buf.length, 4096)).toString('latin1')
    .replace(/^\ufeff/, '').trimStart().toLowerCase();
  if (head.startsWith('<?php')) return 'script';
  if (head.startsWith('<!doctype html') || head.startsWith('<html') ||
      head.startsWith('<script')) return 'html';
  if (head.startsWith('<svg') || (head.startsWith('<?xml') && head.includes('<svg'))) return 'svg';
  // UTF-8 text: no NUL, decodes cleanly (bounded sample for large files).
  const sample = buf.subarray(0, Math.min(buf.length, 64 * 1024));
  if (!sample.includes(0)) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(
        buf.length > sample.length ? sample.subarray(0, sample.length - 3) : sample);
      return 'text';
    } catch { /* not text */ }
  }
  return 'unknown';
}

// Structural sanity per known type; returns finding codes (empty = sound).
function structuralFindings(buf, type) {
  const findings = [];
  if (type === 'png') {
    // First chunk must be a 13-byte IHDR with valid CRC; IEND must exist.
    if (buf.length < 8 + 4 + 4 + 13 + 4) findings.push('truncated');
    else {
      const len = buf.readUInt32BE(8);
      const name = buf.subarray(12, 16).toString('latin1');
      if (name !== 'IHDR' || len !== 13) findings.push('malformed-structure');
      else if (crc32(buf.subarray(12, 16 + 13)) !== buf.readUInt32BE(16 + 13)) {
        findings.push('malformed-structure');
      }
      if (!buf.includes(Buffer.from('IEND'))) findings.push('truncated');
    }
  } else if (type === 'jpeg') {
    if (buf.length < 4 || buf[buf.length - 2] !== 0xff || buf[buf.length - 1] !== 0xd9) {
      findings.push('truncated');
    }
  } else if (type === 'gif') {
    if (buf.length < 14 || buf[buf.length - 1] !== 0x3b) findings.push('truncated');
  } else if (type === 'webp') {
    if (buf.length < 20 || buf.readUInt32LE(4) + 8 > buf.length) findings.push('malformed-structure');
  } else if (type === 'pdf') {
    if (!buf.subarray(Math.max(0, buf.length - 1024)).includes(Buffer.from('%%EOF'))) {
      findings.push('truncated');
    }
  } else if (type === 'zip') {
    const tail = buf.subarray(Math.max(0, buf.length - (65557)));
    if (!tail.includes(Buffer.from([0x50, 0x4b, 0x05, 0x06]))) findings.push('truncated');
  } else if (type === 'gzip') {
    if (buf.length < 18 || buf[2] !== 8) findings.push('malformed-structure');
  } else if (type === 'mp4') {
    const boxSize = buf.readUInt32BE(0);
    if (boxSize < 8 || boxSize > buf.length) findings.push('malformed-structure');
  } else if (type === 'elf') {
    if (buf.length < 52 || ![1, 2].includes(buf[4]) || ![1, 2].includes(buf[5]) || buf[6] !== 1) {
      findings.push('malformed-structure');
    }
  } else if (type === 'pe') {
    if (buf.length < 64) findings.push('truncated');
    else {
      const peOffset = buf.readUInt32LE(0x3c);
      if (peOffset + 4 > buf.length ||
          buf.subarray(peOffset, peOffset + 4).toString('latin1') !== 'PE\0\0') {
        findings.push('malformed-structure');
      }
    }
  }
  if (type === 'isobmff-unknown-brand') findings.push('unknown-ftyp-brand');
  if (['mp4', 'avif', 'heic', 'mov'].includes(type)) {
    const boxSize = buf.readUInt32BE(0);
    if (boxSize < 8 || boxSize > buf.length) findings.push('malformed-structure');
  } else if (type === 'bmp') {
    if (buf.length < 26 || buf.readUInt32LE(2) > buf.length) findings.push('truncated');
  } else if (type === 'tiff' && buf.length < 8) findings.push('truncated');
  else if (type === 'ico' && (buf.length < 6 || buf.readUInt16LE(4) < 1)) findings.push('malformed-structure');
  else if (['wav', 'avi'].includes(type) && (buf.length < 20 || buf.readUInt32LE(4) + 8 > buf.length)) {
    findings.push('malformed-structure');
  } else if (type === 'wasm' && (buf.length < 8 || buf.readUInt32LE(4) !== 1)) {
    findings.push('malformed-structure');
  } else if (type === 'tar' && buf.length % 512 !== 0) findings.push('malformed-structure');
  else if (['rar', '7z', 'xz', 'zstd', 'ogg', 'flac', 'webm', 'matroska'].includes(type) && buf.length < 16) {
    findings.push('truncated');
  } else if ((type === 'qoi' && buf.length < 22) || (type === 'jpegxl' && buf.length < 12) ||
      (type === 'psd' && buf.length < 26) || (type === 'midi' && buf.length < 14) ||
      (type === 'sqlite' && buf.length < 100) || (type === 'cab' && buf.length < 36) ||
      (type === 'pcap' && buf.length < 24) || (type === 'pcapng' && buf.length < 28) ||
      (['woff', 'woff2'].includes(type) && buf.length < 44) ||
      (['ttf', 'otf'].includes(type) && buf.length < 12)) {
    findings.push('truncated');
  } else if (type === 'aiff' && buf.readUInt32BE(4) + 8 > buf.length) {
    findings.push('malformed-structure');
  } else if (type === 'parquet' &&
      (buf.length < 12 || buf.subarray(buf.length - 4).toString('latin1') !== 'PAR1')) {
    findings.push('truncated');
  } else if (['woff', 'woff2'].includes(type) && buf.readUInt32BE(8) > buf.length) {
    findings.push('malformed-structure');
  }
  return findings;
}


// Trailing/appended payload after a container's logical end.
function trailingFindings(buf, type) {
  if (type === 'png') {
    const idx = buf.lastIndexOf(Buffer.from('IEND'));
    if (idx >= 0 && idx + 8 < buf.length) return ['trailing-data'];
  } else if (type === 'pdf') {
    const idx = buf.lastIndexOf(Buffer.from('%%EOF'));
    if (idx >= 0 && buf.subarray(idx + 5).some(b => ![9, 10, 13, 32].includes(b))) {
      return ['trailing-data'];
    }
  } else if (type === 'zip') {
    const eocd = findZipEocd(buf);
    if (eocd && eocd.end < buf.length) return ['trailing-data'];
  } else if (['webp', 'wav', 'avi'].includes(type) && buf.length >= 8) {
    if (buf.readUInt32LE(4) + 8 < buf.length) return ['trailing-data'];
  } else if (type === 'bmp' && buf.length >= 6) {
    if (buf.readUInt32LE(2) < buf.length) return ['trailing-data'];
  }
  return [];
}
function findZipEocd(buf) {
  const start = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= start; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50 && i + 22 + buf.readUInt16LE(i + 20) <= buf.length) {
      return { offset: i, end: i + 22 + buf.readUInt16LE(i + 20),
        entries: buf.readUInt16LE(i + 10), cdSize: buf.readUInt32LE(i + 12),
        cdOffset: buf.readUInt32LE(i + 16) };
    }
  }
  return null;
}
const ARCHIVE_EXEC_EXT = new Set(['exe', 'dll', 'scr', 'com', 'msi', 'elf', 'sh',
  'bash', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'mjs', 'jar', 'wasm', 'dex', 'class', 'php']);
function archiveEntryFindings(names) {
  const findings = [];
  for (const name of names) {
    const clean = name.replace(/\\/g, '/');
    if (clean.startsWith('/') || /^[a-z]:\//i.test(clean) ||
        clean.split('/').includes('..')) findings.push('archive-path-traversal');
    const ext = clean.includes('.') ? clean.split('.').at(-1).toLowerCase() : '';
    if (ARCHIVE_EXEC_EXT.has(ext)) findings.push('archive-executable-entry');
  }
  return findings;
}
// Bounded archive member scan: ZIP central directory, tar headers,
// gzip inner type (only when bounded decompression succeeds).
function archiveFindings(buf, type) {
  const names = [];
  if (type === 'zip') {
    const eocd = findZipEocd(buf);
    if (!eocd) return [];
    let off = eocd.cdOffset;
    for (let n = 0; n < Math.min(eocd.entries, 10_000); n++) {
      if (off + 46 > buf.length || buf.readUInt32LE(off) !== 0x02014b50) {
        return ['malformed-structure'];
      }
      const nameLen = buf.readUInt16LE(off + 28);
      const extraLen = buf.readUInt16LE(off + 30);
      const commentLen = buf.readUInt16LE(off + 32);
      if (nameLen > 1024 || off + 46 + nameLen > buf.length) return ['malformed-structure'];
      names.push(buf.subarray(off + 46, off + 46 + nameLen).toString('utf8'));
      off += 46 + nameLen + extraLen + commentLen;
    }
  } else if (type === 'tar') {
    let off = 0;
    for (let n = 0; n < 10_000 && off + 512 <= buf.length; n++) {
      const block = buf.subarray(off, off + 512);
      if (block.every(b => b === 0)) break;
      const name = block.subarray(0, 100).toString('utf8').split('\0')[0];
      const prefix = block.subarray(345, 500).toString('utf8').split('\0')[0];
      names.push(prefix ? `${prefix}/${name}` : name);
      const size = parseInt(block.subarray(124, 136).toString('latin1').trim(), 8);
      if (!Number.isSafeInteger(size) || size < 0) return ['malformed-structure'];
      off += 512 + Math.ceil(size / 512) * 512;
    }
  } else if (type === 'gzip') {
    try {
      const inner = gunzipSync(buf, { maxOutputLength: 4 * 1024 * 1024 });
      const innerType = detectType(inner);
      if (EXECUTABLE_TYPES.has(innerType) || innerType === 'html') {
        return ['archive-executable-entry'];
      }
    } catch { /* not inspectable inside; declared residual */ }
    return [];
  } else return [];
  return archiveEntryFindings(names);
}
// Container interior scan (opt-in, docs/DIRECTORY_DUAL_ACK_INTERIOR_CYCLES.md
// cycle 3): entry *content* inspection for zip/tar/gzip, CAB file-table
// names, embedded signatures in SQLite/Parquet. Bounded everywhere:
// per-entry and total inflated caps, entry-count cap, one nesting level.
// Anything that cannot be inspected under the caps quarantines as
// container-entry-uninspectable instead of being silently admitted.
const INTERIOR_ENTRY_CAP = 4 * 1024 * 1024;
const INTERIOR_TOTAL_CAP = 16 * 1024 * 1024;
const INTERIOR_ENTRY_COUNT_CAP = 1000;
function entryContentFindings(content, depth, budget) {
  const type = detectType(content);
  if (EXECUTABLE_TYPES.has(type) || type === 'html' ||
      activeContentFindings(content, type).length > 0) {
    return ['container-executable-entry'];
  }
  if (['zip', 'tar', 'gzip'].includes(type) && depth < 1) {
    return containerInteriorFindings(content, type, depth + 1, budget);
  }
  return [];
}
function zipInteriorFindings(buf, depth, budget) {
  const eocd = findZipEocd(buf);
  if (!eocd) return []; // structural findings already cover truncation
  const findings = [];
  if (eocd.entries > INTERIOR_ENTRY_COUNT_CAP) {
    findings.push('container-entry-uninspectable');
  }
  let off = eocd.cdOffset;
  for (let n = 0; n < Math.min(eocd.entries, 10_000); n++) {
    if (off + 46 > buf.length || buf.readUInt32LE(off) !== 0x02014b50) {
      return ['malformed-structure'];
    }
    const flags = buf.readUInt16LE(off + 8);
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const uncompSize = buf.readUInt32LE(off + 24);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOffset = buf.readUInt32LE(off + 42);
    if (nameLen > 1024 || off + 46 + nameLen + extraLen + commentLen > buf.length) {
      return ['malformed-structure'];
    }
    const name = buf.subarray(off + 46, off + 46 + nameLen).toString('utf8');
    findings.push(...archiveEntryFindings([name]));
    off += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/') || n >= INTERIOR_ENTRY_COUNT_CAP) continue;
    if ((flags & 1) !== 0 || ![0, 8].includes(method) ||
        uncompSize > INTERIOR_ENTRY_CAP || compSize > buf.length) {
      findings.push('container-entry-uninspectable');
      continue;
    }
    if (localOffset + 30 > buf.length ||
        buf.readUInt32LE(localOffset) !== 0x04034b50) {
      findings.push('malformed-structure');
      continue;
    }
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const localName = buf.subarray(localOffset + 30,
      localOffset + 30 + localNameLen).toString('utf8');
    if (localName !== name || dataStart + compSize > buf.length) {
      findings.push('malformed-structure');
      continue;
    }
    let content;
    if (method === 0) {
      if (compSize !== uncompSize) { findings.push('malformed-structure'); continue; }
      content = buf.subarray(dataStart, dataStart + compSize);
    } else {
      try {
        content = inflateRawSync(buf.subarray(dataStart, dataStart + compSize),
          { maxOutputLength: INTERIOR_ENTRY_CAP + 1 });
      } catch { findings.push('container-entry-uninspectable'); continue; }
      if (content.length !== uncompSize || content.length > INTERIOR_ENTRY_CAP) {
        findings.push('container-entry-uninspectable');
        continue;
      }
    }
    budget.inflated += content.length;
    if (budget.inflated > INTERIOR_TOTAL_CAP) {
      findings.push('container-entry-uninspectable');
      break;
    }
    findings.push(...entryContentFindings(content, depth, budget));
  }
  return findings;
}
function tarInteriorFindings(buf, depth, budget) {
  const findings = [];
  let off = 0;
  for (let n = 0; n < 10_000 && off + 512 <= buf.length; n++) {
    const block = buf.subarray(off, off + 512);
    if (block.every(b => b === 0)) break;
    const name = block.subarray(0, 100).toString('utf8').split('\0')[0];
    const prefix = block.subarray(345, 500).toString('utf8').split('\0')[0];
    findings.push(...archiveEntryFindings([prefix ? `${prefix}/${name}` : name]));
    const size = parseInt(block.subarray(124, 136).toString('latin1').trim(), 8);
    if (!Number.isSafeInteger(size) || size < 0 ||
        off + 512 + Math.ceil(size / 512) * 512 > buf.length) {
      return ['malformed-structure'];
    }
    if (n >= INTERIOR_ENTRY_COUNT_CAP || size > INTERIOR_ENTRY_CAP) {
      findings.push('container-entry-uninspectable');
    } else if (size > 0 && !name.endsWith('/')) {
      budget.inflated += size;
      if (budget.inflated > INTERIOR_TOTAL_CAP) {
        findings.push('container-entry-uninspectable');
        break;
      }
      findings.push(...entryContentFindings(
        buf.subarray(off + 512, off + 512 + size), depth, budget));
    }
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return findings;
}
function cabInteriorFindings(buf) {
  // CFFILE table only: entry names scanned, content (MSZIP/LZX) not
  // decompressed — declared residual.
  if (buf.length < 36) return ['malformed-structure'];
  const coffFiles = buf.readUInt32LE(16);
  const cFiles = buf.readUInt16LE(28);
  if (cFiles > 10_000 || coffFiles > buf.length) return ['malformed-structure'];
  const findings = [];
  let off = coffFiles;
  for (let n = 0; n < cFiles; n++) {
    if (off + 16 > buf.length) return ['malformed-structure'];
    const nameStart = off + 16;
    const nameEnd = buf.indexOf(0, nameStart);
    if (nameEnd < 0 || nameEnd - nameStart > 1024) return ['malformed-structure'];
    const name = buf.subarray(nameStart, nameEnd).toString('utf8');
    findings.push(...archiveEntryFindings([name]));
    off = nameEnd + 1;
  }
  return findings;
}
const EMBEDDED_SIGNATURES = [
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]),               // ELF
  Buffer.from([0x4d, 0x5a, 0x90, 0x00]),               // PE stub
  Buffer.from([0x50, 0x4b, 0x03, 0x04]),               // ZIP local header
  Buffer.from('#!/'),                                   // shebang
  Buffer.from([0x00, 0x61, 0x73, 0x6d]),               // WASM
  Buffer.from('dex\n'),                                // DEX
  Buffer.from('<html'), Buffer.from('<script'), Buffer.from('<?php'),
];
function containerInteriorFindings(buf, type, depth = 0, budget = { inflated: 0 }) {
  if (type === 'zip') return zipInteriorFindings(buf, depth, budget);
  if (type === 'tar') return tarInteriorFindings(buf, depth, budget);
  if (type === 'gzip') {
    let inner;
    try { inner = gunzipSync(buf, { maxOutputLength: INTERIOR_TOTAL_CAP }); }
    catch { return []; } // uninspectable gzip interior: as today, declared
    const innerType = detectType(inner);
    if (['zip', 'tar'].includes(innerType)) {
      return containerInteriorFindings(inner, innerType, depth + 1, budget);
    }
    return [];
  }
  if (type === 'cab') return cabInteriorFindings(buf);
  if (type === 'sqlite' || type === 'parquet') {
    const body = type === 'sqlite'
      ? buf.subarray(100)
      : buf.subarray(4, Math.max(4, buf.length - 8));
    const lower = Buffer.from(body.toString('latin1').toLowerCase(), 'latin1');
    // PE: MZ header whose e_lfanew points at a PE signature (the stub
    // bytes after MZ vary, so MZ alone would false-positive on text).
    let embeddedPe = false;
    for (let at = body.indexOf('MZ'); at >= 0 && !embeddedPe;
         at = body.indexOf('MZ', at + 1)) {
      if (at + 0x40 <= body.length) {
        const peOffset = body.readUInt32LE(at + 0x3c);
        embeddedPe = peOffset > 0 && at + peOffset + 4 <= body.length &&
          body.subarray(at + peOffset, at + peOffset + 4).toString('latin1') === 'PE\0\0';
      }
    }
    return embeddedPe ||
        EMBEDDED_SIGNATURES.some(sig => body.includes(sig) || lower.includes(sig))
      ? ['embedded-executable-signature'] : [];
  }
  return [];
}
// Scriptable markup: HTML always; SVG only with active constructs.
function activeContentFindings(buf, type) {
  if (type === 'html') return ['active-content'];
  if (type !== 'svg') return [];
  const text = buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024))
    .toString('latin1').toLowerCase();
  return /<script|[\s/]on[a-z]+\s*=|javascript\s*:|<foreignobject|<iframe/.test(text)
    ? ['active-content'] : [];
}
const FILENAME_EXEC_EXT = new Set([...ARCHIVE_EXEC_EXT, 'py', 'rb', 'pl']);
function filenameFindings(fileName) {
  if (typeof fileName !== 'string' || !fileName) return [];
  const findings = [];
  // Bidi controls (extension spoofing), NUL/control chars, trailing
  // dot/space (Windows stripping), NTFS ADS colon in the basename.
  if (/[\u202a-\u202e\u2066-\u2069\u0000-\u001f]/.test(fileName) ||
      /[. ]$/.test(fileName) || fileName.split(/[\\/]/).at(-1).includes(':')) {
    findings.push('filename-spoof');
  }
  const parts = fileName.split(/[\\/]/).at(-1).toLowerCase().split('.');
  if (parts.length >= 3) {
    const inner = parts.at(-2); const outer = parts.at(-1);
    const legitCombo = inner === 'tar' && ['gz', 'xz', 'zst', 'bz2'].includes(outer);
    if (!legitCombo && (FILENAME_EXEC_EXT.has(inner) || FILENAME_EXEC_EXT.has(outer))) {
      findings.push('filename-spoof');
    }
  }
  return findings;
}

// Embedded second-format signatures inside image/PDF containers
// (polyglot / appended payload). Offset > header so the primary magic
// itself never counts.
function polyglotFindings(buf, type) {
  if (!['png', 'jpeg', 'gif', 'webp', 'pdf'].includes(type)) return [];
  const signatures = [
    Buffer.from([0x7f, 0x45, 0x4c, 0x46]),               // ELF
    Buffer.from([0x50, 0x4b, 0x03, 0x04]),               // ZIP local header
    Buffer.from([0x4d, 0x5a, 0x90, 0x00]),               // PE (MZ + typical stub)
    Buffer.from('#!/'),                                   // shebang
  ];
  const body = buf.subarray(8);
  return signatures.some(sig => body.includes(sig)) ? ['polyglot-suspect'] : [];
}

export function inspectContent(content, options = {}) {
  exactSubset(options, ['fileName', 'declaredMimeType', 'maxBytes', 'containerInteriorScan'], 'content inspection');
  const { fileName, declaredMimeType, maxBytes = 256 * 1024 * 1024,
    containerInteriorScan = false } = options;
  if (typeof containerInteriorScan !== 'boolean') {
    throw new TypeError('containerInteriorScan must be a boolean');
  }
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
  const findings = [];
  if (buf.length === 0) findings.push('empty');
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || buf.length > maxBytes) {
    findings.push('oversize');
  }
  const detectedType = buf.length ? detectType(buf) : 'unknown';
  if (buf.length) findings.push(...structuralFindings(buf, detectedType));
  findings.push(...polyglotFindings(buf, detectedType));
  if (buf.length) {
    findings.push(...trailingFindings(buf, detectedType));
    findings.push(...archiveFindings(buf, detectedType));
    findings.push(...activeContentFindings(buf, detectedType));
    if (containerInteriorScan) {
      findings.push(...containerInteriorFindings(buf, detectedType));
    }
  }
  findings.push(...filenameFindings(fileName));
  const ext = typeof fileName === 'string' && fileName.includes('.')
    ? fileName.split('.').at(-1).toLowerCase() : null;
  const extensionType = ext ? (EXT_TYPE[ext] ?? null) : null;
  const mimeType = typeof declaredMimeType === 'string'
    ? (MIME_TYPE[declaredMimeType.toLowerCase().split(';')[0].trim()] ?? null) : null;
  const claimedType = extensionType ?? mimeType;
  const executable = EXECUTABLE_TYPES.has(detectedType);
  if (!executable && claimedType === 'script' && detectedType === 'text') {
    findings.push('executable-content');
  } else if (executable && claimedType && !EXECUTABLE_TYPES.has(claimedType)) {
    findings.push('executable-disguised');
  } else if (executable) {
    findings.push('executable-content');
  }
  if (claimedType && claimedType !== 'unknown' && detectedType !== claimedType &&
      !findings.includes('executable-disguised') &&
      !findings.includes('executable-content')) {
    findings.push('type-mismatch');
  }
  if (extensionType && mimeType && extensionType !== mimeType &&
      extensionType !== 'unknown' && mimeType !== 'unknown') {
    findings.push('declared-mime-mismatch');
  }
  return Object.freeze({
    detectedType, extensionType, mimeType, executable,
    bytes: buf.length, findings: Object.freeze([...new Set(findings)]),
  });
}

// ---------- policy-engine (fail-closed admission) ----------
// Operator type policy (opt-in, narrowing only): allow/deny lists of
// detected types can only quarantine more, never admit past findings,
// blocklist or revocation. Unknown type names throw (fail-closed
// config), so a typo cannot silently widen or no-op the policy.
const KNOWN_TYPES = new Set([...Object.values(EXT_TYPE), ...Object.values(MIME_TYPE),
  'mach-o', 'isobmff-unknown-brand', 'unknown', 'matroska', 'avi']);
function validateTypePolicy(allowedTypes, deniedTypes) {
  for (const [label, list] of [['allowedTypes', allowedTypes], ['deniedTypes', deniedTypes]]) {
    if (list === undefined) continue;
    if (!Array.isArray(list) || list.length > KNOWN_TYPES.size ||
        list.some(type => typeof type !== 'string' || !KNOWN_TYPES.has(type)) ||
        new Set(list).size !== list.length) {
      throw new TypeError(`${label} must be an array of distinct known detected-type names`);
    }
  }
  if (allowedTypes !== undefined && allowedTypes.length === 0) {
    throw new TypeError('allowedTypes must not be empty');
  }
  if (allowedTypes && deniedTypes &&
      allowedTypes.some(type => deniedTypes.includes(type))) {
    throw new TypeError('allowedTypes and deniedTypes must not overlap');
  }
  return { allowedTypes: allowedTypes && Object.freeze([...allowedTypes]),
    deniedTypes: deniedTypes && Object.freeze([...deniedTypes]) };
}
export function evaluateSafetyPolicy(inspection, options = {}) {
  exactSubset(options, ['blocklistHit', 'revokedHit', 'allowedTypes', 'deniedTypes'],
    'safety policy');
  const { blocklistHit = false, revokedHit = false } = options;
  const { allowedTypes, deniedTypes } =
    validateTypePolicy(options.allowedTypes, options.deniedTypes);
  const reasons = [...(inspection?.findings ?? ['inspector-error'])];
  if (blocklistHit) reasons.push('blocklisted-hash');
  if (revokedHit) reasons.push('revoked-content');
  if (inspection?.detectedType) {
    if (deniedTypes?.includes(inspection.detectedType)) {
      reasons.push('type-denied-by-policy');
    } else if (allowedTypes && !allowedTypes.includes(inspection.detectedType)) {
      reasons.push('type-not-allowed-by-policy');
    }
  }
  let decision;
  if (!inspection || blocklistHit || revokedHit ||
      reasons.includes('empty') || reasons.includes('oversize')) {
    decision = 'reject';
  } else if (reasons.length > 0) {
    decision = 'quarantine';
  } else {
    decision = 'admit';
  }
  return Object.freeze({ decision, reasons: Object.freeze([...new Set(reasons)]) });
}

// ---------- local hash blocklist (injectable, never transmitted) ----------
export class LocalHashBlocklist {
  #hashes = new Set();
  #hashMemo = new BufferIdentityMemo();
  #listeners = new Set();
  #listenerErrors = 0;
  constructor(hashes = []) {
    if (!Array.isArray(hashes) || hashes.length > 1_000_000) {
      throw new TypeError('blocklist must be an array of at most 1000000 SHA-256 digests');
    }
    for (const h of hashes) this.add(h);
  }
  add(hash) {
    if (typeof hash !== 'string' || !SHA256_RE.test(hash)) {
      throw new TypeError('blocklist entry must be a lowercase SHA-256 hex digest');
    }
    const fresh = !this.#hashes.has(hash);
    this.#hashes.add(hash);
    if (fresh) this.#notify(hash);
  }
  /**
   * Opt-in change listener (optimization cycle 17): notified with
   * the hash only when a NEW entry is added (duplicate add and
   * remove never notify). A throwing listener blocks neither the
   * add nor other listeners; failures counted in listenerErrors.
   * No listeners (default) = previous behavior exactly.
   */
  addChangeListener(listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('blocklist listener must be a function');
    }
    this.#listeners.add(listener);
    return () => { this.#listeners.delete(listener); };
  }
  get listenerErrors() { return this.#listenerErrors; }
  #notify(hash) {
    for (const listener of [...this.#listeners]) {
      try { listener(hash); }
      catch { this.#listenerErrors++; }
    }
  }
  remove(hash) { return this.#hashes.delete(hash); }
  hasHash(hash) { return this.#hashes.has(hash); }
  /** Computes the digest locally; content and hash never leave this process. */
  has(content) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    // Identity memo only skips re-hashing byte-identical content;
    // the live set is still consulted on every call, so add/remove
    // take effect immediately.
    let hash = this.#hashMemo.get(buf);
    if (hash === undefined) { hash = sha256(buf); this.#hashMemo.set(buf, hash); }
    return this.#hashes.has(hash);
  }
  get size() { return this.#hashes.size; }
}

// ---------- quarantine-manager (isolated, no egress) ----------
export class QuarantineManager {
  #items = new Map(); // id -> {buffer, reasons, detectedType, bytes, quarantinedAt, expiresAt}
  constructor(options = {}) {
    exactSubset(options, ['ttlMs', 'maxItems', 'maxBytes', 'now'], 'quarantine manager');
    const { ttlMs = 7 * 24 * 60 * 60 * 1000, maxItems = 1000,
      maxBytes = 64 * 1024 * 1024, now = () => Date.now() } = options;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new RangeError('ttlMs must be a positive safe integer');
    if (!Number.isSafeInteger(maxItems) || maxItems < 1) throw new RangeError('maxItems must be a positive safe integer');
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new RangeError('maxBytes must be a positive safe integer');
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    this.ttlMs = ttlMs; this.maxItems = maxItems; this.maxBytes = maxBytes; this.now = now;
  }
  #totalBytes() {
    let total = 0;
    for (const item of this.#items.values()) total += item.bytes;
    return total;
  }
  /** Hold content in isolation. Returns metadata only — never content. */
  quarantine(content, { reasons = [], detectedType = 'unknown' } = {}) {
    this.sweepExpired();
    const buf = Buffer.from(Buffer.isBuffer(content) ? content : Buffer.from(content ?? []));
    if (this.#items.size >= this.maxItems || this.#totalBytes() + buf.length > this.maxBytes) {
      buf.fill(0);
      throw Object.assign(new Error('quarantine-capacity-exceeded'),
        { code: 'ZION_QUARANTINE_FULL' });
    }
    const id = randomBytes(16).toString('hex');
    const at = this.now();
    this.#items.set(id, { buffer: buf, reasons: [...reasons], detectedType,
      bytes: buf.length, quarantinedAt: at, expiresAt: at + this.ttlMs });
    return Object.freeze({ quarantineId: id, expiresAt: at + this.ttlMs });
  }
  /** Metadata listing only: no content, no hash, no filename. */
  list() {
    this.sweepExpired();
    return Object.freeze([...this.#items.entries()].map(([id, item]) => Object.freeze({
      quarantineId: id, reasons: Object.freeze([...item.reasons]),
      detectedType: item.detectedType, bytes: item.bytes, expiresAt: item.expiresAt,
    })));
  }
  has(id) { this.sweepExpired(); return this.#items.has(id); }
  get size() { this.sweepExpired(); return this.#items.size; }
  /** Secure elimination: zero the buffer, then drop the entry. */
  dispose(id) {
    const item = this.#items.get(id);
    if (!item) return false;
    item.buffer.fill(0);
    this.#items.delete(id);
    return true;
  }
  sweepExpired(now = this.now()) {
    let removed = 0;
    for (const [id, item] of this.#items) {
      if (item.expiresAt <= now) { item.buffer.fill(0); this.#items.delete(id); removed++; }
    }
    return removed;
  }
  // Deliberately NO get/download/catalog/replicate/release API:
  // quarantined content has no egress path in this layer.
}


// ---------- durable encrypted quarantine (experimental, opt-in) ----------
// Drop-in sync replacement for QuarantineManager backed by one local
// file: AES-256-GCM per item, operator key never persisted, metadata
// listing only, no content egress. Load verifies every GCM tag and
// fails closed (coded) on tamper/wrong key, serving nothing.
const storeError = message => Object.assign(new Error(message),
  { code: 'ZION_QUARANTINE_STORE_INVALID' });
export class EncryptedQuarantineStore {
  #items = new Map(); // id -> stored record (ciphertext only)
  #key;
  constructor(options = {}) {
    exactSubset(options, ['filePath', 'encryptionKey', 'ttlMs', 'maxItems',
      'maxBytes', 'maxFileBytes', 'now'], 'encrypted quarantine store');
    const { filePath, encryptionKey, ttlMs = 7 * 24 * 60 * 60 * 1000,
      maxItems = 1000, maxBytes = 64 * 1024 * 1024,
      maxFileBytes = 128 * 1024 * 1024, now = () => Date.now() } = options;
    if (typeof filePath !== 'string' || !filePath) throw new TypeError('filePath is required');
    if (Buffer.isBuffer(encryptionKey) && encryptionKey.length === 32) {
      this.#key = Buffer.from(encryptionKey);
    } else if (typeof encryptionKey === 'string' && SHA256_RE.test(encryptionKey)) {
      this.#key = Buffer.from(encryptionKey, 'hex');
    } else throw new TypeError('encryptionKey must be a 32-byte Buffer or 64-char hex');
    for (const [label, v] of [['ttlMs', ttlMs], ['maxItems', maxItems],
      ['maxBytes', maxBytes], ['maxFileBytes', maxFileBytes]]) {
      if (!Number.isSafeInteger(v) || v < 1) throw new RangeError(`${label} must be a positive safe integer`);
    }
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    this.filePath = resolve(filePath);
    this.ttlMs = ttlMs; this.maxItems = maxItems; this.maxBytes = maxBytes;
    this.maxFileBytes = maxFileBytes; this.now = now;
    mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
    this.#load();
  }
  #aad(record) {
    return Buffer.from(['zion-encrypted-quarantine-v1', record.quarantineId,
      record.expiresAt, record.detectedType, record.reasons.join(',')].join('|'));
  }
  #decrypt(record) {
    const decipher = createDecipheriv('aes-256-gcm', this.#key,
      Buffer.from(record.nonce, 'base64'));
    decipher.setAAD(this.#aad(record));
    decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(record.ciphertext, 'base64')),
      decipher.final()]);
  }
  #load() {
    if (!existsSync(this.filePath)) return;
    if (statSync(this.filePath).size > this.maxFileBytes) throw storeError('quarantine store too large');
    let parsed;
    try { parsed = JSON.parse(readFileSync(this.filePath, 'utf8')); }
    catch { throw storeError('quarantine store unreadable'); }
    const fields = ['quarantineId', 'reasons', 'detectedType', 'bytes',
      'quarantinedAt', 'expiresAt', 'nonce', 'ciphertext', 'tag'];
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
        Reflect.ownKeys(parsed).length !== 2 || parsed.schema !== 1 ||
        !Array.isArray(parsed.items) || parsed.items.length > this.maxItems) {
      throw storeError('invalid quarantine store schema');
    }
    let droppedExpired = 0;
    for (const record of parsed.items) {
      if (!record || typeof record !== 'object' || Array.isArray(record) ||
          Reflect.ownKeys(record).length !== fields.length ||
          Reflect.ownKeys(record).some(k => !fields.includes(k)) ||
          !/^[a-f0-9]{32}$/.test(record.quarantineId ?? '') ||
          !Array.isArray(record.reasons) || record.reasons.some(r => typeof r !== 'string') ||
          typeof record.detectedType !== 'string' ||
          !Number.isSafeInteger(record.bytes) || record.bytes < 0 ||
          !Number.isSafeInteger(record.quarantinedAt) ||
          !Number.isSafeInteger(record.expiresAt) ||
          this.#items.has(record.quarantineId)) {
        throw storeError('invalid quarantine record');
      }
      let plain;
      try { plain = this.#decrypt(record); }
      catch { throw storeError('quarantine record authentication failed'); }
      const ok = plain.length === record.bytes;
      plain.fill(0); // verify-only: plaintext never retained or served
      if (!ok) throw storeError('quarantine record size mismatch');
      if (record.expiresAt <= this.now()) { droppedExpired++; continue; }
      this.#items.set(record.quarantineId, Object.freeze({
        ...record, reasons: Object.freeze([...record.reasons]) }));
    }
    if (droppedExpired) this.#persist();
  }
  #persist() {
    const serialized = JSON.stringify({ schema: 1, items: [...this.#items.values()] });
    if (Buffer.byteLength(serialized) > this.maxFileBytes) {
      throw Object.assign(new Error('quarantine-store-capacity-exceeded'),
        { code: 'ZION_QUARANTINE_FULL' });
    }
    const temp = `${this.filePath}.${randomBytes(8).toString('hex')}.tmp`;
    try {
      writeFileSync(temp, serialized, { mode: 0o600, flag: 'wx' });
      const fd = openSync(temp, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(temp, this.filePath);
      chmodSync(this.filePath, 0o600);
    } catch (error) {
      try { unlinkSync(temp); } catch { /* already gone */ }
      throw error;
    }
  }
  #totalBytes() {
    let total = 0;
    for (const item of this.#items.values()) total += item.bytes;
    return total;
  }
  quarantine(content, { reasons = [], detectedType = 'unknown' } = {}) {
    this.sweepExpired();
    const buf = Buffer.from(Buffer.isBuffer(content) ? content : Buffer.from(content ?? []));
    if (this.#items.size >= this.maxItems || this.#totalBytes() + buf.length > this.maxBytes) {
      buf.fill(0);
      throw Object.assign(new Error('quarantine-capacity-exceeded'),
        { code: 'ZION_QUARANTINE_FULL' });
    }
    const at = this.now();
    const record = { quarantineId: randomBytes(16).toString('hex'),
      reasons: [...reasons].map(String), detectedType: String(detectedType),
      bytes: buf.length, quarantinedAt: at, expiresAt: at + this.ttlMs,
      nonce: randomBytes(12).toString('base64'), ciphertext: '', tag: '' };
    const cipher = createCipheriv('aes-256-gcm', this.#key,
      Buffer.from(record.nonce, 'base64'));
    cipher.setAAD(this.#aad(record));
    record.ciphertext = Buffer.concat([cipher.update(buf), cipher.final()]).toString('base64');
    record.tag = cipher.getAuthTag().toString('base64');
    buf.fill(0);
    this.#items.set(record.quarantineId, Object.freeze({
      ...record, reasons: Object.freeze(record.reasons) }));
    try { this.#persist(); }
    catch (error) { this.#items.delete(record.quarantineId); throw error; }
    return Object.freeze({ quarantineId: record.quarantineId, expiresAt: record.expiresAt });
  }
  list() {
    this.sweepExpired();
    return Object.freeze([...this.#items.values()].map(item => Object.freeze({
      quarantineId: item.quarantineId, reasons: item.reasons,
      detectedType: item.detectedType, bytes: item.bytes, expiresAt: item.expiresAt,
    })));
  }
  has(id) { this.sweepExpired(); return this.#items.has(id); }
  get size() { this.sweepExpired(); return this.#items.size; }
  dispose(id) {
    const item = this.#items.get(id);
    if (!item) return false;
    this.#items.delete(id);
    try { this.#persist(); }
    catch (error) { this.#items.set(id, item); throw error; }
    return true;
  }
  sweepExpired(now = this.now()) {
    const expired = [...this.#items.values()].filter(i => i.expiresAt <= now);
    if (!expired.length) return 0;
    for (const item of expired) this.#items.delete(item.quarantineId);
    try { this.#persist(); }
    catch (error) {
      for (const item of expired) this.#items.set(item.quarantineId, item);
      throw error;
    }
    return expired.length;
  }
  // Deliberately NO get/download/catalog/replicate/release/read API.
}

// ---------- safety-audit (minimal, no content/hash/filename) ----------
export class SafetyAuditLog {
  #entries = [];
  constructor(options = {}) {
    exactSubset(options, ['maxEntries', 'now'], 'safety audit log');
    const { maxEntries = 10_000, now = () => Date.now() } = options;
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw new RangeError('maxEntries must be a positive safe integer');
    this.maxEntries = maxEntries; this.now = now;
  }
  record({ event, decision, reasons = [], detectedType = 'unknown', bytes = 0 }) {
    const entry = Object.freeze({
      at: this.now(), event: String(event), decision: String(decision),
      reasons: Object.freeze([...reasons].map(String)),
      detectedType: String(detectedType),
      bytes: Number.isSafeInteger(bytes) ? bytes : 0,
    });
    this.#entries.push(entry);
    while (this.#entries.length > this.maxEntries) this.#entries.shift();
    return entry;
  }
  entries() { return Object.freeze([...this.#entries]); }
  get size() { return this.#entries.length; }
}

// ---------- distributed content revocation (signed, local scope) ----------
const REVOCATION_FIELDS = ['schemaVersion', 'protocol', 'cid', 'contentSha256', 'scope',
  'reasonCode', 'issuedAt', 'expiresAt', 'nonce', 'revokerPublicKeyPem', 'signature'];
const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object'
    ? `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`
    : JSON.stringify(value);
function ed25519PublicKey(pem) {
  if (typeof pem !== 'string' || pem.length > 512) return null;
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch { return null; }
}
const keyFingerprint = pem => sha256(ed25519PublicKey(pem).export({ type: 'spki', format: 'der' }));

export function createContentRevocation(args = {}) {
  exactSubset(args, ['cid', 'contentSha256', 'reasonCode', 'issuedAt', 'expiresAt',
    'nonce', 'revokerPublicKeyPem', 'privateKeyPem'], 'content revocation creation');
  const { cid, contentSha256, reasonCode = 'policy', issuedAt = Date.now(),
    expiresAt, nonce = randomBytes(16).toString('hex'),
    revokerPublicKeyPem, privateKeyPem } = args;
  if (cid !== undefined && (typeof cid !== 'string' || !SHA256_RE.test(cid))) {
    throw new TypeError('cid must be a SHA-256 hex digest');
  }
  if (contentSha256 !== undefined &&
      (typeof contentSha256 !== 'string' || !SHA256_RE.test(contentSha256))) {
    throw new TypeError('contentSha256 must be a SHA-256 hex digest');
  }
  if (cid === undefined && contentSha256 === undefined) {
    throw new TypeError('revocation must name a cid and/or contentSha256');
  }
  if (typeof reasonCode !== 'string' || !/^[a-z0-9-]{1,64}$/.test(reasonCode)) {
    throw new TypeError('reasonCode must be a short lowercase code');
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 ||
      !Number.isSafeInteger(expiresAt) || expiresAt <= issuedAt) {
    throw new TypeError('invalid revocation timestamps');
  }
  if (typeof nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(nonce)) {
    throw new TypeError('nonce must be 32-128 hex chars');
  }
  const publicKey = ed25519PublicKey(revokerPublicKeyPem);
  if (!publicKey) throw new TypeError('revokerPublicKeyPem must be an Ed25519 PEM public key');
  let privateKey;
  try { privateKey = createPrivateKey(privateKeyPem); } catch { throw new TypeError('privateKeyPem is invalid'); }
  if (privateKey.asymmetricKeyType !== 'ed25519' ||
      !createPublicKey(privateKey).export({ type: 'spki', format: 'der' })
        .equals(publicKey.export({ type: 'spki', format: 'der' }))) {
    throw new TypeError('privateKeyPem does not match revokerPublicKeyPem');
  }
  const payload = { schemaVersion: 1, protocol: 'zion-content-revocation-v1',
    cid: cid ?? null, contentSha256: contentSha256 ?? null, scope: 'local-node',
    reasonCode, issuedAt, expiresAt, nonce, revokerPublicKeyPem };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64') });
}

/**
 * Local revocation registry. Trust = operator-configured revoker keys
 * (no central authority). Forged/untrusted/expired/replayed/wrong-scope
 * revocations change no state. Unverified reports are counted only.
 */
export class ContentRevocationRegistry {
  #trusted = new Set(); // key fingerprints
  #byCid = new Map();
  #byHash = new Map();
  #seenNonces = new Set();
  #reports = 0;
  #listeners = new Set();
  #listenerErrors = 0;
  constructor(options = {}) {
    exactSubset(options, ['trustedRevokerPublicKeyPems', 'now'], 'revocation registry');
    const { trustedRevokerPublicKeyPems = [], now = () => Date.now() } = options;
    if (!Array.isArray(trustedRevokerPublicKeyPems)) throw new TypeError('trustedRevokerPublicKeyPems must be an array');
    for (const pem of trustedRevokerPublicKeyPems) {
      if (!ed25519PublicKey(pem)) throw new TypeError('trusted revoker key must be Ed25519 PEM');
      this.#trusted.add(keyFingerprint(pem));
    }
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    this.now = now;
  }
  apply(revocation) {
    const fail = reason => Object.freeze({ valid: false, applied: false, reason });
    if (!revocation || typeof revocation !== 'object' || Array.isArray(revocation) ||
        Reflect.ownKeys(revocation).length !== REVOCATION_FIELDS.length ||
        Reflect.ownKeys(revocation).some(k => !REVOCATION_FIELDS.includes(k)) ||
        revocation.schemaVersion !== 1 ||
        revocation.protocol !== 'zion-content-revocation-v1') return fail('invalid-revocation');
    if (revocation.scope !== 'local-node') return fail('scope-not-local');
    if ((revocation.cid !== null && !SHA256_RE.test(revocation.cid ?? '')) ||
        (revocation.contentSha256 !== null && !SHA256_RE.test(revocation.contentSha256 ?? '')) ||
        (revocation.cid === null && revocation.contentSha256 === null)) return fail('invalid-target');
    const now = this.now();
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(revocation.issuedAt) ||
        !Number.isSafeInteger(revocation.expiresAt) ||
        revocation.issuedAt > now + 5 * 60_000 || revocation.expiresAt <= now ||
        revocation.expiresAt <= revocation.issuedAt) return fail('expired-or-time-invalid');
    if (typeof revocation.nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(revocation.nonce)) {
      return fail('invalid-nonce');
    }
    const publicKey = ed25519PublicKey(revocation.revokerPublicKeyPem);
    if (!publicKey) return fail('invalid-revoker-key');
    if (!this.#trusted.has(keyFingerprint(revocation.revokerPublicKeyPem))) {
      return fail('untrusted-revoker');
    }
    const signature = typeof revocation.signature === 'string' && revocation.signature.length <= 128
      ? Buffer.from(revocation.signature, 'base64') : null;
    if (!signature || signature.length !== 64 ||
        signature.toString('base64') !== revocation.signature) return fail('invalid-signature');
    const { signature: _s, ...payload } = revocation;
    let valid = false;
    try { valid = verify(null, Buffer.from(canonical(payload)), publicKey, signature); }
    catch { valid = false; }
    if (!valid) return fail('invalid-signature');
    const nonceKey = `${keyFingerprint(revocation.revokerPublicKeyPem)}:${revocation.nonce}`;
    if (this.#seenNonces.has(nonceKey)) return fail('replayed-nonce');
    this.#seenNonces.add(nonceKey);
    const entry = { reasonCode: revocation.reasonCode, expiresAt: revocation.expiresAt };
    const freshTarget =
      (revocation.cid !== null && !this.#live(this.#byCid, revocation.cid)) ||
      (revocation.contentSha256 !== null &&
        !this.#live(this.#byHash, revocation.contentSha256));
    if (revocation.cid) this.#byCid.set(revocation.cid, entry);
    if (revocation.contentSha256) this.#byHash.set(revocation.contentSha256, entry);
    if (freshTarget) {
      for (const listener of [...this.#listeners]) {
        try {
          listener(Object.freeze({ cid: revocation.cid,
            contentSha256: revocation.contentSha256 }));
        } catch { this.#listenerErrors++; }
      }
    }
    return Object.freeze({ valid: true, applied: true, scope: 'local-node',
      cid: revocation.cid, contentSha256: revocation.contentSha256 });
  }
  /**
   * Opt-in revocation listener (optimization cycle 17): notified
   * once per applied revocation with a NEW live target; replayed,
   * forged, expired or duplicate-target revocations never notify.
   * Throwing listeners are counted, never block the apply.
   */
  addRevocationListener(listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('revocation listener must be a function');
    }
    this.#listeners.add(listener);
    return () => { this.#listeners.delete(listener); };
  }
  get listenerErrors() { return this.#listenerErrors; }
  /** Unverified report (denúncia): counted, never blocks or deletes. */
  reportContent(_report = {}) {
    this.#reports++;
    return Object.freeze({ recorded: true, verified: false, action: 'none' });
  }
  get reportCount() { return this.#reports; }
  #live(map, key) {
    const entry = map.get(key);
    if (!entry) return false;
    if (entry.expiresAt <= this.now()) { map.delete(key); return false; }
    return true;
  }
  isRevokedCid(cid) { return typeof cid === 'string' && this.#live(this.#byCid, cid); }
  /** Hash-keyed lookup for already-registered content sweeps. */
  isRevokedHash(hash) {
    return typeof hash === 'string' && SHA256_RE.test(hash) &&
      this.#live(this.#byHash, hash);
  }
  isRevokedContent(content) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    return this.#live(this.#byHash, sha256(buf));
  }
}


/**
 * Revocation propagation (opt-in both sides): a signed revocation may be
 * forwarded peer-to-peer unchanged -- the signature travels with it, so
 * relaying needs no trust in the relay. Each receiving node applies it
 * ONLY if the revoker key is in its own operator-configured trusted set
 * (scope stays 'local-node': propagation shares evidence, it does not
 * create a central/global authority). Requires PeerTransport
 * allowContentRevocation on both ends. Invalid/forged/untrusted frames
 * are dropped with a result, never thrown, so one bad frame cannot kill
 * an otherwise healthy peer connection.
 */
export function sendContentRevocation(transport, socket, revocation) {
  if (!transport || typeof transport.send !== 'function') {
    throw new TypeError('transport must expose send(socket, payload)');
  }
  transport.send(socket, { type: 'CONTENT_REVOCATION', revocation });
}
export function handleContentRevocationFrame(registry, payload) {
  if (!registry || typeof registry.apply !== 'function') {
    throw new TypeError('registry must be a ContentRevocationRegistry');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
      Reflect.ownKeys(payload).length !== 2 ||
      payload.type !== 'CONTENT_REVOCATION' ||
      !Object.hasOwn(payload, 'revocation')) {
    return Object.freeze({ valid: false, applied: false, reason: 'invalid-frame' });
  }
  return registry.apply(payload.revocation);
}

// ---------- facade ----------
export class ContentSafetyLayer {
  constructor(options = {}) {
    exactSubset(options, ['blocklist', 'quarantine', 'audit', 'revocations', 'maxBytes',
      'allowedTypes', 'deniedTypes', 'containerInteriorScan', 'decisionCache'], 'content safety layer');
    if (options.containerInteriorScan !== undefined &&
        typeof options.containerInteriorScan !== 'boolean') {
      throw new TypeError('containerInteriorScan must be a boolean');
    }
    this.containerInteriorScan = options.containerInteriorScan ?? false;
    const { blocklist = new LocalHashBlocklist(), quarantine = new QuarantineManager(),
      audit = new SafetyAuditLog(), revocations = null, maxBytes } = options;
    // Validated at construction: bad policy config fails closed here,
    // not silently per-upload.
    const typePolicy = validateTypePolicy(options.allowedTypes, options.deniedTypes);
    this.allowedTypes = typePolicy.allowedTypes;
    this.deniedTypes = typePolicy.deniedTypes;
    // Opt-in inspection cache (optimization cycle 8): only the pure
    // inspectContent result is cached; blocklist/revocation/policy/
    // quarantine/audit below run fresh on every call, so a hash added
    // to the blocklist after caching still rejects immediately.
    const decisionCache = options.decisionCache ?? null;
    if (decisionCache !== null && typeof decisionCache.inspect !== 'function') {
      throw new TypeError('decisionCache must expose inspect(content, options)');
    }
    this.decisionCache = decisionCache;
    this.blocklist = blocklist;
    this.quarantine = quarantine;
    this.audit = audit;
    this.revocations = revocations;
    this.maxBytes = maxBytes;
  }
  #decide(content, { fileName, declaredMimeType, event }) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    let inspection = null;
    let policy;
    try {
      const inspectOptions = { fileName, declaredMimeType, maxBytes: this.maxBytes, containerInteriorScan: this.containerInteriorScan };
      inspection = this.decisionCache
        ? this.decisionCache.inspect(buf, inspectOptions)
        : inspectContent(buf, inspectOptions);
      policy = evaluateSafetyPolicy(inspection, {
        blocklistHit: this.blocklist.has(buf),
        revokedHit: this.revocations?.isRevokedContent(buf) ?? false,
        allowedTypes: this.allowedTypes, deniedTypes: this.deniedTypes,
      });
    } catch {
      policy = evaluateSafetyPolicy(null, {}); // fail-closed
    }
    let quarantineId = null;
    if (policy.decision === 'quarantine') {
      ({ quarantineId } = this.quarantine.quarantine(buf, {
        reasons: policy.reasons, detectedType: inspection?.detectedType ?? 'unknown',
      }));
    }
    this.audit.record({ event, decision: policy.decision, reasons: policy.reasons,
      detectedType: inspection?.detectedType ?? 'unknown', bytes: buf.length });
    return Object.freeze({ decision: policy.decision, reasons: policy.reasons,
      detectedType: inspection?.detectedType ?? 'unknown', quarantineId });
  }
  /** Pre-encryption admission (uploader side). */
  inspectBeforeEncryption(content, options = {}) {
    exactSubset(options, ['fileName', 'declaredMimeType'], 'safety inspection');
    return this.#decide(content, { ...options, event: 'pre-encryption' });
  }
  /** Post-decryption rescan (receiver side), before releasing content. */
  rescanAfterDecryption(content, options = {}) {
    exactSubset(options, ['fileName', 'declaredMimeType'], 'safety rescan');
    const result = this.#decide(content, { ...options, event: 'post-decryption' });
    return Object.freeze({ ...result, release: result.decision === 'admit' });
  }
  isRevokedCid(cid) { return this.revocations?.isRevokedCid(cid) ?? false; }
  /**
   * Fresh hash verdict for content registered before a blocklist /
   * revocation entry existed (optimization cycle 15). Never cached:
   * reads the live blocklist and revocation registry, so an entry
   * added a moment ago is seen immediately. Invalid hash => both
   * false, no throw.
   */
  hashVerdict(hash) {
    const valid = typeof hash === 'string' && SHA256_RE.test(hash);
    return Object.freeze({
      blocked: valid && typeof this.blocklist.hasHash === 'function'
        ? this.blocklist.hasHash(hash) : false,
      revoked: valid && typeof this.revocations?.isRevokedHash === 'function'
        ? this.revocations.isRevokedHash(hash) : false,
    });
  }
}
