import { open } from 'node:fs/promises';
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from 'node:fs';

/**
 * Reads a regular file with a hard byte ceiling enforced before and during
 * the read (B5): the size is checked from fstat on the opened handle, and at
 * most maxBytes + 1 bytes are ever pulled into memory, so a planted,
 * corrupted or concurrently growing file cannot force an unbounded
 * allocation before the caller gets to validate it. Symlinks are not
 * followed where the platform supports O_NOFOLLOW, unless the caller opts
 * out to preserve an existing symlinked-data-file deployment.
 */
export const MAX_BOUNDED_READ_BYTES = 128 * 1024 * 1024;
const assertCeiling = maxBytes => { if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > MAX_BOUNDED_READ_BYTES) throw new TypeError('Invalid bounded read ceiling'); };
const refuseSymlinkOf = options => {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => k !== 'noFollow')) throw new TypeError('Unknown bounded read option');
  return options.noFollow ?? true;
};

export async function readBoundedFile(filePath, maxBytes, options = {}) {
  assertCeiling(maxBytes);
  const refuseSymlink = refuseSymlinkOf(options);
  const noFollow = refuseSymlink ? (fsConstants.O_NOFOLLOW ?? 0) : 0;
  const handle = await open(filePath, fsConstants.O_RDONLY | noFollow);
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error('Bounded read target is not a regular file');
    if (info.size > maxBytes) {
      const error = new Error(`File exceeds the ${maxBytes}-byte read ceiling`);
      error.code = 'REA_FILE_TOO_LARGE';
      throw error;
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        const error = new Error(`File exceeds the ${maxBytes}-byte read ceiling`);
        error.code = 'REA_FILE_TOO_LARGE';
        throw error;
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally { await handle.close(); }
}


const LOCK_OWNER_MAX_BYTES = 4096;
const LOCK_TOKEN = /^[a-f0-9]{32}$/;

/**
 * Reads a process-lock owner record with the same bounded, closed-shape
 * discipline as other persisted v1 state (docs/WHITEPAPER.md section 12;
 * AUDIT_CURRENT_ZION P2-17). Lock directories are contention points: a
 * planted oversized or malformed owner.json must not force an unbounded
 * read/parse in every contender, and unknown fields must not be treated as
 * proof of ownership. Callers keep their existing fail-closed/stale-lock
 * policy for any error thrown here.
 */
export async function readLockOwnerFile(filePath) {
  const raw = await readBoundedFile(filePath, LOCK_OWNER_MAX_BYTES);
  let owner;
  try { owner = JSON.parse(raw.toString('utf8')); }
  catch (cause) {
    throw Object.assign(new Error('Lock owner record is not valid JSON', { cause }), {
      code: 'REA_LOCK_OWNER_INVALID',
    });
  }
  if (!owner || typeof owner !== 'object' || Array.isArray(owner) ||
      (Object.getPrototypeOf(owner) !== Object.prototype && Object.getPrototypeOf(owner) !== null) ||
      Object.keys(owner).length !== 3 ||
      !['pid', 'token', 'createdAt'].every(field => Object.hasOwn(owner, field)) ||
      !Number.isSafeInteger(owner.pid) || owner.pid < 1 ||
      typeof owner.token !== 'string' || !LOCK_TOKEN.test(owner.token) ||
      !Number.isSafeInteger(owner.createdAt) || owner.createdAt < 0) {
    throw Object.assign(new Error('Lock owner record has an invalid shape'), {
      code: 'REA_LOCK_OWNER_INVALID',
    });
  }
  return owner;
}


/** Synchronous counterpart for the small persisted-state stores. */
export function readBoundedFileSync(filePath, maxBytes, options = {}) {
  assertCeiling(maxBytes);
  const refuseSymlink = refuseSymlinkOf(options);
  const noFollow = refuseSymlink ? (fsConstants.O_NOFOLLOW ?? 0) : 0;
  const fd = openSync(filePath, fsConstants.O_RDONLY | noFollow);
  try {
    const info = fstatSync(fd);
    if (!info.isFile()) throw new Error('Bounded read target is not a regular file');
    if (info.size > maxBytes) {
      const error = new Error(`File exceeds the ${maxBytes}-byte read ceiling`);
      error.code = 'REA_FILE_TOO_LARGE';
      throw error;
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        const error = new Error(`File exceeds the ${maxBytes}-byte read ceiling`);
        error.code = 'REA_FILE_TOO_LARGE';
        throw error;
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally { closeSync(fd); }
}
