import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { readBoundedFileSync } from './bounded-file-read.js';

/** Local durable owner-pause state. A corrupt/unreadable state fails closed. */
export class PauseStateStore {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => k !== 'filePath' && k !== 'now')) {
      throw new TypeError('Unknown pause state option');
    }
    const { filePath, now = () => Date.now() } = options;
    if (typeof filePath !== 'string' || filePath.trim() === '') throw new TypeError('A pause state filePath is required');
    if (typeof now !== 'function') throw new TypeError('A pause state clock is required');
    this.filePath = resolve(filePath);
    this.now = now;
  }

  load() {
    let stat;
    try {
      stat = lstatSync(this.filePath);
    } catch (error) {
      if (error?.code === 'ENOENT') return Object.freeze({ paused: false, reason: null });
      throw error;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) throw new Error('Pause state must be a regular, non-symlink file');
    // Bounded, closed persisted shape (AUDIT_CURRENT_ZION P2-17): a valid
    // record is well under 1 KiB.
    if (stat.size > 4096) throw new Error('Invalid persisted pause state');
    const parsed = JSON.parse(readBoundedFileSync(this.filePath, 4096).toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      Object.keys(parsed).length !== 4 || !['version', 'paused', 'reason', 'updatedAt'].every(k => Object.hasOwn(parsed, k)) ||
      parsed.version !== 1 || typeof parsed.paused !== 'boolean' ||
      (parsed.reason !== null && (typeof parsed.reason !== 'string' || parsed.reason.length < 1 || parsed.reason.length > 128)) ||
      !Number.isSafeInteger(parsed.updatedAt) || parsed.updatedAt < 0) {
      throw new Error('Invalid persisted pause state');
    }
    if (parsed.paused && !parsed.reason) throw new Error('Paused state must include a reason');
    return Object.freeze({ paused: parsed.paused, reason: parsed.reason });
  }

  savePaused(reason) {
    if (typeof reason !== 'string' || reason.trim() === '' || reason.length > 128) throw new TypeError('Invalid pause reason');
    // Mirror the load schema on write: a bad clock (e.g. before the epoch)
    // must fail here instead of persisting a record load() rejects forever,
    // which would brick the durable pause as unreadable on every restart.
    const updatedAt = this.now();
    if (!Number.isSafeInteger(updatedAt) || updatedAt < 0) throw new TypeError('Invalid pause clock timestamp');
    this.#write({ version: 1, paused: true, reason, updatedAt });
  }

  clear() {
    try {
      const stat = lstatSync(this.filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) throw new Error('Pause state must be a regular, non-symlink file');
      unlinkSync(this.filePath);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }

  #write(value) {
    const directory = dirname(this.filePath);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const tempPath = `${this.filePath}.${randomUUID()}.tmp`;
    let fd;
    try {
      fd = openSync(tempPath, 'wx', 0o600);
      writeFileSync(fd, `${JSON.stringify(value)}\n`, 'utf8');
      // Flush the file before atomic replacement; directory fsync is platform-dependent.
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      renameSync(tempPath, this.filePath);
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      try { unlinkSync(tempPath); } catch {}
      throw error;
    }
  }
}

