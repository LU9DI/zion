import { createHash, randomBytes } from 'node:crypto';
import { mkdir, open, rename, unlink } from 'node:fs/promises';
import path from 'node:path';
import { readBoundedFile } from './bounded-file-read.js';

// Opt-in persistence for optimization state (cycle 9,
// docs/OPTIMIZATION_CYCLES_2026-12-14.md): dual revocations +
// FairResourceManager user state in one local JSON file, so a restart
// neither un-revokes a key nor forgives abuse counters/credit.
// The checksum detects corruption/tampering of the file bytes; it
// does not authenticate — this is operator-local policy data and must
// never be accepted from a peer (same posture as
// PersistentPeerAbuseGuard). Load is fail-closed: any schema,
// checksum or size problem throws and nothing is applied.
const HEX64 = /^[a-f0-9]{64}$/;
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

function validPayload(payload) {
  return !!payload && typeof payload === 'object' && !Array.isArray(payload) &&
    Reflect.ownKeys(payload).length === 2 &&
    Array.isArray(payload.revocations) &&
    payload.revocations.length <= 100_000 &&
    payload.revocations.every(id => typeof id === 'string' && HEX64.test(id)) &&
    new Set(payload.revocations).size === payload.revocations.length &&
    !!payload.fair && typeof payload.fair === 'object' &&
    !Array.isArray(payload.fair) && [1, 2].includes(payload.fair.schema) &&
    Array.isArray(payload.fair.users);
}
const checksumOf = payload =>
  createHash('sha256').update(JSON.stringify(payload)).digest('hex');

export async function saveOptState(filePath, payload) {
  if (typeof filePath !== 'string' || !filePath) {
    throw new TypeError('filePath is required');
  }
  if (!validPayload(payload)) throw new TypeError('invalid opt state payload');
  const target = path.resolve(filePath);
  const serialized = JSON.stringify(
    { schema: 1, payload, checksum: checksumOf(payload) });
  if (Buffer.byteLength(serialized, 'utf8') > DEFAULT_MAX_BYTES) {
    throw new Error('opt state exceeds persistence ceiling');
  }
  await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  const temp = `${target}.${randomBytes(8).toString('hex')}.tmp`;
  const handle = await open(temp, 'wx', 0o600);
  try {
    await handle.writeFile(serialized);
    await handle.sync();
  } finally { await handle.close(); }
  try { await rename(temp, target); }
  catch (error) { await unlink(temp).catch(() => {}); throw error; }
  return Object.freeze({ bytes: Buffer.byteLength(serialized, 'utf8') });
}

export async function loadOptState(filePath, { maxBytes = DEFAULT_MAX_BYTES } = {}) {
  if (typeof filePath !== 'string' || !filePath ||
      !Number.isSafeInteger(maxBytes) || maxBytes < 1024 ||
      maxBytes > DEFAULT_MAX_BYTES) {
    throw new TypeError('invalid opt state load configuration');
  }
  const raw = (await readBoundedFile(path.resolve(filePath), maxBytes))
    .toString('utf8');
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch { throw new Error('opt state file is corrupt; refusing to apply'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      Reflect.ownKeys(parsed).length !== 3 || parsed.schema !== 1 ||
      !validPayload(parsed.payload) ||
      typeof parsed.checksum !== 'string' ||
      parsed.checksum !== checksumOf(parsed.payload)) {
    throw new Error('opt state file is corrupt; refusing to apply');
  }
  return parsed.payload;
}

/** Apply a loaded payload: fair first (atomic, empty manager only),
 * revocations pre-validated so a bad list cannot leave partial state. */
export function restoreOptState(payload, { verifier = null, fairManager = null } = {}) {
  if (!validPayload(payload)) throw new TypeError('invalid opt state payload');
  if (verifier && payload.revocations.length > verifier.maxRevoked) {
    throw new Error('revocation set capacity reached');
  }
  if (fairManager) fairManager.restoreState(payload.fair);
  if (verifier) verifier.restoreRevocations(payload.revocations);
  return Object.freeze({ revocations: payload.revocations.length,
    fairUsers: payload.fair.users.length });
}

/**
 * Autosave with coalescing (optimization cycle 10). Opt-in: the
 * caller marks state dirty on every mutation and the autosaver
 * collapses a burst into one atomic saveOptState write after a
 * debounce (capped by maxWaitMs from the first dirty mark), instead
 * of one write+fsync+rename per event. Writes are serialized; a mark
 * during a write schedules at most one follow-up with the newest
 * collect(). Timer-path errors never crash the process: they land in
 * stats.lastError / onError and dirty stays set for retry. flush()
 * is explicit and rejects on error. close() flushes pending state.
 */
export class OptStateAutosaver {
  #timer = null;
  #dirtySince = null;
  #writing = null;
  #closed = false;
  #generation = 0;
  #stats = { marks: 0, writes: 0, failures: 0, lastError: null };

  constructor(options = {}) {
    const known = ['filePath', 'collect', 'debounceMs', 'maxWaitMs', 'onError'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !known.includes(k))) {
      throw new TypeError('Unknown opt state autosaver option');
    }
    const { filePath, collect, debounceMs = 250, maxWaitMs = 5_000,
      onError = null } = options;
    if (typeof filePath !== 'string' || !filePath ||
        typeof collect !== 'function' ||
        !Number.isSafeInteger(debounceMs) || debounceMs < 0 ||
        debounceMs > 60_000 ||
        !Number.isSafeInteger(maxWaitMs) || maxWaitMs < debounceMs ||
        maxWaitMs > 3_600_000 ||
        (onError !== null && typeof onError !== 'function')) {
      throw new TypeError('invalid opt state autosaver configuration');
    }
    this.filePath = filePath;
    this.collect = collect;
    this.debounceMs = debounceMs;
    this.maxWaitMs = maxWaitMs;
    this.onError = onError;
  }

  get stats() {
    return Object.freeze({ ...this.#stats,
      coalesced: this.#stats.marks - this.#stats.writes,
      dirty: this.#dirtySince !== null, closed: this.#closed });
  }

  markDirty() {
    if (this.#closed) throw new Error('opt state autosaver is closed');
    this.#stats.marks++;
    this.#generation++;
    const now = Date.now();
    if (this.#dirtySince === null) this.#dirtySince = now;
    if (this.#writing) return; // follow-up handled when the write lands
    const wait = Math.max(0, Math.min(this.debounceMs,
      this.#dirtySince + this.maxWaitMs - now));
    clearTimeout(this.#timer);
    this.#timer = setTimeout(() => {
      this.#timer = null;
      this.flush().catch(error => {
        if (this.onError) { try { this.onError(error); } catch {} }
      });
    }, wait);
    this.#timer.unref?.();
  }

  async flush() {
    clearTimeout(this.#timer);
    this.#timer = null;
    if (this.#writing) await this.#writing.catch(() => {});
    while (this.#dirtySince !== null) {
      const generation = this.#generation;
      const write = (async () => {
        const payload = this.collect();
        await saveOptState(this.filePath, payload);
      })();
      this.#writing = write;
      try {
        await write;
        this.#stats.writes++;
        this.#stats.lastError = null;
        // Only clear if no newer mark arrived during the write.
        if (this.#generation === generation) this.#dirtySince = null;
        else this.#dirtySince = Date.now();
      } catch (error) {
        this.#stats.failures++;
        this.#stats.lastError = String(error?.message ?? error);
        throw error; // dirty stays set: retry via markDirty/flush
      } finally {
        if (this.#writing === write) this.#writing = null;
      }
    }
    return this.stats;
  }

  async close() {
    this.#closed = true;
    clearTimeout(this.#timer);
    this.#timer = null;
    return this.flush();
  }
}

/**
 * Collect the current opt state from live components (cycle 13 wiring).
 * Either component may be omitted: a missing verifier collects no
 * revocations and a missing fair manager collects an empty schema-1
 * registry, mirroring restoreOptState's optional sides. A component
 * that is present but lacks its export method is a configuration
 * error and throws instead of silently persisting empty state (which
 * would un-revoke keys / forgive credit on the next restart).
 */
export function collectOptState({ verifier = null, fairManager = null } = {}) {
  if (verifier !== null && typeof verifier?.exportRevocations !== 'function') {
    throw new TypeError('verifier must expose exportRevocations()');
  }
  if (fairManager !== null && typeof fairManager?.exportState !== 'function') {
    throw new TypeError('fairManager must expose exportState()');
  }
  const payload = {
    revocations: verifier ? [...verifier.exportRevocations()] : [],
    fair: fairManager ? fairManager.exportState() : { schema: 1, users: [] },
  };
  if (!validPayload(payload)) throw new TypeError('invalid opt state payload');
  return payload;
}

/**
 * Autosaver pre-wired to live components: callers only markDirty() on
 * mutation; collect() always snapshots the newest verifier/fair state.
 * Opt-in like everything here — constructing it changes no default
 * path, and nothing is written until markDirty/flush/close.
 */
export function createOptStateAutosaver(
  { filePath, verifier = null, fairManager = null, ...options } = {}) {
  // Validate components eagerly so a miswired saver fails at startup,
  // not on the first timer-path save after a revocation.
  collectOptState({ verifier, fairManager });
  return new OptStateAutosaver({ filePath, ...options,
    collect: () => collectOptState({ verifier, fairManager }) });
}
