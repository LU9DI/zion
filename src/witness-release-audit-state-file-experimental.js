// EXPERIMENTAL Research Preview, opt-in only -- not wired into any
// default path, no maturity/security claim. Caller disk persistence
// for release-audit freshness-guard / attester / epoch-anchor state:
// atomic tmp+fsync+rename+dir-fsync save (mode 0600), bounded
// no-follow load. Fail-closed: a missing file loads null (explicit
// cold start); anything present but truncated, corrupt, checksum-
// mismatched, unknown-kind, oversize or symlinked throws, so a torn
// write can never silently reset the epoch window. The envelope
// checksum detects accidental corruption only; authenticity and
// rollback detection stay with the signed state / anchor checkpoint
// inside. Atomic rename alone is not a cross-process lock; opt-in
// `lock` (below) serializes save's check+rename across processes.
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, fsyncSync, linkSync, lstatSync, mkdirSync,
  openSync, readdirSync, readFileSync, renameSync, statSync,
  unlinkSync, writeFileSync }
  from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';
import { createReleaseAuditAttester, createReleaseAuditFreshnessGuard,
  createReleaseAuditEpochAnchorCheckpoint,
  verifyReleaseAuditEpochAnchorCheckpoint }
  from './witness-gossip-protocol-experimental.js';

const ENVELOPE_KIND = 'zion-release-audit-state-file';
export const RELEASE_AUDIT_STATE_KINDS = Object.freeze([
  'zion-release-audit-freshness-guard',
  'zion-release-audit-attester',
  'zion-release-audit-epoch-anchor',
]);
const checksumOf = (state) => createHash('sha256')
  .update(JSON.stringify(state)).digest('hex');
const validStateShape = (state) => !!state &&
  typeof state === 'object' && !Array.isArray(state) &&
  state.v === 1 && RELEASE_AUDIT_STATE_KINDS.includes(state.kind);
const corrupt = (message) => Object.assign(new Error(message),
  { code: 'ZION_WITNESS_STATE_CORRUPT' });
const tooLarge = () => Object.assign(
  new Error('release audit state file exceeds configured limit'),
  { code: 'ZION_WITNESS_STATE_TOO_LARGE' });
const conflict = () => Object.assign(
  new Error('release audit state file changed since load'),
  { code: 'ZION_WITNESS_STATE_CONFLICT' });

// Cross-process advisory lock (opt-in): O_EXCL lock file beside the
// state file, held across save's baseline-check + rename so the two
// are one critical section. Timeout throws LOCKED fail-closed (no
// overwrite). Release unlinks only a token-matching lock. Not
// reentrant; writers not opting in can still race; same-host fs only.
const validLockOpts = (lock) => lock === null || (!!lock &&
  typeof lock === 'object' && !Array.isArray(lock) &&
  Number.isSafeInteger(lock.timeoutMs ?? 5000) &&
  (lock.timeoutMs ?? 5000) >= 0 && (lock.timeoutMs ?? 5000) <= 60000 &&
  (lock.staleMs == null || (Number.isSafeInteger(lock.staleMs) &&
    lock.staleMs >= 0 && lock.staleMs <= 3600000)));
const sleepSync = (ms) => { if (ms > 0) Atomics.wait(
  new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
const readLock = (lockPath) => {
  try { return JSON.parse(readFileSync(lockPath, 'utf8')); }
  catch { return null; }
};
const pidAlive = (pid) => {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (e) { return e?.code === 'EPERM'; }
};
// LOCKED diagnostics (advisory only): holder pid/age/liveness so an
// operator can tell a live writer from a dead holder's orphan lock.
// The token (release capability) is never exposed.
const locked = (lockPath) => {
  const holder = lockPath ? readLock(lockPath) : null;
  const pid = Number.isSafeInteger(holder?.pid) && holder.pid > 0
    ? holder.pid : null;
  let age = null;
  try { age = Math.max(0, Date.now() - statSync(lockPath).mtimeMs); }
  catch {}
  return Object.assign(
    new Error('release audit state file lock held by another process'),
    { code: 'ZION_WITNESS_STATE_LOCKED', holderPid: pid,
      holderAgeMs: age, holderAlive: pid === null ? null
        : pidAlive(pid) });
};
export function acquireReleaseAuditStateFileLock(path, lock = {}) {
  if (typeof path !== 'string' || !path.trim() || !validLockOpts(lock))
    throw new TypeError('invalid release audit state file lock');
  const { timeoutMs = 5000, staleMs = null } = lock ?? {};
  const file = resolve(path), lockPath = `${file}.lock`;
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const token = randomBytes(16).toString('hex');
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let fd;
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      writeFileSync(fd, JSON.stringify({ pid: process.pid, token,
        createdAt: Date.now() }) + '\n');
      fsyncSync(fd); closeSync(fd); fd = undefined;
      let released = false;
      return () => { // idempotent; never unlink a successor's lock
        if (released) return; released = true;
        if (readLock(lockPath)?.token === token)
          try { unlinkSync(lockPath); } catch {}
      };
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      if (error?.code !== 'EEXIST') throw error;
    }
    // Stale recovery (opt-in staleMs): steal only an aged lock whose
    // holder pid is dead (or unreadable). Rename is atomic, so one
    // stealer wins; token re-check + link-restore if we grabbed a
    // successor's fresh lock by mistake.
    if (staleMs !== null) {
      try {
        const age = Date.now() - statSync(lockPath).mtimeMs;
        const holder = readLock(lockPath);
        if (age >= staleMs && !pidAlive(holder?.pid)) {
          const stolen = `${lockPath}.stale.${process.pid}.` +
            randomBytes(8).toString('hex');
          renameSync(lockPath, stolen);
          if ((readLock(stolen)?.token ?? null) !==
              (holder?.token ?? null)) {
            try { linkSync(stolen, lockPath); } catch {}
          }
          try { unlinkSync(stolen); } catch {}
          continue;
        }
      } catch (e) { if (e?.code === 'ENOENT') continue; }
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw locked(lockPath);
    sleepSync(Math.min(10, remaining));
  }
}

// Bounded retry for transient lock contention (opt-in): re-invoke
// fn only while it throws LOCKED or returns a `state-locked`
// verdict (safe: that verdict rolled back, bundle not burned).
// Every other throw/verdict/value passes through on first sight, so
// conflict/corrupt/replay are never retried. Fixed delay, no jitter;
// sync sleep blocks the caller like lock acquisition itself.
export function retryReleaseAuditStateLocked(fn,
    { attempts = 5, delayMs = 100 } = {}) {
  if (typeof fn !== 'function' ||
      !Number.isSafeInteger(attempts) || attempts < 1 || attempts > 20 ||
      !Number.isSafeInteger(delayMs) || delayMs < 0 || delayMs > 5000)
    throw new TypeError('invalid release audit state locked retry');
  for (let attempt = 1;; attempt++) {
    let result;
    try { result = fn(); }
    catch (error) {
      if (error?.code !== 'ZION_WITNESS_STATE_LOCKED' ||
          attempt >= attempts) throw error;
      sleepSync(delayMs); continue;
    }
    if (result?.error !== 'state-locked' || attempt >= attempts)
      return result;
    sleepSync(delayMs);
  }
}

// Orphan tmp sweep (opt-in, explicit): a crash between tmp write
// and rename leaves `.<state>.<pid>.<random>.tmp` behind. Remove
// only exact-pattern regular files (never symlinks) that are aged
// AND whose embedded pid is dead here -- a live writer's tmp is
// never deleted; pid reuse only delays cleanup (fail-safe).
export function sweepReleaseAuditStateTempFiles(path,
    { olderThanMs = 3600000 } = {}) {
  if (typeof path !== 'string' || !path.trim() ||
      !Number.isSafeInteger(olderThanMs) || olderThanMs < 0 ||
      olderThanMs > 30 * 24 * 3600000)
    throw new TypeError('invalid release audit state temp sweep');
  const file = resolve(path), dir = dirname(file);
  const prefix = `.${basename(file)}.`;
  let names;
  try { names = readdirSync(dir); }
  catch (e) {
    if (e?.code === 'ENOENT') return Object.freeze({ removed: [] });
    throw e;
  }
  const removed = [];
  for (const name of names) {
    if (!name.startsWith(prefix) || !name.endsWith('.tmp')) continue;
    const m = /^(\d+)\.([0-9a-f]{16})\.tmp$/
      .exec(name.slice(prefix.length));
    if (!m || pidAlive(Number(m[1]))) continue;
    const full = resolve(dir, name);
    try {
      const st = lstatSync(full);
      if (!st.isFile() || Date.now() - st.mtimeMs < olderThanMs)
        continue;
      unlinkSync(full); removed.push(name);
    } catch { /* raced removal/rename: not ours to report */ }
  }
  return Object.freeze({ removed: Object.freeze(removed.sort()) });
}

// Shared envelope IO: bounded no-follow read (null only when absent,
// present-but-invalid always throws) and atomic tmp+fsync+rename+
// dir-fsync write. Used by the store, CAS, wait-for-change and the
// multi-file commit so every path shares one fail-closed semantics.
const validMaxBytes = (n) => Number.isSafeInteger(n) && n >= 1024 &&
  n <= 64 * 1024 * 1024;
function readEnvelopeAt(file, maxBytes) {
  let bytes;
  try { bytes = readBoundedFileSync(file, maxBytes); }
  catch (error) {
    if (error?.code === 'ENOENT') return null;
    if (error?.code === 'REA_FILE_TOO_LARGE') throw tooLarge();
    throw corrupt('release audit state file unreadable');
  }
  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); }
  catch { throw corrupt('release audit state file is not valid JSON'); }
  if (!parsed || parsed.v !== 1 || parsed.kind !== ENVELOPE_KIND ||
      !validStateShape(parsed.state) ||
      typeof parsed.checksum !== 'string' ||
      checksumOf(parsed.state) !== parsed.checksum)
    throw corrupt('release audit state file failed integrity check');
  return parsed;
}
function envelopeBytes(state, maxBytes) {
  if (!validStateShape(state))
    throw new TypeError('invalid release audit state');
  const checksum = checksumOf(state);
  const bytes = Buffer.from(JSON.stringify({ v: 1,
    kind: ENVELOPE_KIND, state, checksum }) + '\n');
  if (bytes.length > maxBytes) throw tooLarge();
  return { bytes, checksum };
}
function writeTempEnvelope(file, bytes) {
  const dir = dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const temp = resolve(dir, `.${basename(file)}.${process.pid}.` +
    `${randomBytes(8).toString('hex')}.tmp`);
  let fd;
  try {
    fd = openSync(temp, 'wx', 0o600);
    writeFileSync(fd, bytes);
    fsyncSync(fd);
    closeSync(fd); fd = undefined;
    return temp;
  } catch (error) {
    if (fd !== undefined) { try { closeSync(fd); } catch {} }
    try { unlinkSync(temp); } catch {}
    throw error;
  }
}
function renameTempEnvelope(temp, file) {
  renameSync(temp, file);
  const dirFd = openSync(dirname(file), 'r');
  try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
}
function atomicWriteEnvelope(file, bytes) {
  const temp = writeTempEnvelope(file, bytes);
  try { renameTempEnvelope(temp, file); }
  catch (error) { try { unlinkSync(temp); } catch {} throw error; }
}
const validChecksumArg = (c) => c === null ||
  (typeof c === 'string' && /^[0-9a-f]{64}$/.test(c));

export function createReleaseAuditStateFileStore(path,
    { maxBytes = 4 * 1024 * 1024, lock = null } = {}) {
  if (typeof path !== 'string' || !path.trim() || !validLockOpts(lock) ||
      !validMaxBytes(maxBytes))
    throw new TypeError('invalid release audit state file store');
  const file = resolve(path);
  // Baseline: checksum (or null for absent) last loaded/saved by
  // THIS store; undefined until first load/save (blind first save
  // keeps anchor-minting semantics). Once known, save refuses to
  // overwrite an externally changed/deleted/created file instead of
  // silently lost-updating a newer state (conflict detection, not a
  // lock: check-then-rename still has a race window, see docs).
  let baseline;
  const readEnvelope = () => readEnvelopeAt(file, maxBytes);
  // expected === undefined: baseline semantics (blind when unknown).
  // Otherwise explicit CAS: on-disk checksum must equal expected
  // (null = must be absent), regardless of this store's baseline.
  const saveChecked = (state, expected) => {
    const { bytes, checksum } = envelopeBytes(state, maxBytes);
    const release = lock === null ? null
      : acquireReleaseAuditStateFileLock(file, lock);
    try {
      const want = expected === undefined ? baseline : expected;
      if (want !== undefined) {
        const current = readEnvelope(); // corrupt throws, no overwrite
        if ((current?.checksum ?? null) !== want) throw conflict();
      }
      atomicWriteEnvelope(file, bytes);
      baseline = checksum;
      return checksum;
    } finally { release?.(); }
  };
  return Object.freeze({
    path: file,
    // Baseline checksum: undefined before first load/save, null for
    // known-absent, else the 64-hex envelope checksum.
    checksum: () => baseline,
    save(state) { saveChecked(state, undefined); },
    // Explicit compare-and-swap (opt-in): advance only if the file
    // still holds exactly `expected` (null = absent). Exact under
    // the store's opt-in lock; without it, a race window remains.
    saveIfChecksum(state, expected) {
      if (!validChecksumArg(expected))
        throw new TypeError('invalid release audit state checksum');
      return saveChecked(state, expected);
    },
    // null only when the file does not exist; present-but-invalid
    // always throws (fail-closed, never a silent cold start).
    load() {
      const parsed = readEnvelope();
      baseline = parsed?.checksum ?? null;
      return parsed?.state ?? null;
    },
  });
}

// Wait-for-change (opt-in, sync polling): follower resync primitive.
// Compares the VERIFIED envelope checksum (never mtime), so a torn
// or corrupt file throws fail-closed instead of reading as a change,
// and deletion (checksum -> null) counts as a change. A change-and-
// change-back inside one interval is missed by design: checksum
// equality is the semantics, this is not a journal.
export function waitForReleaseAuditStateFileChange(path,
    { sinceChecksum = null, timeoutMs = 30000, intervalMs = 100,
      maxBytes = 4 * 1024 * 1024 } = {}) {
  if (typeof path !== 'string' || !path.trim() ||
      !validChecksumArg(sinceChecksum) || !validMaxBytes(maxBytes) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 0 ||
      timeoutMs > 600000 || !Number.isSafeInteger(intervalMs) ||
      intervalMs < 1 || intervalMs > 5000)
    throw new TypeError('invalid release audit state wait');
  const file = resolve(path);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const parsed = readEnvelopeAt(file, maxBytes); // corrupt throws
    const checksum = parsed?.checksum ?? null;
    if (checksum !== sinceChecksum)
      return Object.freeze({ changed: true, checksum,
        state: parsed?.state ?? null });
    const remaining = deadline - Date.now();
    if (remaining <= 0)
      return Object.freeze({ changed: false,
        checksum: sinceChecksum, state: null });
    sleepSync(Math.min(intervalMs, remaining));
  }
}


// Follower wait-for-manifest (opt-in, sync polling): ready only when
// EVERY manifest file holds its target verified checksum, so a
// follower never resyncs on a torn multi-file prefix. Timeout names
// the pending paths; corrupt throws fail-closed, never "pending".
export function waitForReleaseAuditStateFiles(manifest,
    { timeoutMs = 30000, intervalMs = 100,
      maxBytes = 4 * 1024 * 1024 } = {}) {
  if (!Array.isArray(manifest) || manifest.length < 1 ||
      manifest.length > 8 || !validMaxBytes(maxBytes) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 0 ||
      timeoutMs > 600000 || !Number.isSafeInteger(intervalMs) ||
      intervalMs < 1 || intervalMs > 5000)
    throw new TypeError('invalid release audit state manifest wait');
  const entries = manifest.map((entry) => {
    if (!entry || typeof entry.path !== 'string' ||
        !entry.path.trim() || !validChecksumArg(entry.checksum))
      throw new TypeError('invalid release audit state manifest entry');
    return { file: resolve(entry.path), checksum: entry.checksum };
  });
  if (new Set(entries.map((e) => e.file)).size !== entries.length)
    throw new TypeError('duplicate release audit state manifest path');
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const states = [], pending = [];
    for (const e of entries) {
      const parsed = readEnvelopeAt(e.file, maxBytes); // corrupt throws
      if ((parsed?.checksum ?? null) === e.checksum)
        states.push(Object.freeze({ path: e.file,
          checksum: e.checksum, state: parsed?.state ?? null }));
      else pending.push(e.file);
    }
    if (pending.length === 0)
      return Object.freeze({ ready: true,
        states: Object.freeze(states) });
    const remaining = deadline - Date.now();
    if (remaining <= 0)
      return Object.freeze({ ready: false,
        pending: Object.freeze(pending) });
    sleepSync(Math.min(intervalMs, remaining));
  }
}

// Shared commit-entry validation/preparation (multi-file + journal).
function prepareCommitEntries(entries, maxBytes) {
  const prepared = entries.map((entry) => {
    if (!entry || typeof entry.path !== 'string' ||
        !entry.path.trim() ||
        (entry.expectedChecksum !== undefined &&
          !validChecksumArg(entry.expectedChecksum)))
      throw new TypeError('invalid release audit state commit entry');
    const { bytes, checksum } = envelopeBytes(entry.state, maxBytes);
    return { file: resolve(entry.path), state: entry.state, bytes,
      checksum, expected: entry.expectedChecksum };
  });
  if (new Set(prepared.map((e) => e.file)).size !== prepared.length)
    throw new TypeError('duplicate release audit state commit path');
  return prepared;
}
const sortedByFile = (list) => [...list].sort((a, b) =>
  a.file < b.file ? -1 : 1);

// Coordinated multi-file commit (opt-in): guard+attester+anchor
// advance together or not at all -- for every failure detectable
// BEFORE the first rename. Locks (if configured) are taken in
// sorted-path order so concurrent committers cannot deadlock;
// preflight checks all envelopes/expected checksums, then all tmps
// are written+fsynced, then renamed. A crash BETWEEN renames still
// leaves a prefix advanced: no cross-file crash atomicity claim.
export function commitReleaseAuditStateFiles(entries,
    { lock = null, maxBytes = 4 * 1024 * 1024 } = {}) {
  if (!Array.isArray(entries) || entries.length < 1 ||
      entries.length > 8 || !validLockOpts(lock) ||
      !validMaxBytes(maxBytes))
    throw new TypeError('invalid release audit state commit');
  const prepared = prepareCommitEntries(entries, maxBytes);
  const sorted = sortedByFile(prepared);
  const releases = [];
  const temps = [];
  try {
    if (lock !== null)
      for (const e of sorted)
        releases.push(acquireReleaseAuditStateFileLock(e.file, lock));
    // Preflight: nothing renamed yet, so any throw here (corrupt,
    // conflict) leaves every file byte-identical.
    for (const e of sorted) {
      const current = readEnvelopeAt(e.file, maxBytes);
      if (e.expected !== undefined &&
          (current?.checksum ?? null) !== e.expected)
        throw conflict();
    }
    for (const e of sorted)
      temps.push({ temp: writeTempEnvelope(e.file, e.bytes), e });
    for (const { temp, e } of temps) renameTempEnvelope(temp, e.file);
    temps.length = 0; // all renamed; nothing left to clean
    return Object.freeze(prepared.map((e) => Object.freeze(
      { path: e.file, checksum: e.checksum })));
  } finally {
    for (const { temp } of temps)
      try { unlinkSync(temp); } catch {}
    for (const release of releases.reverse()) release();
  }
}

// Journaled multi-file commit (opt-in): prepare writes a fsynced
// journal (all target states + expected/new checksums) before any
// state file changes; recover roll-forwards whatever a crash left
// unrenamed, idempotently, then deletes the journal. Roll-forward
// only -- no rollback claim. Journal checksum detects corruption,
// not forgery by a directory writer (same trust as state files).
const JOURNAL_KIND = 'zion-release-audit-state-journal';
// JOURNAL_PENDING diagnostics (additive): name the pending txid and
// its read-only classification when the existing journal parses, so
// the operator need not re-inspect; corrupt existing journal still
// blocks prepare (never overwritten) with null diagnostics.
const journalPending = (journalFile, maxBytes) => {
  let journalTxid = null, inspection = null;
  try {
    const existing = readJournal(journalFile, maxBytes);
    if (existing !== null) {
      journalTxid = existing.txid;
      try { inspection = classifyJournal(journalFile, existing,
        maxBytes); } catch { inspection = null; }
    }
  } catch { /* corrupt journal: pending, diagnostics null */ }
  return Object.assign(
    new Error('release audit state journal already pending'),
    { code: 'ZION_WITNESS_STATE_JOURNAL_PENDING',
      journalTxid, inspection });
};
const journalMaxBytes = (maxBytes) =>
  Math.min(128 * 1024 * 1024, maxBytes * 8 + 65536);
const validJournalPath = (journalPath, prepared) =>
  typeof journalPath === 'string' && !!journalPath.trim() &&
  !prepared.some((e) => e.file === resolve(journalPath));
// One lock order everywhere: journal lock, then sorted state locks.
function withJournalLocks(journalFile, prepared, lock, fn) {
  const releases = [];
  try {
    if (lock !== null) {
      releases.push(acquireReleaseAuditStateFileLock(journalFile, lock));
      for (const e of sortedByFile(prepared))
        releases.push(acquireReleaseAuditStateFileLock(e.file, lock));
    }
    return fn();
  } finally { for (const r of releases.reverse()) r(); }
}
const journalChecksumOf = (body) => createHash('sha256')
  .update(JSON.stringify(body)).digest('hex');
function readJournal(journalFile, maxBytes) {
  let bytes;
  try { bytes = readBoundedFileSync(journalFile,
    journalMaxBytes(maxBytes)); }
  catch (error) {
    if (error?.code === 'ENOENT') return null;
    if (error?.code === 'REA_FILE_TOO_LARGE') throw tooLarge();
    throw corrupt('release audit state journal unreadable');
  }
  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); }
  catch { throw corrupt('release audit state journal is not JSON'); }
  const { checksum, ...body } = parsed ?? {};
  const entriesOk = Array.isArray(body.entries) &&
    body.entries.length >= 1 && body.entries.length <= 8 &&
    body.entries.every((e) => e &&
      typeof e.path === 'string' && e.path === resolve(e.path) &&
      validStateShape(e.state) &&
      e.newChecksum === checksumOf(e.state) &&
      typeof e.hasExpected === 'boolean' &&
      (e.hasExpected ? validChecksumArg(e.expectedChecksum)
        : e.expectedChecksum === null)) &&
    new Set(body.entries.map((e) => e.path)).size ===
      body.entries.length &&
    !body.entries.some((e) => e.path === journalFile);
  if (body.v !== 1 || body.kind !== JOURNAL_KIND ||
      !/^[0-9a-f]{32}$/.test(body.txid ?? '') || !entriesOk ||
      checksum !== journalChecksumOf(body))
    throw corrupt('release audit state journal failed integrity');
  return body;
}
export function prepareReleaseAuditStateJournal(entries,
    { journalPath, lock = null, maxBytes = 4 * 1024 * 1024 } = {}) {
  if (!Array.isArray(entries) || entries.length < 1 ||
      entries.length > 8 || !validLockOpts(lock) ||
      !validMaxBytes(maxBytes))
    throw new TypeError('invalid release audit state journal');
  const prepared = prepareCommitEntries(entries, maxBytes);
  if (!validJournalPath(journalPath, prepared))
    throw new TypeError('invalid release audit state journal path');
  const journalFile = resolve(journalPath);
  return withJournalLocks(journalFile, prepared, lock, () => {
    let exists = true;
    try { lstatSync(journalFile); }
    catch (e) { if (e?.code === 'ENOENT') exists = false; else throw e; }
    if (exists) throw journalPending(journalFile, maxBytes);
    for (const e of sortedByFile(prepared)) { // preflight, no writes yet
      const current = readEnvelopeAt(e.file, maxBytes);
      if (e.expected !== undefined &&
          (current?.checksum ?? null) !== e.expected) throw conflict();
    }
    const body = { v: 1, kind: JOURNAL_KIND,
      txid: randomBytes(16).toString('hex'),
      entries: prepared.map((e) => ({ path: e.file, state: e.state,
        newChecksum: e.checksum, hasExpected: e.expected !== undefined,
        expectedChecksum: e.expected ?? null })) };
    const bytes = Buffer.from(JSON.stringify(
      { ...body, checksum: journalChecksumOf(body) }) + '\n');
    if (bytes.length > journalMaxBytes(maxBytes)) throw tooLarge();
    atomicWriteEnvelope(journalFile, bytes);
    return Object.freeze({ txid: body.txid, journalPath: journalFile,
      entries: Object.freeze(prepared.map((e) => Object.freeze(
        { path: e.file, checksum: e.checksum }))) });
  });
}
export function recoverReleaseAuditStateJournal(journalPath,
    { lock = null, maxBytes = 4 * 1024 * 1024,
      expectedTxid = null } = {}) {
  if (typeof journalPath !== 'string' || !journalPath.trim() ||
      !validLockOpts(lock) || !validMaxBytes(maxBytes) ||
      (expectedTxid !== null &&
        !/^[0-9a-f]{32}$/.test(expectedTxid ?? '')))
    throw new TypeError('invalid release audit state journal');
  const journalFile = resolve(journalPath);
  // Txid guard (opt-in): refuse to roll-forward a transaction other
  // than the inspected one (inspect->recover swap at same path).
  const checkTxid = (journal) => {
    if (expectedTxid !== null && journal.txid !== expectedTxid)
      throw Object.assign(
        new Error('release audit state journal txid mismatch'),
        { code: 'ZION_WITNESS_STATE_JOURNAL_TXID_MISMATCH',
          expectedTxid, actualTxid: journal.txid });
  };
  // Parse before locking to learn the entry paths (lock order needs
  // them); re-read under the locks so the applied journal is the
  // one the locks actually protect.
  const first = readJournal(journalFile, maxBytes);
  if (first === null) // absent + expectedTxid: already finished, ok
    return Object.freeze({ recovered: false, txid: null,
      applied: 0, alreadyApplied: 0 });
  checkTxid(first);
  const prepared = first.entries.map((e) => ({ file: e.path }));
  return withJournalLocks(journalFile, prepared, lock, () => {
    const journal = readJournal(journalFile, maxBytes);
    if (journal === null) // a concurrent recover finished first
      return Object.freeze({ recovered: false, txid: null,
        applied: 0, alreadyApplied: 0 });
    checkTxid(journal); // swap between reads is refused too
    const plan = journal.entries.map((e) => {
      const { bytes } = envelopeBytes(e.state, maxBytes);
      return { file: e.path, bytes, checksum: e.newChecksum,
        expected: e.hasExpected ? e.expectedChecksum : undefined };
    });
    // Preflight all: conflict/corrupt leaves every file and the
    // journal untouched, so the operator can inspect and retry.
    let alreadyApplied = 0;
    const todo = [], divergentPaths = [];
    for (const e of sortedByFile(plan)) {
      const current = readEnvelopeAt(e.file, maxBytes);
      const cur = current?.checksum ?? null;
      if (cur === e.checksum) alreadyApplied++;
      else if (e.expected === undefined || cur === e.expected)
        todo.push(e);
      else divergentPaths.push(e.file);
    }
    // Scan-all preflight: CONFLICT names every divergent entry
    // (additive fields); nothing written, journal kept.
    if (divergentPaths.length > 0)
      throw Object.assign(conflict(), { journalTxid: journal.txid,
        divergentPaths: Object.freeze(divergentPaths),
        counts: Object.freeze({ applied: alreadyApplied,
          pending: todo.length, divergent: divergentPaths.length }) });
    for (const e of todo) atomicWriteEnvelope(e.file, e.bytes);
    unlinkSync(journalFile);
    const dirFd = openSync(dirname(journalFile), 'r');
    try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    return Object.freeze({ recovered: true, txid: journal.txid,
      applied: todo.length, alreadyApplied });
  });
}
export function commitReleaseAuditStateFilesJournaled(entries, opts = {}) {
  const prepared = prepareReleaseAuditStateJournal(entries, opts);
  // Guard recovery with the just-prepared txid: if the journal was
  // swapped between prepare and recover, refuse the foreign tx.
  const recovered = recoverReleaseAuditStateJournal(
    opts.journalPath, { ...opts, expectedTxid: prepared.txid });
  return Object.freeze({ txid: prepared.txid,
    applied: recovered.applied,
    alreadyApplied: recovered.alreadyApplied,
    entries: prepared.entries });
}

// Read-only journal inspection (opt-in): classify every entry
// applied/pending/divergent with recovery-preflight semantics,
// without mutating anything (no locks/tmp/mkdir), so an operator
// can decide recover vs escalate before roll-forward. Snapshot is
// not atomic vs a live committer; corrupt journal/state throws.
function classifyJournal(journalFile, journal, maxBytes) {
  const counts = { applied: 0, pending: 0, divergent: 0 };
  if (journal === null)
    return Object.freeze({ present: false, journalPath: journalFile,
      txid: null, entries: Object.freeze([]),
      counts: Object.freeze(counts), recoverable: false });
  const entries = journal.entries.map((e) => {
    const current = readEnvelopeAt(e.path, maxBytes); // corrupt throws
    const currentChecksum = current?.checksum ?? null;
    const status = currentChecksum === e.newChecksum ? 'applied'
      : (!e.hasExpected || currentChecksum === e.expectedChecksum)
        ? 'pending' : 'divergent';
    counts[status]++;
    return Object.freeze({ path: e.path, kind: e.state.kind, status,
      currentChecksum, expectedChecksum: e.expectedChecksum,
      hasExpected: e.hasExpected, newChecksum: e.newChecksum });
  });
  return Object.freeze({ present: true, journalPath: journalFile,
    txid: journal.txid, entries: Object.freeze(entries),
    counts: Object.freeze(counts),
    recoverable: counts.divergent === 0 });
}
export function inspectReleaseAuditStateJournal(journalPath,
    { maxBytes = 4 * 1024 * 1024 } = {}) {
  if (typeof journalPath !== 'string' || !journalPath.trim() ||
      !validMaxBytes(maxBytes))
    throw new TypeError('invalid release audit state journal inspect');
  const journalFile = resolve(journalPath);
  return classifyJournal(journalFile,
    readJournal(journalFile, maxBytes), maxBytes);
}

// Follower wait-for-journal-clear (opt-in, sync polling): ready
// only when the journal is absent AND every manifest checksum
// matches, so a follower never resyncs while a recovery still owns
// the transaction (all-renamed-but-journal-pending included).
// Corrupt journal/state throws fail-closed; never recovers/deletes.
// Returns carry the final-poll journal `inspection`; opt-in
// stopOnDivergent returns promptly on a divergent journal (a clear
// that can never happen without operator intervention) instead of
// burning the full timeout. Opt-in expectedTxid returns promptly
// when the pending journal is a DIFFERENT transaction than the
// inspected one (it finished; a successor now owns the path).
export function waitForReleaseAuditStateJournalClear(journalPath,
    { manifest = null, timeoutMs = 30000, intervalMs = 100,
      maxBytes = 4 * 1024 * 1024, stopOnDivergent = false,
      expectedTxid = null } = {}) {
  if (typeof journalPath !== 'string' || !journalPath.trim() ||
      !validMaxBytes(maxBytes) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 0 ||
      timeoutMs > 600000 || !Number.isSafeInteger(intervalMs) ||
      intervalMs < 1 || intervalMs > 5000 ||
      typeof stopOnDivergent !== 'boolean' ||
      (expectedTxid !== null &&
        !/^[0-9a-f]{32}$/.test(expectedTxid ?? '')) ||
      (manifest !== null && (!Array.isArray(manifest) ||
        manifest.length < 1 || manifest.length > 8)))
    throw new TypeError('invalid release audit state journal wait');
  const journalFile = resolve(journalPath);
  const entries = (manifest ?? []).map((entry) => {
    if (!entry || typeof entry.path !== 'string' ||
        !entry.path.trim() || !validChecksumArg(entry.checksum))
      throw new TypeError('invalid release audit state manifest entry');
    return { file: resolve(entry.path), checksum: entry.checksum };
  });
  if (new Set(entries.map((e) => e.file)).size !== entries.length ||
      entries.some((e) => e.file === journalFile))
    throw new TypeError('duplicate release audit state manifest path');
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const journal = readJournal(journalFile, maxBytes); // corrupt throws
    const journalPendingNow = journal !== null;
    const states = [], pending = [];
    for (const e of entries) {
      const parsed = readEnvelopeAt(e.file, maxBytes); // corrupt throws
      if ((parsed?.checksum ?? null) === e.checksum)
        states.push(Object.freeze({ path: e.file,
          checksum: e.checksum, state: parsed?.state ?? null }));
      else pending.push(e.file);
    }
    if (!journalPendingNow && pending.length === 0)
      return Object.freeze({ ready: true, journalPending: false,
        states: Object.freeze(states),
        inspection: classifyJournal(journalFile, null, maxBytes),
        stoppedOnDivergent: false, stoppedOnTxidChange: false });
    if (expectedTxid !== null && journalPendingNow &&
        journal.txid !== expectedTxid)
      return Object.freeze({ ready: false, journalPending: true,
        pending: Object.freeze(pending),
        inspection: classifyJournal(journalFile, journal, maxBytes),
        stoppedOnDivergent: false, stoppedOnTxidChange: true });
    if (stopOnDivergent && journalPendingNow) {
      const inspection = classifyJournal(journalFile, journal,
        maxBytes); // corrupt entry state throws fail-closed
      if (inspection.counts.divergent > 0)
        return Object.freeze({ ready: false, journalPending: true,
          pending: Object.freeze(pending), inspection,
          stoppedOnDivergent: true, stoppedOnTxidChange: false });
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0)
      return Object.freeze({ ready: false,
        journalPending: journalPendingNow,
        pending: Object.freeze(pending),
        inspection: classifyJournal(journalFile, journal, maxBytes),
        stoppedOnDivergent: false, stoppedOnTxidChange: false });
    sleepSync(Math.min(intervalMs, remaining));
  }
}

// File-backed guard/attester wiring: load state + anchor checkpoint
// files, construct with floors, auto-persist after every advance.
// A configured anchor file that is missing/corrupt throws (never
// silently unanchored); a persist failure withholds the fresh
// verdict / signature and rolls the in-memory state back to the
// pre-state, so a retry after recovery is not burned as replay.


// Recovery-on-open (opt-in): finish a pending journal BEFORE any
// state/anchor load, so a crash-torn prefix is never loaded as the
// committed state. Failure throws from open, journal kept.
const recoverJournalOnOpen = (journalPath, lock, maxBytes) => {
  if (journalPath === null) return null;
  if (typeof journalPath !== 'string' || !journalPath.trim())
    throw new TypeError('invalid release audit state journal path');
  return recoverReleaseAuditStateJournal(journalPath,
    { lock, maxBytes: maxBytes ?? 4 * 1024 * 1024 });
};

const storeFor = (statePath, store, maxBytes, lock = null) => {
  if ((statePath == null) === (store == null) ||
      (store != null && (typeof store.load !== 'function' ||
        typeof store.save !== 'function')))
    throw new TypeError('invalid release audit state file store');
  return store ?? createReleaseAuditStateFileStore(statePath,
    { maxBytes, lock });
};
const loadAnchorFile = (path, maxBytes) => {
  const checkpoint =
    createReleaseAuditStateFileStore(path, { maxBytes }).load();
  if (checkpoint === null)
    throw corrupt('release audit epoch anchor checkpoint file missing');
  return checkpoint;
};

const loadImportFile = (path, kind, maxBytes) => {
  const state = createReleaseAuditStateFileStore(path, { maxBytes }).load();
  if (state === null)
    throw corrupt('release audit state import file missing');
  if (state.kind !== kind)
    throw corrupt('release audit state import file kind mismatch');
  return state;
};

export function openReleaseAuditFreshnessGuardFile(
    { statePath = null, store = null, anchorPaths = [],
      anchorPublicKey = null, anchorPublicKeys = null, stateSigner = null,
      maxNoncesPerEpoch = undefined, maxOperators = undefined,
      maxBytes = undefined, lock = null, journalPath = null } = {}) {
  if (!Array.isArray(anchorPaths) ||
      (anchorPaths.length > 0) !==
        (anchorPublicKey !== null || anchorPublicKeys !== null))
    throw new TypeError('invalid release audit guard file options');
  let journalRecovery = recoverJournalOnOpen(journalPath, lock,
    maxBytes);
  const stateStore = storeFor(statePath, store, maxBytes, lock);
  const anchorCheckpoints = anchorPaths.length
    ? anchorPaths.map((p) => loadAnchorFile(p, maxBytes)) : null;
  const makeGuard = (state) => createReleaseAuditFreshnessGuard({
    maxNoncesPerEpoch, maxOperators, state, stateSigner,
    anchorPublicKey, anchorPublicKeys, anchorCheckpoints });
  let guard = makeGuard(stateStore.load());
  // Poisoned after a failed resync: persists refuse (conflict) until
  // a resync succeeds, so unmerged on-disk state is never overwritten.
  let poisoned = false;
  const persist = () => {
    if (poisoned) throw conflict();
    stateStore.save(guard.exportState());
  };
  // Transactional persist: on failure rebuild from the pre-state so a
  // retry after recovery is not burned as replay. Empty pre-state
  // rebuilds cold (state:null) to preserve anchor-floor semantics; if
  // rebuilding itself throws, keep the advanced instance (verdict is
  // still withheld -- never a false fresh).
  const rollback = (pre) => {
    try { guard = makeGuard(pre.operators.length ? pre : null); }
    catch { /* keep advanced instance */ }
  };
  const importState = (state) => {
    const pre = guard.exportState();
    const snapshot = guard.importState(state);
    try { persist(); } catch (error) { rollback(pre); throw error; }
    return snapshot;
  };
  const resync = () => {
    // Recovery-on-resync (opt-in journalPath): finish a pending
    // journal before loading, so a crash-torn prefix is never
    // imported as committed state. Failure poisons like a failed
    // load: snapshot unchanged, persist refuses until resync works.
    if (journalPath !== null) {
      try { journalRecovery = recoverJournalOnOpen(journalPath, lock,
        maxBytes); }
      catch (error) { poisoned = true; throw error; }
    }
    let state;
    try {
      state = stateStore.load();
      if (state === null ||
          state.kind !== 'zion-release-audit-freshness-guard')
        throw corrupt('release audit state resync file missing/mismatch');
    } catch (error) { poisoned = true; throw error; }
    poisoned = false;
    try { return importState(state); }
    catch (error) { poisoned = true; throw error; }
  };
  return Object.freeze({
    store: stateStore,
    get journalRecovery() { return journalRecovery; },
    snapshot: () => guard.snapshot(),
    exportState: () => guard.exportState(),
    persist,
    importState,
    resync,
    importStateFile(path) {
      return importState(loadImportFile(path,
        'zion-release-audit-freshness-guard', maxBytes));
    },
    verify(bundle, witnessPublicKeys, expectedContext = null) {
      const pre = guard.exportState();
      const result = guard.verify(bundle, witnessPublicKeys,
        expectedContext);
      if (!result.fresh) return result;
      try { persist(); } catch (error) {
        rollback(pre);
        const verdict = { ...result, valid: false, fresh: false,
          error: error?.code === 'ZION_WITNESS_STATE_CONFLICT'
            ? 'state-conflict'
            : error?.code === 'ZION_WITNESS_STATE_LOCKED'
              ? 'state-locked' : 'state-persist-failed' };
        if (verdict.error === 'state-locked') {
          verdict.lockHolderPid = error.holderPid ?? null;
          verdict.lockHolderAgeMs = error.holderAgeMs ?? null;
          verdict.lockHolderAlive = error.holderAlive ?? null;
        }
        return verdict;
      }
      return result;
    },
  });
}

export function openReleaseAuditAttesterFile(
    { statePath = null, store = null, anchorPath = null,
      anchorPublicKey = null, anchorPublicKeys = null, cosigner,
      requireEpochNonce = undefined, maxHeadsPerEpoch = undefined,
      maxBytes = undefined, lock = null, journalPath = null } = {}) {
  if ((anchorPath !== null) !==
      (anchorPublicKey !== null || anchorPublicKeys !== null))
    throw new TypeError('invalid release audit attester file options');
  if (!cosigner?.privateKey || !cosigner?.publicKey)
    throw new Error('invalid release audit attester parameters');
  let journalRecovery = recoverJournalOnOpen(journalPath, lock,
    maxBytes);
  const stateStore = storeFor(statePath, store, maxBytes, lock);
  const anchorCheckpoint = anchorPath === null ? null
    : loadAnchorFile(anchorPath, maxBytes);
  const makeAttester = (state) => createReleaseAuditAttester(cosigner, {
    requireEpochNonce, maxHeadsPerEpoch, state, anchorPublicKey,
    anchorPublicKeys, anchorCheckpoint });
  let attester = makeAttester(stateStore.load());
  let poisoned = false; // see guard wrapper: failed resync fail-closed
  const persist = () => {
    if (poisoned) throw conflict();
    stateStore.save(attester.exportState());
  };
  const rollback = (pre) => {
    try { attester = makeAttester(pre.epoch === null ? null : pre); }
    catch { /* keep advanced instance, signature still withheld */ }
  };
  const importState = (state) => {
    const pre = attester.exportState();
    const snapshot = attester.importState(state);
    try { persist(); } catch (error) { rollback(pre); throw error; }
    return snapshot;
  };
  const resync = () => {
    // Recovery-on-resync (opt-in journalPath): finish a pending
    // journal before loading, so a crash-torn prefix is never
    // imported as committed state. Failure poisons like a failed
    // load: snapshot unchanged, persist refuses until resync works.
    if (journalPath !== null) {
      try { journalRecovery = recoverJournalOnOpen(journalPath, lock,
        maxBytes); }
      catch (error) { poisoned = true; throw error; }
    }
    let state;
    try {
      state = stateStore.load();
      if (state === null || state.kind !== 'zion-release-audit-attester')
        throw corrupt('release audit state resync file missing/mismatch');
    } catch (error) { poisoned = true; throw error; }
    poisoned = false;
    try { return importState(state); }
    catch (error) { poisoned = true; throw error; }
  };
  return Object.freeze({
    store: stateStore,
    get journalRecovery() { return journalRecovery; },
    snapshot: () => attester.snapshot(),
    exportState: () => attester.exportState(),
    persist,
    importState,
    resync,
    importStateFile(path) {
      return importState(loadImportFile(path,
        'zion-release-audit-attester', maxBytes));
    },
    attest(args) {
      const pre = attester.exportState();
      const attestation = attester.attest(args);
      if (!attestation) return null;
      try { persist(); } catch { rollback(pre); return null; }
      return attestation;
    },
  });
}

// Monotonic anchor refresh: the external anchor advances its floor
// file as epochs move, but a stale snapshot must never LOWER it.
// Existing checkpoint is verified under the anchor signer before any
// comparison; downgrade / mismatch / corruption throws with the file
// untouched. Equal floor is a no-op. The anchor still needs a
// truthful current snapshot out of band (see docs).
export function releaseAuditAnchorFloorFromSnapshot(snapshot, subject) {
  if (typeof subject !== 'string' || !subject)
    throw new TypeError('invalid release audit anchor snapshot');
  if (Array.isArray(snapshot)) {
    const entry = snapshot.find((o) => o?.operator === subject);
    if (!entry || !Number.isSafeInteger(entry.epoch) || entry.epoch < 0 ||
        !Number.isSafeInteger(entry.nonces) || entry.nonces < 0)
      throw new TypeError('invalid release audit anchor snapshot');
    return { subject, epoch: entry.epoch, count: entry.nonces };
  }
  if (snapshot && typeof snapshot === 'object' &&
      Number.isSafeInteger(snapshot.epoch) && snapshot.epoch >= 0 &&
      Number.isSafeInteger(snapshot.attested) && snapshot.attested >= 0)
    return { subject, epoch: snapshot.epoch, count: snapshot.attested };
  throw new TypeError('invalid release audit anchor snapshot');
}

export function refreshReleaseAuditEpochAnchorFile(
    { anchorPath, signer, subject, epoch, count,
      previousAnchorPublicKeys = [], maxBytes = undefined,
      lock = null, journalPath = null } = {}) {
  if (!Array.isArray(previousAnchorPublicKeys) ||
      previousAnchorPublicKeys.length > 16)
    throw new TypeError('invalid release audit epoch anchor refresh');
  const checkpoint = createReleaseAuditEpochAnchorCheckpoint(
    { signer, subject, epoch, count }); // validates signer/fields
  // Recovery-before-refresh (opt-in journalPath): finish a pending
  // journal before loading the floor, so the monotonic comparison
  // runs against the committed floor, never a crash-torn prefix.
  const journalRecovery = recoverJournalOnOpen(journalPath, lock,
    maxBytes);
  const store = createReleaseAuditStateFileStore(anchorPath,
    { maxBytes, lock });
  const existing = store.load(); // corrupt throws, file untouched
  if (existing === null) {
    store.save(checkpoint);
    return Object.freeze({ checkpoint, updated: true,
      journalRecovery });
  }
  // Rotation: existing checkpoint may verify under the new signer or
  // a listed previous key; either way it is the monotonic floor and
  // the refreshed checkpoint is saved under the new signer.
  const signedByNew = verifyReleaseAuditEpochAnchorCheckpoint(
    existing, signer.publicKey);
  if (existing.kind !== 'zion-release-audit-epoch-anchor' ||
      (!signedByNew && !verifyReleaseAuditEpochAnchorCheckpoint(
        existing, previousAnchorPublicKeys)) ||
      existing.subject !== subject)
    throw corrupt('release audit epoch anchor checkpoint file mismatch');
  if (epoch < existing.epoch ||
      (epoch === existing.epoch && count < existing.count))
    throw Object.assign(
      new Error('release audit epoch anchor refresh would lower floor'),
      { code: 'ZION_WITNESS_ANCHOR_DOWNGRADE' });
  if (epoch === existing.epoch && count === existing.count && signedByNew)
    return Object.freeze({ checkpoint: existing, updated: false,
      journalRecovery });
  store.save(checkpoint);
  return Object.freeze({ checkpoint, updated: true, journalRecovery });
}
