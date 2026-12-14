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
// inside. Single-process only: atomic rename is not a cross-process
// lock.
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, openSync, renameSync,
  unlinkSync, writeFileSync } from 'node:fs';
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

export function createReleaseAuditStateFileStore(path,
    { maxBytes = 4 * 1024 * 1024 } = {}) {
  if (typeof path !== 'string' || !path.trim() ||
      !Number.isSafeInteger(maxBytes) || maxBytes < 1024 ||
      maxBytes > 64 * 1024 * 1024)
    throw new TypeError('invalid release audit state file store');
  const file = resolve(path);
  // Baseline: checksum (or null for absent) last loaded/saved by
  // THIS store; undefined until first load/save (blind first save
  // keeps anchor-minting semantics). Once known, save refuses to
  // overwrite an externally changed/deleted/created file instead of
  // silently lost-updating a newer state (conflict detection, not a
  // lock: check-then-rename still has a race window, see docs).
  let baseline;
  const readEnvelope = () => {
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
  };
  return Object.freeze({
    path: file,
    save(state) {
      if (!validStateShape(state))
        throw new TypeError('invalid release audit state');
      const checksum = checksumOf(state);
      const bytes = Buffer.from(JSON.stringify({ v: 1,
        kind: ENVELOPE_KIND, state, checksum }) + '\n');
      if (bytes.length > maxBytes) throw tooLarge();
      if (baseline !== undefined) {
        const current = readEnvelope(); // corrupt throws, no overwrite
        if ((current?.checksum ?? null) !== baseline) throw conflict();
      }
      const dir = dirname(file);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const temp = resolve(dir,
        `.${basename(file)}.${process.pid}.` +
        `${randomBytes(8).toString('hex')}.tmp`);
      let fd;
      try {
        fd = openSync(temp, 'wx', 0o600);
        writeFileSync(fd, bytes);
        fsyncSync(fd);
        closeSync(fd); fd = undefined;
        renameSync(temp, file);
        const dirFd = openSync(dir, 'r');
        try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
      } catch (error) {
        if (fd !== undefined) { try { closeSync(fd); } catch {} }
        try { unlinkSync(temp); } catch {}
        throw error;
      }
      baseline = checksum;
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

// File-backed guard/attester wiring: load state + anchor checkpoint
// files, construct with floors, auto-persist after every advance.
// A configured anchor file that is missing/corrupt throws (never
// silently unanchored); a persist failure withholds the fresh
// verdict / signature and rolls the in-memory state back to the
// pre-state, so a retry after recovery is not burned as replay.

const storeFor = (statePath, store, maxBytes) => {
  if ((statePath == null) === (store == null) ||
      (store != null && (typeof store.load !== 'function' ||
        typeof store.save !== 'function')))
    throw new TypeError('invalid release audit state file store');
  return store ?? createReleaseAuditStateFileStore(statePath, { maxBytes });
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
      maxBytes = undefined } = {}) {
  if (!Array.isArray(anchorPaths) ||
      (anchorPaths.length > 0) !==
        (anchorPublicKey !== null || anchorPublicKeys !== null))
    throw new TypeError('invalid release audit guard file options');
  const stateStore = storeFor(statePath, store, maxBytes);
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
        return { ...result, valid: false, fresh: false,
          error: error?.code === 'ZION_WITNESS_STATE_CONFLICT'
            ? 'state-conflict' : 'state-persist-failed' };
      }
      return result;
    },
  });
}

export function openReleaseAuditAttesterFile(
    { statePath = null, store = null, anchorPath = null,
      anchorPublicKey = null, anchorPublicKeys = null, cosigner,
      requireEpochNonce = undefined, maxHeadsPerEpoch = undefined,
      maxBytes = undefined } = {}) {
  if ((anchorPath !== null) !==
      (anchorPublicKey !== null || anchorPublicKeys !== null))
    throw new TypeError('invalid release audit attester file options');
  const stateStore = storeFor(statePath, store, maxBytes);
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
      previousAnchorPublicKeys = [], maxBytes = undefined } = {}) {
  if (!Array.isArray(previousAnchorPublicKeys) ||
      previousAnchorPublicKeys.length > 16)
    throw new TypeError('invalid release audit epoch anchor refresh');
  const checkpoint = createReleaseAuditEpochAnchorCheckpoint(
    { signer, subject, epoch, count }); // validates signer/fields
  const store = createReleaseAuditStateFileStore(anchorPath, { maxBytes });
  const existing = store.load(); // corrupt throws, file untouched
  if (existing === null) {
    store.save(checkpoint);
    return Object.freeze({ checkpoint, updated: true });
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
    return Object.freeze({ checkpoint: existing, updated: false });
  store.save(checkpoint);
  return Object.freeze({ checkpoint, updated: true });
}
