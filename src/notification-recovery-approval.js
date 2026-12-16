import { closeSync, fsyncSync, lstatSync, linkSync, mkdirSync, openSync, opendirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { join, resolve } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const ID_RE = /^[a-f0-9-]{36}$/i;
const ACTIONS = new Set(['keep_pending', 'investigate', 'authorize_manual_retry']);
const MAX_ENTRIES = 100_000;
const ENTRY_RE = /^decision-[a-f0-9-]{36}\.json$/i;
function fail(code, message) { return Object.assign(new Error(message), { code }); }
function syncDirectory(path) { const fd = openSync(path, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } }
function assertDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw fail('NOTIFICATION_APPROVAL_UNSAFE_DIRECTORY', 'Approval directory must be a real directory');
}

/** Durable, append-only operator decisions bound to the exact case report digest. Never executes delivery. */
export class NotificationRecoveryApprovalWorkflow {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['casebook', 'directory', 'maxEntries', 'revokedApproverIds'].includes(k))) throw new TypeError('Unknown approval option');
    const { casebook, directory, maxEntries = MAX_ENTRIES, revokedApproverIds = null } = options;
    if (!casebook || typeof casebook.read !== 'function') throw new TypeError('A NotificationRecoveryCasebook-compatible instance is required');
    if (typeof directory !== 'string' || !directory.trim()) throw new TypeError('Approval directory is required');
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > MAX_ENTRIES) throw new TypeError('Approval maxEntries must be an integer from 1 to 100000');
    // Optional approver tombstone seed (array snapshot or live Set,
    // docs/notification-approval-tombstone-seed.md): a revoked approver
    // must never record a recovery decision, and prior decisions stop
    // reading as valid. Absent = previous behavior.
    if (revokedApproverIds !== null) {
      const ids = revokedApproverIds instanceof Set ? [...revokedApproverIds] : revokedApproverIds;
      if (!Array.isArray(ids) || ids.length > 4096 ||
          ids.some(id => typeof id !== 'string' || !id.trim() || id.length > 200 || /[\r\n\0]/.test(id))) {
        throw new TypeError('revokedApproverIds must be an array/Set of at most 4096 bounded approver ids');
      }
    }
    this.revokedApproverIds = revokedApproverIds instanceof Set ? revokedApproverIds
      : revokedApproverIds === null ? null : new Set(revokedApproverIds);
    this.casebook = casebook;
    this.directory = resolve(directory);
    this.maxEntries = maxEntries;
  }

  #isRevokedApprover(approver) {
    return typeof approver === 'string' &&
      (this.revokedApproverIds?.has(approver) === true ||
       this.revokedApproverIds?.has(approver.trim()) === true);
  }

  #countEntries() {
    const directory = opendirSync(this.directory);
    try {
      let count = 0;
      for (let entry = directory.readSync(); entry; entry = directory.readSync()) {
        if (ENTRY_RE.test(entry.name)) count += 1;
      }
      return count;
    } finally { directory.closeSync(); }
  }

  approve(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
      Reflect.ownKeys(args).some(k => !['caseId', 'expectedReportSha256', 'action', 'approver', 'rationale', 'decisionId'].includes(k))) throw new TypeError('Unknown approval request field');
    const { caseId, expectedReportSha256, action, approver, rationale, decisionId = randomUUID() } = args;
    if (!ID_RE.test(caseId ?? '') || !ID_RE.test(decisionId ?? '')) throw new TypeError('Invalid case or decision ID');
    if (typeof expectedReportSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(expectedReportSha256)) throw new TypeError('Expected report SHA-256 is required');
    if (!ACTIONS.has(action)) throw new TypeError('Unsupported recovery decision action');
    if (typeof approver !== 'string' || !approver.trim() || approver.length > 200) throw new TypeError('Approver is required');
    if (typeof rationale !== 'string' || rationale.trim().length < 8 || rationale.length > 4000) throw new TypeError('A rationale of 8–4000 characters is required');

    if (this.#isRevokedApprover(approver)) {
      throw fail('NOTIFICATION_APPROVAL_APPROVER_REVOKED', 'Approver is revoked');
    }
    const currentCase = this.casebook.read(caseId);
    if (!currentCase) throw fail('NOTIFICATION_APPROVAL_CASE_NOT_FOUND', 'Reconciliation case does not exist');
    if (currentCase.reportSha256 !== expectedReportSha256) throw fail('NOTIFICATION_APPROVAL_STALE_REPORT', 'Approval does not match the current report digest');

    assertDirectory(this.directory);
    // Mirror the list() record ceiling on write: list() refuses a directory
    // over the ceiling and there is no removal API, so the crossing approve
    // would brick listing permanently. Fail here, before any temp file.
    if (this.#countEntries() >= this.maxEntries) {
      throw fail('NOTIFICATION_APPROVAL_DIRECTORY_TOO_LARGE', 'Approval directory exceeds record limit');
    }
    const record = {
      schemaVersion: 1, decisionId, caseId, reportSha256: expectedReportSha256,
      action, approver: approver.trim(), rationale: rationale.trim(),
      executionPerformed: false, createdAt: new Date().toISOString()
    };
    const body = JSON.stringify(record);
    const envelope = { ...record, decisionSha256: sha256(body) };
    const content = `${JSON.stringify(envelope, null, 2)}\n`;
    const target = join(this.directory, `decision-${decisionId}.json`);
    const temp = join(this.directory, `.decision-${decisionId}.${randomUUID()}.tmp`);
    let fd;
    try {
      fd = openSync(temp, 'wx', 0o600);
      writeFileSync(fd, content, 'utf8'); fsyncSync(fd); closeSync(fd); fd = undefined;
      try { linkSync(temp, target); }
      catch (error) { if (error?.code === 'EEXIST') throw fail('NOTIFICATION_APPROVAL_DUPLICATE_DECISION', 'Decision ID already exists'); throw error; }
      unlinkSync(temp); syncDirectory(this.directory);
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      try { unlinkSync(temp); } catch {}
      throw error;
    }
    return Object.freeze({ ...envelope, path: target, status: 'recorded' });
  }

  read(decisionId) {
    if (!ID_RE.test(decisionId ?? '')) throw new TypeError('Invalid decision ID');
    const path = join(this.directory, `decision-${decisionId}.json`);
    let stat;
    try { stat = lstatSync(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
    if (stat.isSymbolicLink() || !stat.isFile()) throw fail('NOTIFICATION_APPROVAL_UNSAFE_FILE', 'Decision entries must be regular files');
    if (stat.size > 64 * 1024) throw fail('NOTIFICATION_APPROVAL_INTEGRITY_FAILURE', 'Decision record exceeds size limit');
    const record = JSON.parse(readBoundedFileSync(path, 64 * 1024).toString('utf8'));
    const { decisionSha256, ...body } = record ?? {};
    if (!record || typeof record !== 'object' || Array.isArray(record) ||
        Object.keys(record).length !== 10 ||
        !['schemaVersion', 'decisionId', 'caseId', 'reportSha256', 'action', 'approver', 'rationale', 'executionPerformed', 'createdAt', 'decisionSha256'].every(k => Object.hasOwn(record, k)) ||
        record.schemaVersion !== 1 || record.decisionId !== decisionId || !ID_RE.test(record.caseId ?? '') ||
        !/^[a-f0-9]{64}$/.test(record.reportSha256 ?? '') || !ACTIONS.has(record.action) ||
        typeof record.approver !== 'string' || !record.approver.trim() || record.approver.length > 200 ||
        typeof record.rationale !== 'string' || record.rationale.trim().length < 8 || record.rationale.length > 4000 ||
        typeof record.createdAt !== 'string' ||
        record.executionPerformed !== false || sha256(JSON.stringify(body)) !== decisionSha256) {
      throw fail('NOTIFICATION_APPROVAL_INTEGRITY_FAILURE', 'Decision record integrity check failed');
    }
    if (this.#isRevokedApprover(record.approver)) {
      return Object.freeze({ ...record, path, status: 'revoked-invalidated', approvalValid: false });
    }
    const currentCase = this.casebook.read(record.caseId);
    if (!currentCase || currentCase.reportSha256 !== record.reportSha256) {
      return Object.freeze({ ...record, path, status: 'stale-invalidated', approvalValid: false });
    }
    return Object.freeze({ ...record, path, status: 'valid', approvalValid: true });
  }

  list() {
    let stat;
    try { stat = lstatSync(this.directory); } catch (error) { if (error?.code === 'ENOENT') return []; throw error; }
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw fail('NOTIFICATION_APPROVAL_UNSAFE_DIRECTORY', 'Approval directory must be a real directory');
    const names = [];
    const directory = opendirSync(this.directory);
    try {
      let scanned = 0;
      for (let entry = directory.readSync(); entry; entry = directory.readSync()) {
        scanned += 1;
        if (scanned > 1_000_000) throw fail('NOTIFICATION_APPROVAL_DIRECTORY_TOO_LARGE', 'Approval directory exceeds scan limit');
        if (ENTRY_RE.test(entry.name)) {
          names.push(entry.name);
          if (names.length > this.maxEntries) throw fail('NOTIFICATION_APPROVAL_DIRECTORY_TOO_LARGE', 'Approval directory exceeds record limit');
        }
      }
    } finally { directory.closeSync(); }
    return names.map(name => this.read(name.slice(9, -5))).filter(Boolean)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }
}
