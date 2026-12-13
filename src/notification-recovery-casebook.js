import { closeSync, fsyncSync, lstatSync, linkSync, mkdirSync, openSync, opendirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { join, resolve } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';

const MAX_ENTRY_BYTES = 2_200_000;
const MAX_ENTRIES = 100_000;
const ENTRY_RE = /^case-[a-f0-9-]{36}\.json$/i;
const digest = value => createHash('sha256').update(value).digest('hex');
function syncDirectory(path) { const fd = openSync(path, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } }
function validateReport(report) {
  if (!report || typeof report !== 'object' || report.schemaVersion !== 1 || report.mode !== 'read-only-no-retry' ||
      report.automaticResendsPerformed !== 0 || report.recordsMutated !== false || !report.counts ||
      !Number.isSafeInteger(report.counts.before) || !Number.isSafeInteger(report.counts.restored) ||
      !Array.isArray(report.missingAfterRestore) || !Array.isArray(report.deliveryStateRegressions) ||
      !Array.isArray(report.needsProviderReconciliation) || !Array.isArray(report.unresolved)) {
    throw Object.assign(new TypeError('Invalid notification recovery reconciliation report'), { code: 'NOTIFICATION_CASEBOOK_INVALID_REPORT' });
  }
  const raw = JSON.stringify(report);
  if (raw.length > 2_000_000) throw Object.assign(new RangeError('Reconciliation report exceeds size limit'), { code: 'NOTIFICATION_CASEBOOK_REPORT_TOO_LARGE' });
  return raw;
}

/** Local, append-only casebook for integrity-checked reconciliation reports. It does not retry delivery. */
export class NotificationRecoveryCasebook {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['directory', 'maxEntries'].includes(k))) throw new TypeError('Unknown casebook option');
    const { directory, maxEntries = MAX_ENTRIES } = options;
    if (typeof directory !== 'string' || !directory.trim()) throw new TypeError('Casebook directory is required');
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > MAX_ENTRIES) throw new TypeError('Casebook maxEntries must be an integer from 1 to 100000');
    this.directory = resolve(directory);
    this.maxEntries = maxEntries;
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

  save(report, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => k !== 'caseId')) throw new TypeError('Unknown casebook save option');
    const { caseId = randomUUID() } = options;
    if (typeof caseId !== 'string' || !/^[a-f0-9-]{36}$/i.test(caseId)) throw new TypeError('Invalid case ID');
    const reportJson = validateReport(report);
    const reportSha256 = digest(reportJson);
    const envelope = { schemaVersion: 1, caseId, createdAt: new Date().toISOString(), reportSha256, report: JSON.parse(reportJson) };
    const content = `${JSON.stringify(envelope, null, 2)}\n`;
    // Mirror the read ceiling on write: pretty-printing can expand a report
    // that passes the raw 2M-char cap (e.g. many small array entries) past
    // the 2.2M-byte entry limit, and one such entry would brick read/list.
    if (Buffer.byteLength(content, 'utf8') > MAX_ENTRY_BYTES) {
      throw Object.assign(new RangeError('Casebook entry exceeds size limit'), { code: 'NOTIFICATION_CASEBOOK_REPORT_TOO_LARGE' });
    }
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const stat = lstatSync(this.directory);
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw Object.assign(new Error('Casebook path must be a real directory'), { code: 'NOTIFICATION_CASEBOOK_UNSAFE_DIRECTORY' });
    // Mirror the list() record ceiling on write: list() refuses a directory
    // over the ceiling and there is no removal API, so the crossing save
    // would brick listing permanently. Fail here, before any temp file.
    if (this.#countEntries() >= this.maxEntries) {
      throw Object.assign(new Error('Casebook directory exceeds record limit'), { code: 'NOTIFICATION_CASEBOOK_DIRECTORY_TOO_LARGE' });
    }
    const target = join(this.directory, `case-${caseId}.json`);
    const temp = join(this.directory, `.case-${caseId}.${randomUUID()}.tmp`);
    let fd;
    try {
      fd = openSync(temp, 'wx', 0o600);
      writeFileSync(fd, content, 'utf8'); fsyncSync(fd); closeSync(fd); fd = undefined;
      // Hard-link publication is atomic and fails if the target already exists.
      try { linkSync(temp, target); }
      catch (error) { if (error?.code === 'EEXIST') throw Object.assign(new Error('Case ID already exists'), { code: 'NOTIFICATION_CASEBOOK_DUPLICATE_CASE' }); throw error; }
      unlinkSync(temp); syncDirectory(this.directory);
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      try { unlinkSync(temp); } catch {}
      throw error;
    }
    return Object.freeze({ caseId, path: target, reportSha256, status: 'saved' });
  }

  read(caseId) {
    if (typeof caseId !== 'string' || !/^[a-f0-9-]{36}$/i.test(caseId)) throw new TypeError('Invalid case ID');
    const path = join(this.directory, `case-${caseId}.json`);
    let stat;
    try { stat = lstatSync(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
    if (stat.isSymbolicLink() || !stat.isFile()) throw Object.assign(new Error('Casebook entries must be regular files'), { code: 'NOTIFICATION_CASEBOOK_UNSAFE_FILE' });
    // Size gate before parse (report cap is 2M chars; envelope overhead is
    // small) and a closed envelope shape (AUDIT_CURRENT_ZION P2-17).
    if (stat.size > MAX_ENTRY_BYTES) throw Object.assign(new Error('Casebook entry exceeds size limit'), { code: 'NOTIFICATION_CASEBOOK_REPORT_TOO_LARGE' });
    const envelope = JSON.parse(readBoundedFileSync(path, MAX_ENTRY_BYTES).toString('utf8'));
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) ||
        Object.keys(envelope).length !== 5 ||
        !['schemaVersion', 'caseId', 'createdAt', 'reportSha256', 'report'].every(k => Object.hasOwn(envelope, k)) ||
        envelope.schemaVersion !== 1 || envelope.caseId !== caseId ||
        typeof envelope.createdAt !== 'string' || !/^[a-f0-9]{64}$/.test(envelope.reportSha256 ?? '')) {
      throw Object.assign(new Error('Invalid casebook envelope'), { code: 'NOTIFICATION_CASEBOOK_INVALID_ENVELOPE' });
    }
    const raw = JSON.stringify(envelope.report);
    if (digest(raw) !== envelope.reportSha256) throw Object.assign(new Error('Casebook report integrity check failed'), { code: 'NOTIFICATION_CASEBOOK_INTEGRITY_FAILURE' });
    validateReport(envelope.report);
    return Object.freeze({ ...envelope, path });
  }

  list() {
    let stat;
    try { stat = lstatSync(this.directory); } catch (error) { if (error?.code === 'ENOENT') return []; throw error; }
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw Object.assign(new Error('Casebook path must be a real directory'), { code: 'NOTIFICATION_CASEBOOK_UNSAFE_DIRECTORY' });
    const names = [];
    const directory = opendirSync(this.directory);
    try {
      let scanned = 0;
      for (let entry = directory.readSync(); entry; entry = directory.readSync()) {
        scanned += 1;
        if (scanned > 1_000_000) throw Object.assign(new Error('Casebook directory exceeds scan limit'), { code: 'NOTIFICATION_CASEBOOK_DIRECTORY_TOO_LARGE' });
        if (ENTRY_RE.test(entry.name)) {
          names.push(entry.name);
          if (names.length > this.maxEntries) throw Object.assign(new Error('Casebook directory exceeds record limit'), { code: 'NOTIFICATION_CASEBOOK_DIRECTORY_TOO_LARGE' });
        }
      }
    } finally { directory.closeSync(); }
    return names.map(name => this.read(name.slice(5, -5))).filter(Boolean)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }
}
