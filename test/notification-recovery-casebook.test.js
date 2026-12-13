import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NotificationRecoveryCasebook } from '../src/notification-recovery-casebook.js';

const report = () => ({ schemaVersion: 1, generatedAt: new Date().toISOString(), mode: 'read-only-no-retry',
  counts: { before: 1, restored: 1, missingAfterRestore: 0, deliveryStateRegressions: 0, needsProviderReconciliation: 1,
    providerVerifiedDelivered: 0, providerVerifiedNotDelivered: 0, unresolved: 1 },
  missingAfterRestore: [], deliveryStateRegressions: [], needsProviderReconciliation: ['n1'],
  providerVerifiedDelivered: [], providerVerifiedNotDelivered: [], unresolved: ['n1'],
  automaticResendsPerformed: 0, recordsMutated: false });
const id = 'a0000000-0000-4000-8000-000000000001';

test('casebook persists reports and verifies their digest on read/list', () => {
  const directory = mkdtempSync(join(tmpdir(), 'zion-casebook-'));
  const book = new NotificationRecoveryCasebook({ directory });
  const saved = book.save(report(), { caseId: id });
  assert.equal(saved.status, 'saved');
  const loaded = book.read(id);
  assert.equal(loaded.reportSha256, saved.reportSha256);
  assert.equal(loaded.report.mode, 'read-only-no-retry');
  assert.equal(book.list().length, 1);
});

test('casebook refuses duplicate case IDs without replacing the first report', () => {
  const directory = mkdtempSync(join(tmpdir(), 'zion-casebook-'));
  const book = new NotificationRecoveryCasebook({ directory });
  book.save(report(), { caseId: id });
  const original = readFileSync(join(directory, `case-${id}.json`), 'utf8');
  assert.throws(() => book.save(report(), { caseId: id }), error => error.code === 'NOTIFICATION_CASEBOOK_DUPLICATE_CASE');
  assert.equal(readFileSync(join(directory, `case-${id}.json`), 'utf8'), original);
});

test('casebook detects report tampering', () => {
  const directory = mkdtempSync(join(tmpdir(), 'zion-casebook-'));
  const book = new NotificationRecoveryCasebook({ directory });
  book.save(report(), { caseId: id });
  const path = join(directory, `case-${id}.json`);
  const envelope = JSON.parse(readFileSync(path, 'utf8'));
  envelope.report.unresolved = [];
  writeFileSync(path, JSON.stringify(envelope));
  assert.throws(() => book.read(id), error => error.code === 'NOTIFICATION_CASEBOOK_INTEGRITY_FAILURE');
});

test('casebook refuses on write a report whose pretty-printed entry would exceed the read ceiling', () => {
  const directory = mkdtempSync(join(tmpdir(), 'zion-casebook-'));
  const book = new NotificationRecoveryCasebook({ directory });
  // Raw JSON is ~800k chars (under the 2M report cap), but indenting
  // 400k small array entries expands the entry past the 2.2M-byte read
  // limit; saving it would brick read/list for the whole casebook.
  const bloated = { ...report(), unresolved: Array(400_000).fill(0) };
  assert.ok(JSON.stringify(bloated).length < 2_000_000);
  assert.throws(() => book.save(bloated, { caseId: id }),
    error => error.code === 'NOTIFICATION_CASEBOOK_REPORT_TOO_LARGE');
  assert.equal(book.read(id), null);
  assert.deepEqual(book.list(), []);
  // A large report whose entry still fits must save and read back.
  const fitting = { ...report(), unresolved: Array(200_000).fill(0) };
  assert.equal(book.save(fitting, { caseId: id }).status, 'saved');
  assert.equal(book.read(id).report.unresolved.length, 200_000);
  assert.equal(book.list().length, 1);
});

test('casebook refuses symbolic-link entries and reports with retry side effects', () => {
  const directory = mkdtempSync(join(tmpdir(), 'zion-casebook-'));
  const book = new NotificationRecoveryCasebook({ directory });
  assert.throws(() => book.save({ ...report(), automaticResendsPerformed: 1 }), error => error.code === 'NOTIFICATION_CASEBOOK_INVALID_REPORT');
  const target = join(directory, `case-${id}.json`);
  symlinkSync(join(directory, 'missing-target'), target);
  assert.throws(() => book.read(id), error => error.code === 'NOTIFICATION_CASEBOOK_UNSAFE_FILE');
});

test('casebook refuses on write the entry that would cross the list record ceiling', () => {
  const directory = mkdtempSync(join(tmpdir(), 'zion-casebook-'));
  const book = new NotificationRecoveryCasebook({ directory, maxEntries: 2 });
  const id2 = 'a0000000-0000-4000-8000-000000000002';
  const id3 = 'a0000000-0000-4000-8000-000000000003';
  book.save(report(), { caseId: id });
  book.save(report(), { caseId: id2 });
  // list() refuses directories over the record ceiling and there is no
  // removal API, so the crossing save must fail instead of bricking list().
  assert.throws(() => book.save(report(), { caseId: id3 }),
    error => error.code === 'NOTIFICATION_CASEBOOK_DIRECTORY_TOO_LARGE');
  assert.equal(book.read(id3), null);
  assert.equal(book.list().length, 2);
  assert.throws(() => new NotificationRecoveryCasebook({ directory, maxEntries: 0 }), TypeError);
  assert.throws(() => new NotificationRecoveryCasebook({ directory, maxEntries: 100_001 }), TypeError);
});

test('casebook refuses extra presented option/save fields', () => {
  for (const extra of [{ extra: 1 }, { [Symbol('x')]: 1 }]) {
    assert.throws(() => new NotificationRecoveryCasebook({ directory: '/tmp/casebook', ...extra }), /Unknown casebook option/);
  }
  const hidden = { directory: '/tmp/casebook' }; Object.defineProperty(hidden, 'hidden', { value: 1 });
  assert.throws(() => new NotificationRecoveryCasebook(hidden), /Unknown casebook option/);
  const book = new NotificationRecoveryCasebook({ directory: '/tmp/casebook' });
  assert.throws(() => book.save(report(), { extra: 1 }), /Unknown casebook save option/);
  assert.throws(() => book.save(report(), { [Symbol('x')]: 1 }), /Unknown casebook save option/);
});
