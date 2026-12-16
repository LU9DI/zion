import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NotificationRecoveryCasebook } from '../src/notification-recovery-casebook.js';
import { NotificationRecoveryApprovalWorkflow } from '../src/notification-recovery-approval.js';

const caseId = 'a0000000-0000-4000-8000-000000000001';
const decisionId = 'b0000000-0000-4000-8000-000000000001';
const report = () => ({ schemaVersion: 1, generatedAt: new Date().toISOString(), mode: 'read-only-no-retry',
  counts: { before: 1, restored: 1, missingAfterRestore: 0, deliveryStateRegressions: 0, needsProviderReconciliation: 1, providerVerifiedDelivered: 0, providerVerifiedNotDelivered: 0, unresolved: 1 },
  missingAfterRestore: [], deliveryStateRegressions: [], needsProviderReconciliation: ['n1'], providerVerifiedDelivered: [], providerVerifiedNotDelivered: [], unresolved: ['n1'], automaticResendsPerformed: 0, recordsMutated: false });
function setup(revokedApproverIds) {
  const root = mkdtempSync(join(tmpdir(), 'zion-approval-tombstone-'));
  const casebook = new NotificationRecoveryCasebook({ directory: join(root, 'cases') });
  const saved = casebook.save(report(), { caseId });
  const workflow = new NotificationRecoveryApprovalWorkflow({ casebook, directory: join(root, 'decisions'), revokedApproverIds });
  return { root, casebook, saved, workflow };
}
const request = saved => ({ caseId, expectedReportSha256: saved.reportSha256, action: 'authorize_manual_retry', approver: 'operator:test', rationale: 'Provider evidence reviewed; manual retry may be considered.', decisionId });

test('seeded revoked approver cannot record a decision (raw and trimmed), nothing written', () => {
  const { workflow, saved, root } = setup(['operator:test']);
  assert.throws(() => workflow.approve(request(saved)), e => e.code === 'NOTIFICATION_APPROVAL_APPROVER_REVOKED');
  assert.throws(() => workflow.approve({ ...request(saved), approver: ' operator:test ' }), e => e.code === 'NOTIFICATION_APPROVAL_APPROVER_REVOKED');
  assert.equal(existsSync(join(root, 'decisions')), false);
  // Other approvers unaffected.
  assert.equal(workflow.approve({ ...request(saved), approver: 'operator:other' }).status, 'recorded');
});

test('live Set add invalidates a previously recorded decision in read/list', () => {
  const live = new Set();
  const { workflow, saved } = setup(live);
  workflow.approve(request(saved));
  assert.equal(workflow.read(decisionId).approvalValid, true);
  live.add('operator:test');
  const decision = workflow.read(decisionId);
  assert.equal(decision.status, 'revoked-invalidated');
  assert.equal(decision.approvalValid, false);
  assert.equal(workflow.list()[0].approvalValid, false);
  assert.throws(() => workflow.approve({ ...request(saved), decisionId: 'b0000000-0000-4000-8000-000000000002' }),
    e => e.code === 'NOTIFICATION_APPROVAL_APPROVER_REVOKED');
});

test('invalid seeds fail closed at construction; absent seed keeps previous behavior', () => {
  const { casebook, root, saved } = setup(undefined);
  for (const bad of ['operator:test', [42], [''], ['x'.repeat(201)], ['a\nb'], Array(4097).fill('operator:x')]) {
    assert.throws(() => new NotificationRecoveryApprovalWorkflow({ casebook, directory: join(root, 'd'), revokedApproverIds: bad }), TypeError);
  }
  const plain = new NotificationRecoveryApprovalWorkflow({ casebook, directory: join(root, 'decisions') });
  assert.equal(plain.approve(request(saved)).status, 'recorded');
  assert.equal(plain.read(decisionId).approvalValid, true);
});
