import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerIntroductionVoucher, verifyPeerIntroductionVouchers } from '../src/peer-introduction-vouchers.js';

const setup = () => {
  const a = createNodeIdentity(), b = createNodeIdentity(), subject = createNodeIdentity();
  const vouchers = [a, b].map((issuerIdentity, i) => createPeerIntroductionVoucher({
    issuerIdentity, subjectNodeId: subject.nodeId, issuedAt: 1000, expiresAt: 5000,
    nonce: String(i + 1).repeat(32) }));
  const check = extra => verifyPeerIntroductionVouchers({ subjectNodeId: subject.nodeId,
    vouchers, trustedIssuerNodeIds: [a.nodeId, b.nodeId], threshold: 2, now: 2000, ...extra });
  return { a, b, subject, check };
};

test('revoked issuer never counts, even when trusted; absent seed unchanged', () => {
  const { a, check } = setup();
  assert.equal(check({}).ok, true);
  const r = check({ revokedNodeIds: [a.nodeId] });
  assert.equal(r.ok, false); assert.equal(r.trustedIntroductions, 1);
});

test('revoked subject refused; live Set adds take effect between calls', () => {
  const { b, subject, check } = setup();
  assert.deepEqual(check({ revokedNodeIds: [subject.nodeId] }),
    { ok: false, reason: 'subject-revoked', trustedIntroductions: 0 });
  const live = new Set();
  assert.equal(check({ revokedNodeIds: live }).ok, true);
  live.add(b.nodeId);
  assert.equal(check({ revokedNodeIds: live }).ok, false);
});

test('malformed seed fails closed as invalid-input', () => {
  const { a, check } = setup();
  for (const bad of ['x', 42, [42], ['not-an-id'], [a.nodeId, null],
    Array(4097).fill(a.nodeId), new Set(['nope'])]) {
    const r = check({ revokedNodeIds: bad });
    assert.equal(r.ok, false); assert.equal(r.reason, 'invalid-input');
    assert.equal(r.trustedIntroductions, 0);
  }
});
