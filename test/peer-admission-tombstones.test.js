import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerIntroductionVoucher } from '../src/peer-introduction-vouchers.js';
import { PeerAdmissionController } from '../src/peer-admission-controller.js';

function setup(options = {}) {
  const a = createNodeIdentity(), b = createNodeIdentity();
  const subject = createNodeIdentity();
  const vouchers = [a, b].map(issuerIdentity =>
    createPeerIntroductionVoucher({ issuerIdentity, subjectNodeId: subject.nodeId }));
  let state = null;
  const config = { trustedIssuerNodeIds: [a.nodeId, b.nodeId], threshold: 2,
    capacityProvider: async () => ({ activePeers: 1, maxPeers: 10, storageHeadroomRatio: 0.5 }),
    stateStore: { load: () => state, save: next => { state = structuredClone(next); } },
    ...options };
  return { controller: new PeerAdmissionController(config), a, b, subject, vouchers, config };
}

test('revoked subject/issuer refused unconsumed; default off admits', async () => {
  const plain = setup();
  assert.equal((await plain.controller.admit({ subjectNodeId: plain.subject.nodeId, vouchers: plain.vouchers })).ok, true);

  const subj = setup(); subj.controller.revokePeer(subj.subject.nodeId);
  assert.deepEqual(await subj.controller.admit({ subjectNodeId: subj.subject.nodeId, vouchers: subj.vouchers }),
    { ok: false, reason: 'subject-revoked' });
  assert.deepEqual(subj.controller.snapshot(), { consumedInvitations: 0, admittedPeers: 0 });

  const iss = setup({ revokedNodeIds: [] });
  iss.controller.revokePeer(iss.a.nodeId); // trusted but tombstoned: 1 < threshold 2
  assert.equal((await iss.controller.admit({ subjectNodeId: iss.subject.nodeId, vouchers: iss.vouchers })).reason,
    'insufficient-valid-invitations');
  assert.deepEqual(iss.controller.snapshot(), { consumedInvitations: 0, admittedPeers: 0 });
});

test('revoke after admission drops isAdmitted; live Set honored; invalid throws', async () => {
  const live = new Set(); const x = setup({ revokedNodeIds: live });
  assert.equal((await x.controller.admit({ subjectNodeId: x.subject.nodeId, vouchers: x.vouchers })).ok, true);
  assert.equal(x.controller.isAdmitted(x.subject.nodeId), true);
  assert.equal(x.controller.revokePeer(x.subject.nodeId), true);
  assert.equal(x.controller.isAdmitted(x.subject.nodeId), false);
  assert.equal((await x.controller.admit({ subjectNodeId: x.subject.nodeId, vouchers: x.vouchers })).reason, 'subject-revoked');
  const y = setup({ revokedNodeIds: live }); live.add(y.subject.nodeId);
  assert.equal((await y.controller.admit({ subjectNodeId: y.subject.nodeId, vouchers: y.vouchers })).reason, 'subject-revoked');
  assert.throws(() => setup({ revokedNodeIds: ['nope'] }), TypeError);
  assert.throws(() => x.controller.revokePeer('nope'), TypeError);
});

test('revocation during capacity await wins, nothing consumed', async () => {
  let release; const gate = new Promise(r => { release = r; });
  const x = setup({ capacityProvider: async () => { await gate;
    return { activePeers: 1, maxPeers: 10, storageHeadroomRatio: 0.5 }; } });
  const pending = x.controller.admit({ subjectNodeId: x.subject.nodeId, vouchers: x.vouchers });
  x.controller.revokePeer(x.subject.nodeId); release();
  assert.equal((await pending).reason, 'subject-revoked');
  assert.deepEqual(x.controller.snapshot(), { consumedInvitations: 0, admittedPeers: 0 });
});
