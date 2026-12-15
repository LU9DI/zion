import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapManifest } from '../src/bootstrap-manifest.js';
import { createOperatorKeyTransition, createOperatorKeyRevocation,
  resolveOperatorKeyChain, verifyBootstrapManifestWithLifecycle }
  from '../src/bootstrap-key-lifecycle.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

const NETWORK = 'c'.repeat(64);
const H = 3_600_000;
const manifestAt = (operator, seed, issuedAt) => createBootstrapManifest({
  operatorIdentity: operator, networkId: NETWORK, issuedAt,
  allowPrivateAddresses: true,
  announcements: [createPeerAnnouncement({ identity: seed,
    host: '203.0.113.10', port: 7001, issuedAt })] });
const verify = (manifest, pin, extra = {}) =>
  verifyBootstrapManifestWithLifecycle(manifest,
    { pinnedOperatorNodeId: pin, networkId: NETWORK,
      allowPrivateAddresses: true, ...extra });

test('rotation: successor signs, predecessor only inside overlap window', () => {
  const base = Date.now();
  const oldOp = createNodeIdentity(); const newOp = createNodeIdentity();
  const seed = createNodeIdentity();
  const transition = createOperatorKeyTransition({ fromIdentity: oldOp,
    toIdentity: newOp, networkId: NETWORK,
    effectiveAt: base - H, overlapMs: 2 * H });
  const opts = { transitions: [transition], now: base };

  const byNew = verify(manifestAt(newOp, seed, base), oldOp.nodeId, opts);
  assert.equal(byNew.ok, true);
  assert.equal(byNew.operatorNodeId, newOp.nodeId);
  assert.equal(byNew.currentOperatorNodeId, newOp.nodeId);
  // Overlap: predecessor manifest still accepted until base+H.
  assert.equal(verify(manifestAt(oldOp, seed, base), oldOp.nodeId, opts).ok, true);
  // After overlap the predecessor is expired even with a fresh manifest.
  assert.equal(verify(manifestAt(oldOp, seed, base + 2 * H), oldOp.nodeId,
    { transitions: [transition], now: base + 2 * H }).reason,
    'operator-key-expired');
  // Successor cannot sign before its effective time.
  assert.equal(verify(manifestAt(newOp, seed, base - 2 * H), oldOp.nodeId,
    { transitions: [transition], now: base - 2 * H }).reason,
    'operator-key-not-yet-valid');
  // Without the transition the successor is simply not pinned.
  assert.equal(verify(manifestAt(newOp, seed, base), oldOp.nodeId,
    { now: base }).reason, 'operator-not-pinned');
});

test('forged, spliced, cyclic and wrong-network transitions fail closed', () => {
  const base = Date.now();
  const oldOp = createNodeIdentity(); const newOp = createNodeIdentity();
  const attacker = createNodeIdentity(); const seed = createNodeIdentity();
  const good = createOperatorKeyTransition({ fromIdentity: oldOp,
    toIdentity: newOp, networkId: NETWORK, effectiveAt: base - H });
  const manifest = manifestAt(newOp, seed, base);
  const attempt = transitions => verify(manifest, oldOp.nodeId,
    { transitions, now: base });

  // Attacker appoints itself but claims the predecessor is the pin.
  const forged = { ...createOperatorKeyTransition({ fromIdentity: attacker,
      toIdentity: attacker === newOp ? oldOp : newOp, networkId: NETWORK,
      effectiveAt: base - H }),
    fromNodeId: oldOp.nodeId, fromPublicKeyPem: oldOp.publicKeyPem };
  assert.equal(attempt([forged]).reason, 'invalid-transition-signature');
  // Successor acceptance cannot be fabricated by the predecessor alone.
  assert.equal(attempt([{ ...good, toSignature: good.fromSignature }]).reason,
    'invalid-transition-signature');
  // Tampered overlap breaks both signatures.
  assert.equal(attempt([{ ...good,
    predecessorValidUntil: good.predecessorValidUntil + H }]).ok, false);
  // Sequence splice / wrong network / extra fields.
  assert.equal(attempt([{ ...good, sequence: 2 }]).reason, 'broken-chain');
  assert.equal(attempt([createOperatorKeyTransition({ fromIdentity: oldOp,
    toIdentity: newOp, networkId: 'd'.repeat(64),
    effectiveAt: base - H })]).reason, 'wrong-network');
  assert.equal(attempt([{ ...good, extra: 1 }]).reason, 'invalid-transition');
  // Cycle back to the pinned key is refused.
  const back = createOperatorKeyTransition({ fromIdentity: newOp,
    toIdentity: oldOp, networkId: NETWORK, sequence: 2, effectiveAt: base });
  assert.equal(attempt([good, back]).reason, 'broken-chain');
  // Chain length is bounded.
  assert.equal(resolveOperatorKeyChain({ pinnedOperatorNodeId: oldOp.nodeId,
    networkId: NETWORK, transitions: Array(9).fill(good), now: base }).reason,
    'invalid-chain');
});

test('revocation kills the key and its descendants; strangers cannot revoke', () => {
  const base = Date.now();
  const oldOp = createNodeIdentity(); const newOp = createNodeIdentity();
  const newerOp = createNodeIdentity(); const stranger = createNodeIdentity();
  const seed = createNodeIdentity();
  const transitions = [
    createOperatorKeyTransition({ fromIdentity: oldOp, toIdentity: newOp,
      networkId: NETWORK, effectiveAt: base - 2 * H, overlapMs: 0 }),
    createOperatorKeyTransition({ fromIdentity: newOp, toIdentity: newerOp,
      networkId: NETWORK, sequence: 2, effectiveAt: base - H, overlapMs: 0 })];
  const manifest = manifestAt(newerOp, seed, base);
  const attempt = revocations => verify(manifest, oldOp.nodeId,
    { transitions, revocations, now: base });
  assert.equal(attempt([]).ok, true);

  // Ancestor revokes the middle key: the descendant dies with it.
  assert.equal(attempt([createOperatorKeyRevocation({ signerIdentity: oldOp,
    revokedNodeId: newOp.nodeId, networkId: NETWORK, revokedAt: base })]).reason,
    'operator-key-revoked');
  // Self-revocation of the current key.
  assert.equal(attempt([createOperatorKeyRevocation({ signerIdentity: newerOp,
    revokedNodeId: newerOp.nodeId, networkId: NETWORK, revokedAt: base })]).reason,
    'operator-key-revoked');
  // A stranger, a descendant revoking an ancestor, and tampering all fail.
  assert.equal(attempt([createOperatorKeyRevocation({ signerIdentity: stranger,
    revokedNodeId: newerOp.nodeId, networkId: NETWORK, revokedAt: base })]).reason,
    'revocation-outside-chain');
  assert.equal(attempt([createOperatorKeyRevocation({ signerIdentity: newerOp,
    revokedNodeId: oldOp.nodeId, networkId: NETWORK, revokedAt: base })]).reason,
    'revocation-outside-chain');
  const rev = createOperatorKeyRevocation({ signerIdentity: oldOp,
    revokedNodeId: newerOp.nodeId, networkId: NETWORK, revokedAt: base });
  assert.equal(attempt([{ ...rev, revokedAt: base - H }]).reason,
    'invalid-revocation-signature');
});

test('joinFromManifest E2E: rotated successor joins, revoked successor dials nothing', async t => {
  const oldOp = createNodeIdentity(); const newOp = createNodeIdentity();
  const idB = createNodeIdentity(); const idC = createNodeIdentity();
  const node = identity => createBootstrapNode({ identity,
    bookOptions: { allowPrivateAddresses: true } });
  const nodeC = node(idC); const addrC = await nodeC.listen();
  t.after(() => nodeC.close());
  const nodeB = node(idB);
  nodeB.book.add(createPeerAnnouncement({ identity: idC, host: '127.0.0.1',
    port: addrC.port }), { source: 'bootstrap' });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());

  const transition = createOperatorKeyTransition({ fromIdentity: oldOp,
    toIdentity: newOp, networkId: NETWORK,
    effectiveAt: Date.now() - H, overlapMs: 0 });
  const manifest = createBootstrapManifest({ operatorIdentity: newOp,
    networkId: NETWORK, allowPrivateAddresses: true,
    announcements: [createPeerAnnouncement({ identity: idB,
      host: '127.0.0.1', port: addrB.port })] });
  const pin = { pinnedOperatorNodeId: oldOp.nodeId, networkId: NETWORK,
    operatorTransitions: [transition], timeoutMs: 2000 };

  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());
  const joined = await nodeA.joinFromManifest(manifest, pin);
  assert.equal(joined.ok, true);
  assert.equal(joined.operatorNodeId, newOp.nodeId);
  assert.equal(nodeA.book.get(idC.nodeId).port, addrC.port);

  const nodeD = node(createNodeIdentity()); t.after(() => nodeD.close());
  const refused = await nodeD.joinFromManifest(manifest, { ...pin,
    operatorRevocations: [createOperatorKeyRevocation({
      signerIdentity: oldOp, revokedNodeId: newOp.nodeId,
      networkId: NETWORK })] });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'operator-key-revoked');
  assert.equal(nodeD.book.size, 0, 'revoked operator must not seed or dial');
});
