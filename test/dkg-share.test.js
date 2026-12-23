// DKG (Feldman VSS) + share-at-rest tests, issue #262 item 3.
// Fresh locally generated material only: the 3 historical seeds are
// absent and are never invented here. Synthetic identities, no
// production credentials, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  createNodeIdentity, createDualNodeIdentity, signPeerMessage,
  signPeerMessageDual,
} from '../src/peer-security.js';
import {
  createDkgDealing, verifyDkgAnnouncement, verifyShareAgainstCommitments,
  finalizeDkg, applyDkgRefresh, reconstructDkgSecret,
  encryptShareForRecipient, decryptShareFromDealer, dkgAnnouncementHash,
  dkgShareRecipient, generateDkgDeliveryKeyPair, SHARE_DELIVERY_PROTOCOL,
  createQualifiedSetAttestation, verifyQualifiedSetAgreement,
  sealShareAtRest, openShareAtRest, withShareAtRest, wipeBuffer,
  DKG_MODP14_PRIME_HEX,
} from '../src/dkg-share.js';

const INDEXES = [1, 2, 3, 4, 5];

test('dkg group: exact RFC 3526 MODP-2048 prime, g=4 in order-q subgroup', () => {
  assert.equal(DKG_MODP14_PRIME_HEX.length, 512);
  const p = BigInt(`0x${DKG_MODP14_PRIME_HEX}`);
  assert.equal(p.toString(2).length, 2048);
  let acc = 1n; let base = 4n; let e = (p - 1n) / 2n;
  while (e > 0n) { if (e & 1n) acc = (acc * base) % p;
    base = (base * base) % p; e >>= 1n; }
  assert.equal(acc, 1n);
});
const THRESHOLD = 3;

function runRound(epoch = 1) {
  const identities = new Map(INDEXES.map((i) => [i, createDualNodeIdentity()]));
  const dealings = new Map(INDEXES.map((dealerIndex) => [dealerIndex,
    createDkgDealing({ epoch, dealerIndex, threshold: THRESHOLD,
      participantIndexes: INDEXES, identity: identities.get(dealerIndex) })]));
  const expectedDealerNodeIds = new Map(INDEXES.map((i) =>
    [i, identities.get(i).nodeId]));
  const expectedDealerHybridIds = new Map(INDEXES.map((i) => [i, {
    mlDsaKeyId: identities.get(i).mlDsaKeyId,
    mlKemKeyId: identities.get(i).mlKemKeyId }]));
  const finalizeFor = (myIndex, mutate = null) => {
    const receivedShares = new Map(INDEXES.map((dealerIndex) =>
      [dealerIndex, dealings.get(dealerIndex).shares.get(myIndex)]));
    if (mutate) mutate(receivedShares);
    return finalizeDkg({ epoch, threshold: THRESHOLD,
      participantIndexes: INDEXES, myIndex,
      announcements: INDEXES.map((i) => dealings.get(i).announcement),
      receivedShares, expectedDealerNodeIds, expectedDealerHybridIds });
  };
  return { identities, dealings, expectedDealerNodeIds,
    expectedDealerHybridIds, finalizeFor };
}

test('dkg: 5 dealers t=3 finalize, agree transcript/group, reconstruct', () => {
  const { finalizeFor } = runRound();
  const results = INDEXES.map((i) => finalizeFor(i));
  for (const r of results) {
    assert.equal(r.qualifiedDealerIndexes.length, 5);
    assert.equal(r.disqualified.length, 0);
    assert.equal(r.transcriptHash, results[0].transcriptHash);
    assert.equal(r.groupPublicKey, results[0].groupPublicKey);
    assert.ok(verifyShareAgainstCommitments(r.index, r.share,
      r.aggregateCommitments));
  }
  const secretA = reconstructDkgSecret(
    results.slice(0, 3).map((r) => ({ index: r.index, share: r.share })),
    { threshold: THRESHOLD,
      aggregateCommitments: results[0].aggregateCommitments });
  const secretB = reconstructDkgSecret(
    results.slice(2).map((r) => ({ index: r.index, share: r.share })),
    { threshold: THRESHOLD });
  assert.deepEqual(secretA, secretB);
  assert.ok(secretA.some((b) => b !== 0));
  wipeBuffer(secretA); wipeBuffer(secretB);
});

test('dkg: below-threshold reconstruction refused', () => {
  const { finalizeFor } = runRound();
  const results = INDEXES.map((i) => finalizeFor(i));
  assert.throws(() => reconstructDkgSecret(
    results.slice(0, 2).map((r) => ({ index: r.index, share: r.share })),
    { threshold: THRESHOLD }),
  (e) => e.code === 'ZION_DKG_BELOW_THRESHOLD');
});

test('dkg: bad share disqualifies dealer; too few qualified aborts', () => {
  const { finalizeFor } = runRound();
  const oneBad = finalizeFor(1, (shares) => {
    const bad = Buffer.from(shares.get(5)); bad[255] ^= 1;
    shares.set(5, bad);
  });
  assert.deepEqual(oneBad.qualifiedDealerIndexes, [1, 2, 3, 4]);
  assert.equal(oneBad.disqualified[0].reason,
    'share-failed-feldman-check');
  assert.throws(() => finalizeFor(1, (shares) => {
    for (const dealer of [3, 4, 5]) {
      const bad = Buffer.from(shares.get(dealer)); bad[255] ^= 1;
      shares.set(dealer, bad);
    }
  }), (e) => e.code === 'ZION_DKG_ABORTED');
});

test('dkg: announcement dual-signed, bound to round/dealer/epoch, no downgrade', () => {
  const { identities, dealings, expectedDealerNodeIds,
    expectedDealerHybridIds } = runRound();
  const announcement = dealings.get(2).announcement;
  assert.equal(announcement.version, 2);
  assert.ok(announcement.mlDsaSignature);
  const base = { epoch: 1, threshold: THRESHOLD,
    participantIndexes: INDEXES, expectedDealerNodeIds,
    expectedDealerHybridIds };
  const verified = verifyDkgAnnouncement(announcement, base);
  assert.equal(verified.dealerIndex, 2);
  assert.equal(verified.dealerMlDsaKeyId, identities.get(2).mlDsaKeyId);
  assert.equal(verified.dealerMlKemKeyId, identities.get(2).mlKemKeyId);
  assert.throws(() => verifyDkgAnnouncement(announcement,
    { ...base, epoch: 2 }), (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  const wrongDealer = new Map(expectedDealerNodeIds);
  wrongDealer.set(2, expectedDealerNodeIds.get(3));
  assert.throws(() => verifyDkgAnnouncement(announcement,
    { ...base, expectedDealerNodeIds: wrongDealer }),
  (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  // Substituted PQ key under the same nodeId: pin mismatch rejects.
  const wrongHybrid = new Map(expectedDealerHybridIds);
  wrongHybrid.set(2, { mlDsaKeyId: identities.get(3).mlDsaKeyId,
    mlKemKeyId: identities.get(2).mlKemKeyId });
  assert.throws(() => verifyDkgAnnouncement(announcement,
    { ...base, expectedDealerHybridIds: wrongHybrid }),
  (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  const tampered = { ...announcement,
    payload: { ...announcement.payload,
      commitments: announcement.payload.commitments.map(
        (c, i) => (i === 0 ? '00'.repeat(255) + '04' : c)) } };
  assert.throws(() => verifyDkgAnnouncement(tampered, base),
    (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  // Downgrade 1: Ed25519-only v1 announcement with the same payload.
  const classical = createNodeIdentity();
  const v1 = signPeerMessage(classical, announcement.payload);
  assert.equal(v1.version, 1);
  assert.throws(() => verifyDkgAnnouncement(v1, base),
    (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  // Downgrade 2: strip the ML-DSA signature / relabel version.
  const { mlDsaSignature, ...stripped } = announcement;
  assert.throws(() => verifyDkgAnnouncement(stripped, base),
    (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  assert.throws(() => verifyDkgAnnouncement(
    { ...announcement, version: 1 }, base),
  (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  // Classical-only identity cannot deal at all.
  assert.throws(() => createDkgDealing({ epoch: 1, dealerIndex: 1,
    threshold: THRESHOLD, participantIndexes: INDEXES,
    identity: classical }), TypeError);
});

test('dkg: share delivery hybrid X25519+ML-KEM-768, dual-signed, round-bound', () => {
  const { identities, dealings } = runRound();
  const deliveryKeys = generateDkgDeliveryKeyPair();
  const recipient = dkgShareRecipient(identities.get(2),
    deliveryKeys.publicKeyPem);
  const announcement = dealings.get(4).announcement;
  const share = dealings.get(4).shares.get(2);
  const hash = dkgAnnouncementHash(announcement);
  // Announcement hash binds the dealer's hybrid ids, not just payload.
  assert.notEqual(dkgAnnouncementHash(
    { ...announcement, mlDsaKeyId: identities.get(3).mlDsaKeyId }), hash);
  assert.throws(() => dkgAnnouncementHash(
    { version: 1, nodeId: announcement.nodeId, payload: announcement.payload }),
  TypeError);
  const message = encryptShareForRecipient({ share, recipient,
    dealerIdentity: identities.get(4), epoch: 1, dealerIndex: 4,
    recipientIndex: 2, announcementHash: hash });
  assert.equal(message.version, 2);
  assert.ok(message.mlDsaSignature);
  assert.equal(message.payload.type, SHARE_DELIVERY_PROTOCOL);
  assert.equal(Buffer.from(message.payload.kemCiphertext, 'base64').length,
    1088);
  assert.ok(!JSON.stringify(message).includes(share.toString('base64')));
  const open = (msg, overrides = {}) => decryptShareFromDealer(msg, {
    recipientIdentity: identities.get(2),
    recipientX25519PrivateKeyPem: deliveryKeys.privateKeyPem, epoch: 1,
    dealerIndex: 4, recipientIndex: 2, announcementHash: hash,
    expectedDealerNodeId: identities.get(4).nodeId,
    expectedDealerMlDsaKeyId: identities.get(4).mlDsaKeyId,
    expectedDealerMlKemKeyId: identities.get(4).mlKemKeyId, ...overrides });
  assert.deepEqual(open(message), share);
  // Stale epoch / wrong context rejected before decryption.
  for (const overrides of [{ epoch: 2 }, { recipientIndex: 3 },
    { dealerIndex: 3 },
    { announcementHash: dkgAnnouncementHash(dealings.get(3).announcement) },
    { expectedDealerNodeId: identities.get(3).nodeId },
    { expectedDealerMlDsaKeyId: identities.get(3).mlDsaKeyId }]) {
    assert.throws(() => open(message, overrides),
      (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  }
  // Wrong recipient identity / wrong X25519 private key.
  assert.throws(() => open(message,
    { recipientIdentity: identities.get(3) }),
  (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  const otherKeys = generateDkgDeliveryKeyPair();
  assert.throws(() => open(message,
    { recipientX25519PrivateKeyPem: otherKeys.privateKeyPem }),
  (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  // Tamper at the crypto layer: re-sign mutated payloads with the real
  // dealer identity so only the KEM/AEAD/transcript checks can catch it.
  const flip = (s) => {
    const b = Buffer.from(s, 'base64'); b[0] ^= 1;
    return b.toString('base64');
  };
  const resign = (payload) =>
    signPeerMessageDual(identities.get(4), payload);
  for (const payload of [
    { ...message.payload, kemCiphertext: flip(message.payload.kemCiphertext) },
    { ...message.payload, ciphertext: flip(message.payload.ciphertext) },
    { ...message.payload, tag: flip(message.payload.tag) },
    { ...message.payload, salt: flip(message.payload.salt) },
    { ...message.payload, epoch: 2 },
  ]) {
    assert.throws(() => open(resign(payload)),
      (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  }
  // Downgrade: strip KEM ciphertext (re-signed) or classical v1 envelope.
  const { kemCiphertext, ...noKem } = message.payload;
  assert.throws(() => open(resign(noKem)),
    (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  const classical = createNodeIdentity();
  const v1 = signPeerMessage(classical, {
    type: 'zion-dkg-share-delivery-v1', epoch: 1, dealerIndex: 4,
    recipientIndex: 2, announcementHash: hash,
    ephemeralPublicKeyPem: deliveryKeys.publicKeyPem,
    salt: message.payload.salt, nonce: message.payload.nonce,
    ciphertext: message.payload.ciphertext, tag: message.payload.tag });
  assert.throws(() => open(v1),
    (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  const { mlDsaSignature, ...stripped } = message;
  assert.throws(() => open(stripped),
    (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  // Classical-only dealer / recipient refused at construction.
  assert.throws(() => encryptShareForRecipient({ share, recipient,
    dealerIdentity: classical, epoch: 1, dealerIndex: 4,
    recipientIndex: 2, announcementHash: hash }), TypeError);
  assert.throws(() => dkgShareRecipient(classical,
    deliveryKeys.publicKeyPem), TypeError);
  assert.throws(() => encryptShareForRecipient({ share,
    recipient: { nodeId: identities.get(2).nodeId,
      x25519PublicKeyPem: deliveryKeys.publicKeyPem },
    dealerIdentity: identities.get(4), epoch: 1, dealerIndex: 4,
    recipientIndex: 2, announcementHash: hash }), TypeError);
});

test('dkg refresh: epoch+1, same secret, stale share rejected at rest', async () => {
  const { identities, finalizeFor, expectedDealerNodeIds,
    expectedDealerHybridIds } = runRound();
  const before = INDEXES.map((i) => finalizeFor(i));
  const secretBefore = reconstructDkgSecret(
    before.slice(0, 3).map((r) => ({ index: r.index, share: r.share })),
    { threshold: THRESHOLD });
  const refreshDealings = new Map(INDEXES.map((dealerIndex) =>
    [dealerIndex, createDkgDealing({ epoch: 2, dealerIndex,
      threshold: THRESHOLD, participantIndexes: INDEXES,
      identity: identities.get(dealerIndex), purpose: 'refresh-zero' })]));
  const after = before.map((current) => applyDkgRefresh({ current,
    announcements: INDEXES.map((i) => refreshDealings.get(i).announcement),
    receivedShares: new Map(INDEXES.map((dealerIndex) =>
      [dealerIndex, refreshDealings.get(dealerIndex).shares
        .get(current.index)])),
    expectedDealerNodeIds, expectedDealerHybridIds }));
  for (const r of after) {
    assert.equal(r.epoch, 2);
    assert.equal(r.groupPublicKey, before[0].groupPublicKey);
    assert.notDeepEqual(r.share, before[r.index - 1].share);
    assert.ok(verifyShareAgainstCommitments(r.index, r.share,
      r.aggregateCommitments));
  }
  const secretAfter = reconstructDkgSecret(
    after.slice(0, 3).map((r) => ({ index: r.index, share: r.share })),
    { threshold: THRESHOLD,
      aggregateCommitments: after[0].aggregateCommitments });
  assert.deepEqual(secretAfter, secretBefore);
  wipeBuffer(secretBefore); wipeBuffer(secretAfter);

  // Share-at-rest: old-epoch envelope is stale under the new epoch.
  const key = randomBytes(32);
  const metaFor = (r) => ({ epoch: r.epoch, index: r.index,
    threshold: THRESHOLD, nodeId: identities.get(r.index).nodeId,
    groupKeyId: r.groupKeyId, transcriptHash: r.transcriptHash });
  const stale = sealShareAtRest({ share: before[0].share,
    metadata: metaFor(before[0]), key });
  assert.throws(() => openShareAtRest(stale,
    { key, expected: metaFor(after[0]) }),
  (e) => e.code === 'ZION_DKG_STALE_SHARE');
  const sealed = sealShareAtRest({ share: after[0].share,
    metadata: metaFor(after[0]), key });
  assert.ok(!JSON.stringify(sealed)
    .includes(after[0].share.toString('base64')));
  let seen;
  await withShareAtRest(sealed, { key, expected: metaFor(after[0]) },
    async (share) => { seen = share; assert.deepEqual(share, after[0].share); });
  assert.ok(seen.every((b) => b === 0), 'plaintext wiped after use');
});

test('share-at-rest: tamper, transplant and wrong key all fail closed', () => {
  const { identities, finalizeFor } = runRound();
  const result = finalizeFor(1);
  const key = randomBytes(32);
  const metadata = { epoch: 1, index: 1, threshold: THRESHOLD,
    nodeId: identities.get(1).nodeId, groupKeyId: result.groupKeyId,
    transcriptHash: result.transcriptHash };
  const sealed = sealShareAtRest({ share: result.share, metadata, key });
  assert.deepEqual(openShareAtRest(sealed, { key, expected: metadata }),
    result.share);
  const flip = (s) => {
    const b = Buffer.from(s, 'base64'); b[0] ^= 1;
    return b.toString('base64');
  };
  for (const mutate of [
    (e) => ({ ...e, ciphertext: flip(e.ciphertext) }),
    (e) => ({ ...e, tag: flip(e.tag) }),
    (e) => ({ ...e, metadata: { ...e.metadata, index: 2 } }),
    (e) => ({ ...e, metadata: { ...e.metadata,
      nodeId: identities.get(2).nodeId } }),
  ]) {
    assert.throws(() => openShareAtRest(mutate(sealed),
      { key, expected: metadata }),
    (e) => e.code === 'ZION_DKG_INVALID_SHARE' ||
      e.code === 'ZION_DKG_STALE_SHARE');
  }
  assert.throws(() => openShareAtRest(sealed,
    { key: randomBytes(32), expected: metadata }),
  (e) => e.code === 'ZION_DKG_INVALID_SHARE');
  assert.throws(() => sealShareAtRest({ share: result.share, metadata,
    key: randomBytes(16) }), TypeError);
});

test('dkg refresh: non-zero-constant dealing cannot change the secret', () => {
  const { identities, finalizeFor } = runRound();
  const current = finalizeFor(1);
  // A plain DKG dealing relabelled as refresh: signature covers purpose,
  // so forge by creating purpose dkg at epoch 2 and presenting it.
  const rogue = INDEXES.map((dealerIndex) => createDkgDealing({
    epoch: 2, dealerIndex, threshold: THRESHOLD,
    participantIndexes: INDEXES, identity: identities.get(dealerIndex) }));
  assert.throws(() => applyDkgRefresh({ current,
    announcements: rogue.map((d) => d.announcement),
    receivedShares: new Map(INDEXES.map((dealerIndex) =>
      [dealerIndex, rogue[dealerIndex - 1].shares.get(1)])) }),
  (e) => e.code === 'ZION_DKG_INVALID_DEALING');
});

// --- Qualified-set agreement: split-brain must fail closed ---
function attestAll({ identities, finalizeFor }) {
  const results = INDEXES.map((i) => finalizeFor(i));
  const attestations = INDEXES.map((i) =>
    createQualifiedSetAttestation({ identity: identities.get(i),
      myIndex: i, finalized: results[i - 1] }));
  return { results, attestations };
}

test('dkg agreement: unanimous attestations reach quorum', () => {
  const round = runRound();
  const { results, attestations } = attestAll(round);
  const proof = verifyQualifiedSetAgreement({ attestations,
    finalized: results[0],
    expectedNodeIds: round.expectedDealerNodeIds,
    expectedHybridIds: round.expectedDealerHybridIds });
  assert.equal(proof.agreed, true);
  assert.equal(proof.quorum, 3); // max(threshold 3, majority of 5)
  assert.deepEqual(proof.attestingIndexes, INDEXES);
  assert.deepEqual(proof.dissentingIndexes, []);
  assert.equal(proof.transcriptHash, results[0].transcriptHash);
  // Caller may raise the floor to unanimity; 4 of 5 then refuses.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: attestations.slice(0, 4), finalized: results[0],
    expectedNodeIds: round.expectedDealerNodeIds,
    expectedHybridIds: round.expectedDealerHybridIds, minAttestations: 5 }),
  (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
});

test('dkg agreement: split-brain views cannot both agree', () => {
  const round = runRound();
  // Node 1 sees dealer 5's share corrupted: qualified [1..4], other
  // nodes qualify [1..5]. Both finalize locally (the old residual).
  const split = round.finalizeFor(1, (shares) => {
    const bad = Buffer.from(shares.get(5)); bad[100] ^= 1;
    shares.set(5, bad);
  });
  const { results, attestations } = attestAll(round);
  assert.notEqual(split.groupKeyId, results[0].groupKeyId);
  const withSplit = [createQualifiedSetAttestation({
    identity: round.identities.get(1), myIndex: 1, finalized: split }),
  ...attestations.slice(1)];
  // Majority view still agrees, dissent is reported, not hidden.
  const proof = verifyQualifiedSetAgreement({ attestations: withSplit,
    finalized: results[1],
    expectedNodeIds: round.expectedDealerNodeIds,
    expectedHybridIds: round.expectedDealerHybridIds });
  assert.deepEqual(proof.attestingIndexes, [2, 3, 4, 5]);
  assert.deepEqual(proof.dissentingIndexes, [1]);
  // The minority/split view itself can never reach quorum.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: withSplit, finalized: split,
    expectedNodeIds: round.expectedDealerNodeIds,
    expectedHybridIds: round.expectedDealerHybridIds }),
  (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
});

test('dkg agreement: below quorum, forged signer, replay, equivocation', () => {
  const round = runRound();
  const { results, attestations } = attestAll(round);
  const expectedNodeIds = round.expectedDealerNodeIds;
  const expectedHybridIds = round.expectedDealerHybridIds;
  // Below quorum (2 of 5) refuses.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: attestations.slice(0, 2), finalized: results[0],
    expectedNodeIds, expectedHybridIds }), (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
  // Quorum floor cannot be lowered by the caller.
  assert.throws(() => verifyQualifiedSetAgreement({ attestations,
    finalized: results[0], expectedNodeIds, expectedHybridIds,
    minAttestations: 2 }),
  /minAttestations must be in 3\.\.5/);
  // Forged attestation: outsider identity claiming participant 1.
  const forged = createQualifiedSetAttestation({
    identity: createDualNodeIdentity(), myIndex: 1, finalized: results[0] });
  const proof = verifyQualifiedSetAgreement({
    attestations: [forged, ...attestations.slice(1)],
    finalized: results[0], expectedNodeIds, expectedHybridIds });
  assert.deepEqual(proof.attestingIndexes, [2, 3, 4, 5]);
  assert.equal(proof.rejectedAttestations, 1);
  // Identical replay counts once, never inflates quorum.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: [attestations[0], attestations[0], attestations[1]],
    finalized: results[0], expectedNodeIds, expectedHybridIds }),
  (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
  // Equivocation: participant 1 attests both views -> abort even
  // though a matching quorum exists.
  const split = round.finalizeFor(1, (shares) => {
    const bad = Buffer.from(shares.get(5)); bad[100] ^= 1;
    shares.set(5, bad);
  });
  const second = createQualifiedSetAttestation({
    identity: round.identities.get(1), myIndex: 1, finalized: split });
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: [...attestations, second], finalized: results[0],
    expectedNodeIds, expectedHybridIds }), (e) => e.code === 'ZION_DKG_EQUIVOCATION');
  // Unpinned participant identity/hybrid maps are refused outright.
  assert.throws(() => verifyQualifiedSetAgreement({ attestations,
    finalized: results[0], expectedHybridIds,
    expectedNodeIds: new Map([[1, expectedNodeIds.get(1)]]) }),
  /must pin participant 2/);
  assert.throws(() => verifyQualifiedSetAgreement({ attestations,
    finalized: results[0], expectedNodeIds }),
  /expectedHybridIds must pin participant 1/);
  // Downgrade: classical identity cannot attest; an Ed25519-only v1
  // attestation and a stripped-ML-DSA dual attestation never count.
  assert.throws(() => createQualifiedSetAttestation({
    identity: createNodeIdentity(), myIndex: 1, finalized: results[0] }),
  TypeError);
  const v1 = signPeerMessage(createNodeIdentity(), attestations[0].payload);
  const { mlDsaSignature, ...stripped } = attestations[1];
  const proof2 = verifyQualifiedSetAgreement({
    attestations: [v1, stripped, ...attestations.slice(2)],
    finalized: results[0], expectedNodeIds, expectedHybridIds });
  assert.deepEqual(proof2.attestingIndexes, [3, 4, 5]);
  assert.equal(proof2.rejectedAttestations, 2);
  // Substituted PQ pin for participant 1 rejects its attestation.
  const wrongHybrid = new Map(expectedHybridIds);
  wrongHybrid.set(1, { mlDsaKeyId: round.identities.get(2).mlDsaKeyId,
    mlKemKeyId: round.identities.get(1).mlKemKeyId });
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: attestations.slice(0, 3), finalized: results[0],
    expectedNodeIds, expectedHybridIds: wrongHybrid }),
  (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
});
