// DKG (Feldman VSS) + share-at-rest tests, issue #262 item 3.
// Fresh locally generated material only: the 3 historical seeds are
// absent and are never invented here. Synthetic identities, no
// production credentials, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createNodeIdentity } from '../src/peer-security.js';
import { generateFileKeyRecipientIdentity }
  from '../src/file-key-sharing.js';
import {
  createDkgDealing, verifyDkgAnnouncement, verifyShareAgainstCommitments,
  finalizeDkg, applyDkgRefresh, reconstructDkgSecret,
  encryptShareForRecipient, decryptShareFromDealer, dkgAnnouncementHash,
  sealShareAtRest, openShareAtRest, withShareAtRest, wipeBuffer,
  createQualifiedSetAttestation, verifyQualifiedSetAgreement,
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
  const identities = new Map(INDEXES.map((i) => [i, createNodeIdentity()]));
  const dealings = new Map(INDEXES.map((dealerIndex) => [dealerIndex,
    createDkgDealing({ epoch, dealerIndex, threshold: THRESHOLD,
      participantIndexes: INDEXES, identity: identities.get(dealerIndex) })]));
  const expectedDealerNodeIds = new Map(INDEXES.map((i) =>
    [i, identities.get(i).nodeId]));
  const finalizeFor = (myIndex, mutate = null) => {
    const receivedShares = new Map(INDEXES.map((dealerIndex) =>
      [dealerIndex, dealings.get(dealerIndex).shares.get(myIndex)]));
    if (mutate) mutate(receivedShares);
    return finalizeDkg({ epoch, threshold: THRESHOLD,
      participantIndexes: INDEXES, myIndex,
      announcements: INDEXES.map((i) => dealings.get(i).announcement),
      receivedShares, expectedDealerNodeIds });
  };
  return { identities, dealings, expectedDealerNodeIds, finalizeFor };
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

test('dkg: announcement bound to round, dealer identity and epoch', () => {
  const { dealings, expectedDealerNodeIds } = runRound();
  const announcement = dealings.get(2).announcement;
  const base = { epoch: 1, threshold: THRESHOLD,
    participantIndexes: INDEXES, expectedDealerNodeIds };
  assert.equal(verifyDkgAnnouncement(announcement, base).dealerIndex, 2);
  assert.throws(() => verifyDkgAnnouncement(announcement,
    { ...base, epoch: 2 }), (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  const wrongDealer = new Map(expectedDealerNodeIds);
  wrongDealer.set(2, expectedDealerNodeIds.get(3));
  assert.throws(() => verifyDkgAnnouncement(announcement,
    { ...base, expectedDealerNodeIds: wrongDealer }),
  (e) => e.code === 'ZION_DKG_INVALID_DEALING');
  const tampered = { ...announcement,
    payload: { ...announcement.payload,
      commitments: announcement.payload.commitments.map(
        (c, i) => (i === 0 ? '00'.repeat(255) + '04' : c)) } };
  assert.throws(() => verifyDkgAnnouncement(tampered, base),
    (e) => e.code === 'ZION_DKG_INVALID_DEALING');
});

test('dkg: share delivery is dealer-signed, encrypted, round-bound', () => {
  const { identities, dealings } = runRound();
  const recipient = generateFileKeyRecipientIdentity();
  const announcement = dealings.get(4).announcement;
  const share = dealings.get(4).shares.get(2);
  const message = encryptShareForRecipient({ share,
    recipientPublicKeyPem: recipient.publicKeyPem,
    dealerIdentity: identities.get(4), epoch: 1, dealerIndex: 4,
    recipientIndex: 2, announcementHash: dkgAnnouncementHash(announcement) });
  assert.ok(!JSON.stringify(message).includes(share.toString('base64')));
  const opened = decryptShareFromDealer(message, {
    recipientPrivateKeyPem: recipient.privateKeyPem, epoch: 1,
    dealerIndex: 4, recipientIndex: 2,
    announcementHash: dkgAnnouncementHash(announcement),
    expectedDealerNodeId: identities.get(4).nodeId });
  assert.deepEqual(opened, share);
  assert.throws(() => decryptShareFromDealer(message, {
    recipientPrivateKeyPem: recipient.privateKeyPem, epoch: 2,
    dealerIndex: 4, recipientIndex: 2,
    announcementHash: dkgAnnouncementHash(announcement) }),
  (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
  const other = generateFileKeyRecipientIdentity();
  assert.throws(() => decryptShareFromDealer(message, {
    recipientPrivateKeyPem: other.privateKeyPem, epoch: 1,
    dealerIndex: 4, recipientIndex: 2,
    announcementHash: dkgAnnouncementHash(announcement) }),
  (e) => e.code === 'ZION_DKG_INVALID_DELIVERY');
});

test('dkg refresh: epoch+1, same secret, stale share rejected at rest', async () => {
  const { identities, finalizeFor, expectedDealerNodeIds } = runRound();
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
    expectedDealerNodeIds }));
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
    expectedNodeIds: round.expectedDealerNodeIds });
  assert.equal(proof.agreed, true);
  assert.equal(proof.quorum, 3); // max(threshold 3, majority of 5)
  assert.deepEqual(proof.attestingIndexes, INDEXES);
  assert.deepEqual(proof.dissentingIndexes, []);
  assert.equal(proof.transcriptHash, results[0].transcriptHash);
  // Caller may raise the floor to unanimity; 4 of 5 then refuses.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: attestations.slice(0, 4), finalized: results[0],
    expectedNodeIds: round.expectedDealerNodeIds, minAttestations: 5 }),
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
    expectedNodeIds: round.expectedDealerNodeIds });
  assert.deepEqual(proof.attestingIndexes, [2, 3, 4, 5]);
  assert.deepEqual(proof.dissentingIndexes, [1]);
  // The minority/split view itself can never reach quorum.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: withSplit, finalized: split,
    expectedNodeIds: round.expectedDealerNodeIds }),
  (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
});

test('dkg agreement: below quorum, forged signer, replay, equivocation', () => {
  const round = runRound();
  const { results, attestations } = attestAll(round);
  const expectedNodeIds = round.expectedDealerNodeIds;
  // Below quorum (2 of 5) refuses.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: attestations.slice(0, 2), finalized: results[0],
    expectedNodeIds }), (e) => e.code === 'ZION_DKG_NO_AGREEMENT');
  // Quorum floor cannot be lowered by the caller.
  assert.throws(() => verifyQualifiedSetAgreement({ attestations,
    finalized: results[0], expectedNodeIds, minAttestations: 2 }),
  /minAttestations must be in 3\.\.5/);
  // Forged attestation: outsider identity claiming participant 1.
  const forged = createQualifiedSetAttestation({
    identity: createNodeIdentity(), myIndex: 1, finalized: results[0] });
  const proof = verifyQualifiedSetAgreement({
    attestations: [forged, ...attestations.slice(1)],
    finalized: results[0], expectedNodeIds });
  assert.deepEqual(proof.attestingIndexes, [2, 3, 4, 5]);
  assert.equal(proof.rejectedAttestations, 1);
  // Identical replay counts once, never inflates quorum.
  assert.throws(() => verifyQualifiedSetAgreement({
    attestations: [attestations[0], attestations[0], attestations[1]],
    finalized: results[0], expectedNodeIds }),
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
    expectedNodeIds }), (e) => e.code === 'ZION_DKG_EQUIVOCATION');
  // Unpinned participant identity map is refused outright.
  assert.throws(() => verifyQualifiedSetAgreement({ attestations,
    finalized: results[0], expectedNodeIds: new Map([[1,
      expectedNodeIds.get(1)]]) }), /must pin participant 2/);
});
