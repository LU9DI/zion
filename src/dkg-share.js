// Distributed key generation (Feldman VSS) + share-at-rest.
//
// Closes the code gap recorded in docs/DKG_SHARE_AT_REST_THREAT_MODEL.md
// (issue #262 item 3): there was no DKG/share implementation in src/.
// This module is the real thing, with fresh locally generated material
// only. It does NOT resurrect or validate the 3 historical seeds (they
// are absent; declaring that loss and pre-declaring a new round is an
// operator decision, never something code can fabricate).
//
// Construction: Feldman verifiable secret sharing over the order-q
// subgroup of the RFC 3526 2048-bit MODP group (safe prime p = 2q+1,
// generator g = 4 of the quadratic-residue subgroup). Each dealer picks
// a degree-(t-1) polynomial over Z_q, broadcasts signed commitments
// g^{a_j} (Ed25519 peer envelope, peer-security.js), and delivers each
// share over an authenticated+encrypted channel (X25519 ephemeral +
// HKDF-SHA-256 + AES-256-GCM, dealer-signed). A share that does not
// verify against the commitments disqualifies its dealer locally; the
// final share is the sum over qualified dealers and the group public
// key is the product of their constant-term commitments. Two nodes can
// locally finalize DIFFERENT qualified sets (a share corrupted in
// transit to one node disqualifies that dealer only there), yielding
// different group keys -- split-brain. So a finalized share must not
// be used until verifyQualifiedSetAgreement confirms a majority-and-
// threshold quorum of authenticated participant attestations pinning
// the same epoch/qualified set/transcript/group, with equivocation
// (one participant attesting two views) rejected fail-closed. The
// transport that gossips attestations remains the caller's problem;
// authentication, quorum and equivocation rules live here.
//
// Refresh (proactive, same secret): every holder deals a polynomial
// with constant term 0; commitments[0] must be g^0 = 1 or the dealing
// is rejected (it would change the secret). Refreshed shares lie on a
// new polynomial for the same secret at epoch+1. Honesty (threat model
// req. 4): threshold-many OLD shares still reconstruct the same
// secret, so stale shares remain live secrets; the defence in code is
// fail-closed epoch rejection on every load/use path below, plus
// operator destruction of old material. No claim otherwise.
//
// Share-at-rest: AES-256-GCM under a caller-supplied 32-byte key that
// must NOT be stored beside the envelope (node identity key material or
// operator passphrase/KMS, derived by the caller). Metadata (epoch,
// index, threshold, nodeId, groupKeyId, transcriptHash) is AEAD
// associated data, so transplanting a share to another epoch/node/
// group fails authentication. Plaintext shares are Buffers; use
// withShareAtRest so the plaintext is wiped after the callback.
// Residual: polynomial coefficients exist transiently as BigInts,
// which JS cannot zeroize; buffers we own are wiped. This is not a
// side-channel or FIPS claim.
import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey,
  createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync,
  randomBytes,
} from 'node:crypto';
import { signPeerMessage, verifyPeerMessage } from './peer-security.js';

export const DKG_PROTOCOL = 'zion-dkg-feldman-v1';
export const SHARE_AT_REST_PROTOCOL = 'zion-dkg-share-at-rest-v1';
export const QUALIFIED_SET_PROTOCOL = 'zion-dkg-qualified-set-v1';
const SHARE_DELIVERY_PROTOCOL = 'zion-dkg-share-delivery-v1';
const SCALAR_BYTES = 256;

// RFC 3526 2048-bit MODP prime; q = (p-1)/2 is prime (safe prime).
const P = BigInt('0x' +
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
  '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' +
  '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' +
  '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' +
  '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' +
  '3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF');
const Q = (P - 1n) / 2n;
// Exported for a regression test pinning the exact RFC 3526 prime
// (a single transcribed hex digit silently breaks the subgroup).
export const DKG_MODP14_PRIME_HEX = P.toString(16).padStart(512, '0');
const G = 4n;

const coded = (message, code) => Object.assign(new Error(message), { code });
export function wipeBuffer(buffer) {
  if (Buffer.isBuffer(buffer)) buffer.fill(0);
}
const sha256hex = (value) => createHash('sha256').update(value).digest('hex');
const canonical = (value) => Array.isArray(value)
  ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object'
    ? `{${Object.keys(value).sort().map((k) =>
        `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`
    : JSON.stringify(value);

function modPow(base, exponent, modulus) {
  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}
const modQ = (v) => ((v % Q) + Q) % Q;
const scalarToBuffer = (v) =>
  Buffer.from(modQ(v).toString(16).padStart(SCALAR_BYTES * 2, '0'), 'hex');
// Group elements live mod p, NOT mod q: encoding them through
// scalarToBuffer would silently reduce them and break Feldman checks.
const elementToBuffer = (v) =>
  Buffer.from(v.toString(16).padStart(SCALAR_BYTES * 2, '0'), 'hex');
function scalarFromBuffer(buffer, label = 'share') {
  if (!Buffer.isBuffer(buffer) || buffer.length !== SCALAR_BYTES) {
    throw coded(`Invalid ${label}: expected ${SCALAR_BYTES} bytes`,
      'ZION_DKG_INVALID_SHARE');
  }
  const value = BigInt(`0x${buffer.toString('hex')}`);
  if (value >= Q) {
    throw coded(`Invalid ${label}: scalar out of range`,
      'ZION_DKG_INVALID_SHARE');
  }
  return value;
}
function randomScalar(randomScalarFn) {
  if (randomScalarFn !== undefined) {
    const value = randomScalarFn();
    if (typeof value !== 'bigint' || value < 0n || value >= Q) {
      throw new TypeError('randomScalar must return a BigInt in [0, q)');
    }
    return value;
  }
  for (;;) {
    const bytes = randomBytes(SCALAR_BYTES);
    bytes[0] &= 0x7f; // q < 2^2047, so rejection is rare and unbiased
    const value = BigInt(`0x${bytes.toString('hex')}`);
    bytes.fill(0);
    if (value < Q) return value;
  }
}

function validateRound({ epoch, threshold, participantIndexes }) {
  if (!Number.isSafeInteger(epoch) || epoch < 1) {
    throw new TypeError('DKG epoch must be a safe integer >= 1');
  }
  if (!Array.isArray(participantIndexes) ||
      participantIndexes.length < 2 || participantIndexes.length > 32 ||
      participantIndexes.some((i) => !Number.isSafeInteger(i) ||
        i < 1 || i > 255) ||
      new Set(participantIndexes).size !== participantIndexes.length ||
      [...participantIndexes].sort((a, b) => a - b)
        .some((v, i) => v !== participantIndexes[i])) {
    throw new TypeError(
      'participantIndexes must be 2..32 unique sorted indexes in 1..255');
  }
  if (!Number.isSafeInteger(threshold) || threshold < 2 ||
      threshold > participantIndexes.length) {
    throw new TypeError('threshold must be in 2..participant count');
  }
}
const evalPoly = (coeffs, x) => {
  let acc = 0n;
  for (let j = coeffs.length - 1; j >= 0; j--) {
    acc = modQ(acc * BigInt(x) + coeffs[j]);
  }
  return acc;
};

/**
 * Create one dealer's dealing. `purpose: 'refresh-zero'` forces a zero
 * constant term (proactive refresh, same secret). Returns the signed
 * public announcement and the per-recipient shares as Buffers the
 * caller must deliver via encryptShareForRecipient (never in clear)
 * and wipe after delivery.
 */
export function createDkgDealing({
  epoch, dealerIndex, threshold, participantIndexes, identity,
  purpose = 'dkg', randomScalar: randomScalarFn,
} = {}) {
  validateRound({ epoch, threshold, participantIndexes });
  if (!participantIndexes.includes(dealerIndex)) {
    throw new TypeError('dealerIndex must be a participant');
  }
  if (purpose !== 'dkg' && purpose !== 'refresh-zero') {
    throw new TypeError("purpose must be 'dkg' or 'refresh-zero'");
  }
  const coeffs = Array.from({ length: threshold },
    () => randomScalar(randomScalarFn));
  if (purpose === 'refresh-zero') coeffs[0] = 0n;
  else if (coeffs[0] === 0n) coeffs[0] = randomScalar(randomScalarFn) || 1n;
  const commitments = coeffs.map((c) =>
    elementToBuffer(modPow(G, c, P)).toString('hex'));
  const announcement = signPeerMessage(identity, {
    type: DKG_PROTOCOL, purpose, epoch, dealerIndex, threshold,
    participantIndexes: [...participantIndexes], commitments,
  });
  const shares = new Map(participantIndexes.map((index) =>
    [index, scalarToBuffer(evalPoly(coeffs, index))]));
  return { announcement, shares };
}

// Subgroup validation is a full 2048-bit exponentiation per
// commitment; the same announcement is re-verified by every node and
// every share check, so cache parsed+validated sets (bounded).
const commitmentCache = new Map();
function parseCommitments(commitments, threshold) {
  if (!Array.isArray(commitments) || commitments.length !== threshold ||
      commitments.some((c) => typeof c !== 'string' ||
        !/^[a-f0-9]{512}$/.test(c))) {
    throw coded('Invalid DKG commitments', 'ZION_DKG_INVALID_DEALING');
  }
  const cacheKey = commitments.join(',');
  const cached = commitmentCache.get(cacheKey);
  // Copy: callers (refresh) mutate the aggregate array in place.
  if (cached) return [...cached];
  const parsed = commitments.map((c) => {
    const value = BigInt(`0x${c}`);
    if (value < 1n || value >= P || modPow(value, Q, P) !== 1n) {
      throw coded('DKG commitment outside the order-q subgroup',
        'ZION_DKG_INVALID_DEALING');
    }
    return value;
  });
  if (commitmentCache.size >= 64) commitmentCache.clear();
  commitmentCache.set(cacheKey, [...parsed]);
  return parsed;
}

/** Verify a signed dealing announcement against the expected round. */
export function verifyDkgAnnouncement(message, {
  epoch, threshold, participantIndexes, purpose = 'dkg',
  expectedDealerNodeIds = null, now = Date.now(),
  maxClockSkewMs = 120_000,
} = {}) {
  validateRound({ epoch, threshold, participantIndexes });
  const verified = verifyPeerMessage(message, { now, maxClockSkewMs });
  if (!verified.ok) {
    throw coded(`DKG announcement rejected: ${verified.reason}`,
      'ZION_DKG_INVALID_DEALING');
  }
  const p = verified.payload;
  if (p.type !== DKG_PROTOCOL || p.purpose !== purpose ||
      p.epoch !== epoch || p.threshold !== threshold ||
      canonical(p.participantIndexes) !== canonical(participantIndexes) ||
      !participantIndexes.includes(p.dealerIndex)) {
    throw coded('DKG announcement does not match the expected round',
      'ZION_DKG_INVALID_DEALING');
  }
  if (expectedDealerNodeIds !== null) {
    const expected = expectedDealerNodeIds instanceof Map
      ? expectedDealerNodeIds.get(p.dealerIndex)
      : expectedDealerNodeIds[p.dealerIndex];
    if (expected !== verified.nodeId) {
      throw coded('DKG dealer identity mismatch',
        'ZION_DKG_INVALID_DEALING');
    }
  }
  if (purpose === 'refresh-zero' &&
      parseCommitments(p.commitments, threshold)[0] !== 1n) {
    throw coded('Refresh dealing would change the secret (C0 != 1)',
      'ZION_DKG_INVALID_DEALING');
  } else {
    parseCommitments(p.commitments, threshold);
  }
  return Object.freeze({ ...p, dealerNodeId: verified.nodeId });
}

/** Feldman check: g^share == prod_j C_j^{index^j} (mod p). */
export function verifyShareAgainstCommitments(index, share, commitments) {
  try {
    const scalar = scalarFromBuffer(share);
    const parsed = parseCommitments(commitments, commitments?.length);
    let rhs = 1n;
    let power = 1n;
    for (const commitment of parsed) {
      rhs = (rhs * modPow(commitment, power, P)) % P;
      power = modQ(power * BigInt(index));
    }
    return modPow(G, scalar, P) === rhs;
  } catch { return false; }
}

const transcriptHashOf = (body) =>
  sha256hex(`${DKG_PROTOCOL}\0${canonical(body)}`);

/**
 * Finalize a DKG round from this node's view. Dealers whose share to
 * me is missing/invalid are disqualified; fewer than `threshold`
 * qualified dealers aborts (fail-closed, no weak secret). The returned
 * transcriptHash must pass verifyQualifiedSetAgreement before use.
 */
export function finalizeDkg({
  epoch, threshold, participantIndexes, myIndex, announcements,
  receivedShares, expectedDealerNodeIds = null, now, maxClockSkewMs,
} = {}) {
  validateRound({ epoch, threshold, participantIndexes });
  if (!participantIndexes.includes(myIndex)) {
    throw new TypeError('myIndex must be a participant');
  }
  if (!Array.isArray(announcements) ||
      !(receivedShares instanceof Map)) {
    throw new TypeError('announcements array and receivedShares Map required');
  }
  const qualified = [];
  const disqualified = [];
  const seen = new Set();
  let shareSum = 0n;
  const aggregate = Array.from({ length: threshold }, () => 1n);
  for (const message of announcements) {
    let dealing;
    try {
      dealing = verifyDkgAnnouncement(message, {
        epoch, threshold, participantIndexes, purpose: 'dkg',
        expectedDealerNodeIds, now, maxClockSkewMs,
      });
    } catch (error) {
      disqualified.push({ dealerIndex: null, reason: error.code ??
        'ZION_DKG_INVALID_DEALING' });
      continue;
    }
    if (seen.has(dealing.dealerIndex)) {
      disqualified.push({ dealerIndex: dealing.dealerIndex,
        reason: 'duplicate-dealing' });
      continue;
    }
    seen.add(dealing.dealerIndex);
    const received = receivedShares.get(dealing.dealerIndex);
    if (!verifyShareAgainstCommitments(myIndex, received,
        dealing.commitments)) {
      disqualified.push({ dealerIndex: dealing.dealerIndex,
        reason: 'share-failed-feldman-check' });
      continue;
    }
    qualified.push(dealing);
    shareSum = modQ(shareSum + scalarFromBuffer(received));
    parseCommitments(dealing.commitments, threshold)
      .forEach((c, j) => { aggregate[j] = (aggregate[j] * c) % P; });
  }
  if (qualified.length < threshold) {
    throw coded(
      `DKG aborted: ${qualified.length} qualified dealers < threshold ${threshold}`,
      'ZION_DKG_ABORTED');
  }
  const aggregateCommitments = aggregate.map((c) =>
    elementToBuffer(c).toString('hex'));
  const groupPublicKey = aggregateCommitments[0];
  const qualifiedDealerIndexes =
    qualified.map((d) => d.dealerIndex).sort((a, b) => a - b);
  const transcriptHash = transcriptHashOf({
    epoch, threshold, participantIndexes, qualifiedDealerIndexes,
    commitments: qualified
      .sort((a, b) => a.dealerIndex - b.dealerIndex)
      .map((d) => [d.dealerIndex, d.commitments]),
  });
  return {
    epoch, index: myIndex, threshold, participantIndexes,
    share: scalarToBuffer(shareSum),
    groupPublicKey, groupKeyId: sha256hex(Buffer.from(groupPublicKey, 'hex')),
    aggregateCommitments, qualifiedDealerIndexes, disqualified,
    transcriptHash,
  };
}

// --- Qualified-set agreement (authenticated attestations + quorum) ---
function validateFinalizedView(view) {
  if (!view || typeof view !== 'object') {
    throw new TypeError('finalized DKG view required');
  }
  const { epoch, threshold, participantIndexes, qualifiedDealerIndexes,
    transcriptHash, groupKeyId } = view;
  validateRound({ epoch, threshold, participantIndexes });
  if (!Array.isArray(qualifiedDealerIndexes) ||
      qualifiedDealerIndexes.length < threshold ||
      qualifiedDealerIndexes.some((i) =>
        !participantIndexes.includes(i)) ||
      new Set(qualifiedDealerIndexes).size !==
        qualifiedDealerIndexes.length ||
      [...qualifiedDealerIndexes].sort((a, b) => a - b)
        .some((v, i) => v !== qualifiedDealerIndexes[i]) ||
      !/^[a-f0-9]{64}$/.test(transcriptHash ?? '') ||
      !/^[a-f0-9]{64}$/.test(groupKeyId ?? '')) {
    throw coded('Invalid finalized DKG view', 'ZION_DKG_INVALID_VIEW');
  }
  return { epoch, threshold, participantIndexes: [...participantIndexes],
    qualifiedDealerIndexes: [...qualifiedDealerIndexes],
    transcriptHash, groupKeyId };
}

/**
 * Sign this node's finalized view (epoch, qualified set, transcript
 * hash, group key) for gossip to the other participants. The signer
 * index is bound to the identity by verifyQualifiedSetAgreement via
 * the expected participant->nodeId map, never trusted from payload.
 */
export function createQualifiedSetAttestation({ identity, myIndex,
  finalized } = {}) {
  const view = validateFinalizedView(finalized);
  if (!view.participantIndexes.includes(myIndex)) {
    throw new TypeError('myIndex must be a participant');
  }
  return signPeerMessage(identity, {
    type: QUALIFIED_SET_PROTOCOL, attesterIndex: myIndex, ...view,
  });
}

/**
 * Verify agreement on my finalized view. Fail-closed rules:
 * - expectedNodeIds must pin every participant index to a distinct
 *   nodeId; an attestation counts only from that exact signer.
 * - quorum defaults to max(threshold, majority) and may only be
 *   raised by the caller, never lowered below that floor.
 * - one authenticated participant attesting two different views is
 *   equivocation and aborts, even if a quorum already matched.
 * - dissenting (validly signed, different view) and rejected
 *   (bad signature / wrong signer / non-participant) attestations
 *   never count toward quorum; dissenters are reported, garbage
 *   cannot veto an otherwise valid quorum.
 * Returns the agreement proof; throws ZION_DKG_NO_AGREEMENT below
 * quorum, so callers cannot accidentally use an unagreed share.
 */
export function verifyQualifiedSetAgreement({ attestations, finalized,
  expectedNodeIds, minAttestations = null, now, maxClockSkewMs } = {}) {
  const view = validateFinalizedView(finalized);
  if (!Array.isArray(attestations)) {
    throw new TypeError('attestations array required');
  }
  const expected = new Map(view.participantIndexes.map((index) => {
    const nodeId = expectedNodeIds instanceof Map
      ? expectedNodeIds.get(index) : expectedNodeIds?.[index];
    if (!/^[a-f0-9]{64}$/.test(nodeId ?? '')) {
      throw new TypeError(
        `expectedNodeIds must pin participant ${index} to a nodeId`);
    }
    return [index, nodeId];
  }));
  if (new Set(expected.values()).size !== expected.size) {
    throw new TypeError('expectedNodeIds must be distinct per participant');
  }
  const floor = Math.max(view.threshold,
    Math.floor(view.participantIndexes.length / 2) + 1);
  const quorum = minAttestations ?? floor;
  if (!Number.isSafeInteger(quorum) || quorum < floor ||
      quorum > view.participantIndexes.length) {
    throw new TypeError(
      `minAttestations must be in ${floor}..${view.participantIndexes.length}`);
  }
  const mine = canonical(view);
  const seenByIndex = new Map();
  const attesting = []; const dissenting = []; let rejected = 0;
  for (const message of attestations) {
    const verified = verifyPeerMessage(message, { now, maxClockSkewMs });
    const p = verified.ok ? verified.payload : null;
    if (!p || p.type !== QUALIFIED_SET_PROTOCOL ||
        !view.participantIndexes.includes(p.attesterIndex) ||
        expected.get(p.attesterIndex) !== verified.nodeId) {
      rejected++; continue;
    }
    let theirs;
    try {
      theirs = canonical(validateFinalizedView(p));
    } catch {
      // A malformed second view from an already-attested participant
      // is equivocation-shaped; never let it hide behind "rejected".
      if (seenByIndex.has(p.attesterIndex)) {
        throw coded(
          `DKG equivocation: participant ${p.attesterIndex} attested ` +
          'a second, malformed qualified-set view',
          'ZION_DKG_EQUIVOCATION');
      }
      rejected++; continue;
    }
    const prior = seenByIndex.get(p.attesterIndex);
    if (prior !== undefined && prior !== theirs) {
      throw coded(
        `DKG equivocation: participant ${p.attesterIndex} attested ` +
        'two different qualified-set views',
        'ZION_DKG_EQUIVOCATION');
    }
    if (prior !== undefined) continue; // identical replay counts once
    seenByIndex.set(p.attesterIndex, theirs);
    (theirs === mine ? attesting : dissenting).push(p.attesterIndex);
  }
  attesting.sort((a, b) => a - b); dissenting.sort((a, b) => a - b);
  if (attesting.length < quorum) {
    throw coded(
      `DKG qualified-set agreement not reached: ${attesting.length} ` +
      `matching attestations < quorum ${quorum}` +
      (dissenting.length ? ` (dissenting: ${dissenting.join(',')})` : ''),
      'ZION_DKG_NO_AGREEMENT');
  }
  return Object.freeze({ agreed: true, quorum,
    attestingIndexes: Object.freeze(attesting),
    dissentingIndexes: Object.freeze(dissenting),
    rejectedAttestations: rejected, ...view });
}

/**
 * Apply a proactive refresh: sum zero-constant refresh shares onto the
 * current share, moving epoch -> epoch+1 with the same secret and an
 * updated aggregate commitment set. Any invalid/missing refresh share
 * aborts without touching the current share.
 */
export function applyDkgRefresh({
  current, announcements, receivedShares, expectedDealerNodeIds = null,
  now, maxClockSkewMs,
} = {}) {
  const { epoch, threshold, participantIndexes, index: myIndex } = current;
  validateRound({ epoch, threshold, participantIndexes });
  let shareSum = scalarFromBuffer(current.share, 'current share');
  const aggregate = parseCommitments(current.aggregateCommitments, threshold);
  const dealers = [];
  const seen = new Set();
  for (const message of announcements ?? []) {
    const dealing = verifyDkgAnnouncement(message, {
      epoch: epoch + 1, threshold, participantIndexes,
      purpose: 'refresh-zero', expectedDealerNodeIds, now, maxClockSkewMs,
    });
    if (seen.has(dealing.dealerIndex)) {
      throw coded('Duplicate refresh dealing', 'ZION_DKG_INVALID_DEALING');
    }
    seen.add(dealing.dealerIndex);
    const received = receivedShares?.get(dealing.dealerIndex);
    if (!verifyShareAgainstCommitments(myIndex, received,
        dealing.commitments)) {
      throw coded('Refresh share failed Feldman check; refresh aborted',
        'ZION_DKG_REFRESH_ABORTED');
    }
    dealers.push(dealing);
    shareSum = modQ(shareSum + scalarFromBuffer(received));
    parseCommitments(dealing.commitments, threshold)
      .forEach((c, j) => { aggregate[j] = (aggregate[j] * c) % P; });
  }
  if (dealers.length < threshold) {
    throw coded('Refresh aborted: fewer than threshold refresh dealers',
      'ZION_DKG_REFRESH_ABORTED');
  }
  const aggregateCommitments = aggregate.map((c) =>
    elementToBuffer(c).toString('hex'));
  return {
    ...current, epoch: epoch + 1, share: scalarToBuffer(shareSum),
    aggregateCommitments,
    transcriptHash: transcriptHashOf({
      refreshOf: current.transcriptHash, epoch: epoch + 1,
      dealers: dealers.map((d) => d.dealerIndex).sort((a, b) => a - b),
      aggregateCommitments,
    }),
  };
}

/**
 * Reconstruct the secret from >= threshold shares (Lagrange at x=0).
 * Below threshold is refused outright; when aggregateCommitments are
 * given every share is Feldman-checked first. Callers should prefer
 * threshold operations over reconstruction; this exists for tests and
 * controlled recovery, and the returned buffer must be wiped.
 */
export function reconstructDkgSecret(shares, {
  threshold, aggregateCommitments = null,
} = {}) {
  if (!Array.isArray(shares) || shares.length < threshold) {
    throw coded('Below-threshold reconstruction refused',
      'ZION_DKG_BELOW_THRESHOLD');
  }
  const indexes = shares.map((s) => s?.index);
  if (new Set(indexes).size !== indexes.length ||
      indexes.some((i) => !Number.isSafeInteger(i) || i < 1 || i > 255)) {
    throw coded('Invalid share indexes', 'ZION_DKG_INVALID_SHARE');
  }
  let secret = 0n;
  for (const { index, share } of shares) {
    if (aggregateCommitments !== null &&
        !verifyShareAgainstCommitments(index, share, aggregateCommitments)) {
      throw coded(`Share ${index} failed Feldman check`,
        'ZION_DKG_INVALID_SHARE');
    }
    let lambda = 1n;
    for (const other of indexes) {
      if (other === index) continue;
      const denominator = modQ(BigInt(other - index));
      lambda = modQ(lambda * BigInt(other) *
        modPow(denominator, Q - 2n, Q));
    }
    secret = modQ(secret + lambda * scalarFromBuffer(share));
  }
  return scalarToBuffer(secret);
}

// --- Authenticated, encrypted share delivery (dealer -> recipient) ---
const deliveryAad = (meta) =>
  Buffer.from(canonical({ protocol: SHARE_DELIVERY_PROTOCOL, ...meta }));
function parseX25519(pem, kind) {
  try {
    const key = kind === 'public' ? createPublicKey(pem)
      : createPrivateKey(pem);
    if (key.asymmetricKeyType !== 'x25519') throw new Error('type');
    return key;
  } catch { throw new TypeError(`Invalid X25519 ${kind} key`); }
}
export function encryptShareForRecipient({
  share, recipientPublicKeyPem, dealerIdentity, epoch, dealerIndex,
  recipientIndex, announcementHash,
} = {}) {
  scalarFromBuffer(share);
  if (!/^[a-f0-9]{64}$/.test(announcementHash ?? '')) {
    throw new TypeError('announcementHash (sha256 hex) required');
  }
  const meta = { epoch, dealerIndex, recipientIndex, announcementHash };
  const ephemeral = generateKeyPairSync('x25519');
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  let shared; let key;
  try {
    shared = diffieHellman({ privateKey: ephemeral.privateKey,
      publicKey: parseX25519(recipientPublicKeyPem, 'public') });
    key = Buffer.from(hkdfSync('sha256', shared, salt,
      deliveryAad(meta), 32));
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(deliveryAad(meta));
    const ciphertext = Buffer.concat([cipher.update(share), cipher.final()]);
    return signPeerMessage(dealerIdentity, {
      type: SHARE_DELIVERY_PROTOCOL, ...meta,
      ephemeralPublicKeyPem:
        ephemeral.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      salt: salt.toString('base64'), nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
    });
  } finally { wipeBuffer(shared); wipeBuffer(key); }
}
export function decryptShareFromDealer(message, {
  recipientPrivateKeyPem, epoch, dealerIndex, recipientIndex,
  announcementHash, expectedDealerNodeId = null, now, maxClockSkewMs,
} = {}) {
  const verified = verifyPeerMessage(message, { now, maxClockSkewMs });
  if (!verified.ok) {
    throw coded(`Share delivery rejected: ${verified.reason}`,
      'ZION_DKG_INVALID_DELIVERY');
  }
  if (expectedDealerNodeId !== null &&
      verified.nodeId !== expectedDealerNodeId) {
    throw coded('Share delivery dealer mismatch',
      'ZION_DKG_INVALID_DELIVERY');
  }
  const p = verified.payload;
  const meta = { epoch, dealerIndex, recipientIndex, announcementHash };
  if (p.type !== SHARE_DELIVERY_PROTOCOL ||
      canonical({ epoch: p.epoch, dealerIndex: p.dealerIndex,
        recipientIndex: p.recipientIndex,
        announcementHash: p.announcementHash }) !== canonical(meta)) {
    throw coded('Share delivery does not match the expected round',
      'ZION_DKG_INVALID_DELIVERY');
  }
  let shared; let key;
  try {
    shared = diffieHellman({
      privateKey: parseX25519(recipientPrivateKeyPem, 'private'),
      publicKey: parseX25519(p.ephemeralPublicKeyPem, 'public'),
    });
    key = Buffer.from(hkdfSync('sha256', shared,
      Buffer.from(p.salt, 'base64'), deliveryAad(meta), 32));
    const decipher = createDecipheriv('aes-256-gcm', key,
      Buffer.from(p.nonce, 'base64'));
    decipher.setAAD(deliveryAad(meta));
    decipher.setAuthTag(Buffer.from(p.tag, 'base64'));
    const share = Buffer.concat([
      decipher.update(Buffer.from(p.ciphertext, 'base64')),
      decipher.final()]);
    scalarFromBuffer(share);
    return share;
  } catch (error) {
    if (error.code) throw error;
    throw coded('Share delivery decryption failed',
      'ZION_DKG_INVALID_DELIVERY');
  } finally { wipeBuffer(shared); wipeBuffer(key); }
}
export const dkgAnnouncementHash = (announcement) =>
  sha256hex(canonical(announcement.payload));

// --- Share at rest (AEAD + metadata AAD + stale-epoch rejection) ---
const AT_REST_FIELDS = ['protocol', 'metadata', 'nonce', 'ciphertext', 'tag'];
const METADATA_FIELDS = ['epoch', 'index', 'threshold', 'nodeId',
  'groupKeyId', 'transcriptHash'];
function validateMetadata(metadata) {
  if (!metadata || typeof metadata !== 'object' ||
      Reflect.ownKeys(metadata).length !== METADATA_FIELDS.length ||
      METADATA_FIELDS.some((f) => !(f in metadata)) ||
      !Number.isSafeInteger(metadata.epoch) || metadata.epoch < 1 ||
      !Number.isSafeInteger(metadata.index) ||
      metadata.index < 1 || metadata.index > 255 ||
      !Number.isSafeInteger(metadata.threshold) || metadata.threshold < 2 ||
      !/^[a-f0-9]{64}$/.test(metadata.nodeId ?? '') ||
      !/^[a-f0-9]{64}$/.test(metadata.groupKeyId ?? '') ||
      !/^[a-f0-9]{64}$/.test(metadata.transcriptHash ?? '')) {
    throw coded('Invalid share-at-rest metadata', 'ZION_DKG_INVALID_SHARE');
  }
  return Object.fromEntries(METADATA_FIELDS.map((f) => [f, metadata[f]]));
}
const atRestAad = (metadata) =>
  Buffer.from(canonical({ protocol: SHARE_AT_REST_PROTOCOL, metadata }));
function atRestKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError(
      'Share-at-rest key must be a 32-byte Buffer held apart from the envelope');
  }
  return key;
}
export function sealShareAtRest({ share, metadata, key } = {}) {
  scalarFromBuffer(share);
  const meta = validateMetadata(metadata);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', atRestKey(key), nonce);
  cipher.setAAD(atRestAad(meta));
  const ciphertext = Buffer.concat([cipher.update(share), cipher.final()]);
  return Object.freeze({
    protocol: SHARE_AT_REST_PROTOCOL, metadata: Object.freeze(meta),
    nonce: nonce.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  });
}
/**
 * Open a sealed share. `expected` pins the current epoch/index/node/
 * group/transcript: a stale-epoch share is rejected fail-closed with
 * ZION_DKG_STALE_SHARE before any decryption attempt, and any metadata
 * transplant or tampering fails AEAD authentication.
 */
export function openShareAtRest(envelope, { key, expected } = {}) {
  if (!envelope || typeof envelope !== 'object' ||
      Reflect.ownKeys(envelope).length !== AT_REST_FIELDS.length ||
      AT_REST_FIELDS.some((f) => !(f in envelope)) ||
      envelope.protocol !== SHARE_AT_REST_PROTOCOL) {
    throw coded('Invalid share-at-rest envelope', 'ZION_DKG_INVALID_SHARE');
  }
  const meta = validateMetadata(envelope.metadata);
  const want = validateMetadata(expected);
  if (meta.epoch !== want.epoch) {
    throw coded(
      `Stale DKG share rejected: epoch ${meta.epoch} != current ${want.epoch}`,
      'ZION_DKG_STALE_SHARE');
  }
  if (canonical(meta) !== canonical(want)) {
    throw coded('Share-at-rest metadata does not match this node/round',
      'ZION_DKG_INVALID_SHARE');
  }
  try {
    const decipher = createDecipheriv('aes-256-gcm', atRestKey(key),
      Buffer.from(envelope.nonce, 'base64'));
    decipher.setAAD(atRestAad(meta));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const share = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
      decipher.final()]);
    scalarFromBuffer(share);
    return share;
  } catch (error) {
    if (error.code) throw error;
    throw coded('Share-at-rest authentication failed (tampered or wrong key)',
      'ZION_DKG_INVALID_SHARE');
  }
}
/** Open, use, and always wipe the plaintext share afterwards. */
export async function withShareAtRest(envelope, options, use) {
  const share = openShareAtRest(envelope, options);
  try { return await use(share); } finally { wipeBuffer(share); }
}
