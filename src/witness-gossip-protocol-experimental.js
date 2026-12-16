// EXPERIMENTAL Research Preview, opt-in only -- not wired into any
// default path, no maturity/security claim. Integrated multi-node form
// of the gossip/witness/quorum mechanism (PRs #165-#169): operator-signed
// fork announcements travel as JSON wire objects between witness nodes
// over finite-contact gossip (fanout x rounds, seeded schedule), each
// honest opted-in node abstains if its local view contains a conflicting
// operator announcement, otherwise it cosigns through the real
// WitnessCosigner; cosignatures assemble into a verifiable quorum
// certificate and a split view yields attributable equivocation
// evidence. Adversary model, explicit: malicious witnesses cosign every
// fork (bypassing anti-rollback state) and never relay; opted-out nodes
// neither relay nor cosign. Transport is in-memory here -- no network,
// persistence, or peer discovery is claimed. The N=13,k=8 point
// (perfect gossip: quorum 0.9198, conflict 0.0056) is FRAGILE under the
// guard in witness-gossip-quorum-experimental.js, and finite contacts
// never "qualify", so a run refuses unless the caller passes
// acknowledgeExperimental:true.
import { createHash, createPublicKey } from 'node:crypto';
import { cachedEd25519Sign, cachedEd25519Verify, checkpointBytes }
  from './witness-cosigning.js';
import { createForkAnnouncement, evaluateWitnessGossipConfig,
  isValidForkAnnouncement, validateWitnessGossipParameters,
  verifyEquivocationEvidence }
  from './witness-gossip-quorum-experimental.js';

const keyIdCache = new WeakMap();
const keyId = (key) => {
  let id = keyIdCache.get(key);
  if (!id) { id = key.export({ type: 'spki', format: 'der' }).toString('base64');
    keyIdCache.set(key, id); }
  return id;
};
// Bounded memoization of pure verification results (same wire + same
// operator key always verifies identically); semantics unchanged, it
// only avoids re-paying Ed25519 verify for known announcements/certs.
const verifyCache = new Map();
function memoizedVerify(cacheKey, compute) {
  let v = verifyCache.get(cacheKey);
  if (v === undefined) {
    if (verifyCache.size >= 4096) verifyCache.clear();
    v = compute(); verifyCache.set(cacheKey, v);
  }
  return v;
}
const rng = (seed) => { let s = seed >>> 0 || 1;
  return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; };
const sameCp = (a, b) => a && b && a.size === b.size && Buffer.from(a.root).equals(Buffer.from(b.root));

export function encodeForkAnnouncement(a) {
  if (!isValidForkAnnouncement(a)) throw new Error('invalid fork announcement');
  return Object.freeze({ v: 1, size: a.size, root: Buffer.from(a.root).toString('base64'),
    signer: keyId(a.publicKey), signature: Buffer.from(a.signature).toString('base64') });
}
function decodeForkAnnouncement(wire) {
  try {
    if (!wire || wire.v !== 1 || !Number.isSafeInteger(wire.size) || wire.size < 0) return null;
    const root = Buffer.from(wire.root, 'base64');
    const signature = Buffer.from(wire.signature, 'base64');
    const signer = Buffer.from(wire.signer, 'base64');
    if (root.length !== 32 || signature.length !== 64 || !signer.length || signer.length > 512)
      return null;
    const publicKey = createPublicKey({ key: signer, format: 'der', type: 'spki' });
    if (keyId(publicKey) !== wire.signer) return null; // canonical encoding only
    return { size: wire.size, root, signature, publicKey };
  } catch { return null; }
}
const announcementId = (a) => createHash('sha256')
  .update(`${a.size}\n`).update(a.root).update(a.signature).digest('hex');
// Wire identity (all signed fields) lets a node drop duplicates before
// paying Ed25519 verification again -- same fields, same announcement.
const wireId = (w) => w && typeof w === 'object'
  ? createHash('sha256').update(`${w.v}\n${w.size}\n${w.root}\n${w.signer}\n${w.signature}`).digest('hex')
  : null;

export class ExperimentalWitnessNode {
  constructor({ cosigner, optedIn = true, malicious = false, echoWire = false, withholdCosign = false, operatorPublicKey } = {}) {
    if (!cosigner?.privateKey || !cosigner?.publicKey || !operatorPublicKey)
      throw new Error('witness node requires cosigner and operatorPublicKey');
    this.cosigner = cosigner;
    this.optedIn = !!optedIn;
    this.malicious = !!malicious;
    this.echoWire = !!echoWire; // adversary variant: echoes known wires in recovery
    this.withholdCosign = !!withholdCosign; // adversary variant: publishes cosign only after release phase
    this.operatorPublicKey = operatorPublicKey;
    this.operatorId = keyId(operatorPublicKey);
    this.id = keyId(cosigner.publicKey);
    this.known = new Map(); // announcementId -> {a, wire} verified operator announcement
    this.seenWires = new Set();
    this.available = true; // disconnected nodes neither receive, relay, nor cosign
  }
  // Returns 'accepted' | 'duplicate' | 'uncorroborated' | 'invalid' | 'opted-out'.
  // Only operator-signed announcements enter the local view; a valid
  // witness-signed fork is uncorroborated and can never force abstention.
  setAvailable(available) { this.available = !!available; return this.available; }
  receive(wire) {
    if (!this.optedIn) return 'opted-out';
    if (!this.available) return 'unavailable';
    const id = wireId(wire);
    if (id && this.seenWires.has(id)) return 'duplicate';
    // Decode+verify+classify is a pure function of (wire, operator).
    const checked = memoizedVerify(`ann:${this.operatorId}:${id}`, () => {
      const a = decodeForkAnnouncement(wire);
      if (!a || !isValidForkAnnouncement(a)) return { kind: 'invalid' };
      if (keyId(a.publicKey) !== this.operatorId) return { kind: 'uncorroborated' };
      return { kind: 'operator', a: { ...a, root: Buffer.from(a.root),
        signature: Buffer.from(a.signature) } };
    });
    if (checked.kind !== 'operator') return checked.kind;
    const a = checked.a;
    if (id) this.seenWires.add(id);
    const aid = announcementId(a);
    if (this.known.has(aid)) return 'duplicate';
    this.known.set(aid, { a, wire: Object.freeze({ v: 1, size: a.size,
      root: a.root.toString('base64'), signer: keyId(a.publicKey),
      signature: a.signature.toString('base64') }) });
    return 'accepted';
  }
  announcementWires() { return [...this.known.values()].map((e) => e.wire); }
  knowsConflict(cp) {
    return [...this.known.values()].some(({ a }) => a.size === cp.size && !a.root.equals(cp.root));
  }
  knowsSplit() {
    const seen = new Map();
    for (const { a } of this.known.values()) {
      const prev = seen.get(a.size);
      if (prev && !prev.equals(a.root)) return true;
      seen.set(a.size, a.root);
    }
    return false;
  }
  // Restart recovery: export only verified operator wires; import
  // re-runs full receive() validation, so tampered/foreign state can
  // never enter the view. Cosigner anti-rollback state is NOT exported.
  exportState() { return { v: 1, announcements: this.announcementWires() }; }
  importState(state) {
    const counts = { accepted: 0, duplicate: 0, rejected: 0 };
    if (!state || state.v !== 1 || !Array.isArray(state.announcements) ||
        state.announcements.length > 4096) return { ...counts, rejected: 1 };
    for (const wire of state.announcements) {
      const r = this.receive(wire);
      if (r === 'accepted') counts.accepted++;
      else if (r === 'duplicate') counts.duplicate++;
      else counts.rejected++;
    }
    return counts;
  }
  decide(checkpoint, proof = []) {
    if (!this.optedIn) return { decision: 'opted-out' };
    if (!this.available) return { decision: 'unavailable' };
    if (this.malicious) // adversary: cosigns every fork, ignores gossip/state
      return { decision: 'cosigned',
        signature: cachedEd25519Sign(this.cosigner.privateKey, checkpointBytes(checkpoint)) };
    if (this.knowsConflict(checkpoint)) return { decision: 'abstained-split' };
    try { return { decision: 'cosigned', signature: this.cosigner.cosign(checkpoint, proof) }; }
    catch { return { decision: 'refused' }; } // fork/rollback vs persisted state
  }
}

// Anti-entropy between two reconnected honest opted-in nodes: exchange
// verified operator wires both ways. Malicious/opted-out/unavailable
// peers exchange nothing (no relay through them, ever).
export function syncExperimentalWitnessNodes(a, b) {
  const usable = (n) => n?.optedIn && !n.malicious && n.available;
  if (!usable(a) || !usable(b) || a === b)
    return { status: 'refused', acceptedByA: 0, acceptedByB: 0 };
  const mine = a.announcementWires(), theirs = b.announcementWires();
  const count = (node, wires) => wires.filter((w) => node.receive(w) === 'accepted').length;
  return { status: 'synced', acceptedByA: count(a, theirs), acceptedByB: count(b, mine) };
}

// Single source for deficit-release arithmetic (see docs cycles):
// bound = worst-case malicious count trusted by the release rules,
// target = phase-1+released goal (honest >=k even if bound cosigners
// are malicious), floor = k-bound, hybridT = no-novel wire peers that
// bound any conflicting total <k, optOutAdjustedT likewise when roster
// opted-out nodes cannot cosign. Pure; throws on invalid shape.
export function witnessReleaseParameters(n, k, optedOut = 0) {
  if (!Number.isSafeInteger(n) || n < 2 || n > 64 ||
      !Number.isSafeInteger(k) || k < 1 || k > n ||
      !Number.isSafeInteger(optedOut) || optedOut < 0 || optedOut > n)
    throw new Error('invalid witness release parameters');
  const bound = Math.floor((n - 1) / 3);
  return Object.freeze({ n, k, bound, target: k + bound, floor: k - bound,
    hybridT: Math.max(1, n - k + bound),
    optOutAdjustedT: Math.max(1, n - k + bound - optedOut) });
}

export function verifyQuorumCertificate(cert, witnessPublicKeys, k) {
  const roster = new Map((witnessPublicKeys ?? []).map((key) => [keyId(key), key]));
  let count = 0;
  try {
    if (!cert || cert.v !== 1 || !Array.isArray(cert.entries) || cert.entries.length > 64 ||
        !Number.isSafeInteger(k) || k < 1) return { count: 0, quorum: false };
    const cp = { size: cert.checkpoint.size,
      root: Buffer.from(cert.checkpoint.root, 'base64') };
    const bytes = checkpointBytes(cp); // validates size/root shape
    const seen = new Set();
    for (const e of cert.entries) {
      const key = roster.get(e.witness);
      if (!key || seen.has(e.witness)) continue; // one witness, one vote
      const sig = Buffer.from(e.signature, 'base64');
      if (sig.length === 64 && memoizedVerify(
        `cert:${e.witness}:${cp.size}:${cp.root.toString('base64')}:${e.signature}`,
        () => cachedEd25519Verify(key, bytes, sig))) { seen.add(e.witness); count++; }
    }
  } catch { return { count: 0, quorum: false }; }
  return { count, quorum: count >= k };
}

// Hash-chained release audit: tamper-evidence for the opt-in audit
// transcript. Canonical record = decision fields only (seq/prevHash/
// hash excluded); head {count,hash} is the commitment a verifier
// needs to detect tail truncation. NOT a signature: a forged whole
// chain recomputes cleanly, so the head must be anchored out-of-band.
const RELEASE_AUDIT_GENESIS = createHash('sha256')
  .update('zion-witness-release-audit-v1').digest('hex');
const releaseAuditRecordHash = (prevHash, r) => createHash('sha256')
  .update(prevHash).update('\n').update(JSON.stringify([
    r.checkpoint?.size, r.checkpoint?.root, r.witness, r.phase1Entries,
    r.cap, r.fullDeficit, r.wirePeers, r.hybridT, r.decision]))
  .digest('hex');
export function verifyReleaseAuditChain(records, head = null) {
  const invalid = (error) => ({ valid: false, count: 0,
    headHash: RELEASE_AUDIT_GENESIS, error });
  if (!Array.isArray(records) || records.length > 4096)
    return invalid('records-shape');
  let prevHash = RELEASE_AUDIT_GENESIS;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (!r || r.seq !== i || r.prevHash !== prevHash ||
        typeof r.hash !== 'string' ||
        !Number.isSafeInteger(r.checkpoint?.size) ||
        typeof r.checkpoint?.root !== 'string' ||
        typeof r.witness !== 'string' ||
        ![r.phase1Entries, r.cap, r.fullDeficit, r.wirePeers, r.hybridT]
          .every(Number.isSafeInteger) ||
        !['released', 'cap-blocked', 'conflict', 'wrong-view', 'refused']
          .includes(r.decision))
      return invalid(`record-${i}-shape`);
    if (releaseAuditRecordHash(prevHash, r) !== r.hash)
      return invalid(`record-${i}-hash`);
    prevHash = r.hash;
  }
  if (head !== null && (head?.count !== records.length ||
      head?.hash !== prevHash)) return invalid('head-mismatch');
  return { valid: true, count: records.length, headHash: prevHash,
    error: null };
}

// Quorum-signed audit head: available opted-in witnesses sign the head
// (count+hash), anchoring the chain against whole-chain forgery.
// Signers are assumed to have verified the transcript first (not
// modeled); malicious signers count toward k, as in the certificate.
const releaseAuditHeadBytes = (head) => Buffer.from(head.contextHash
  ? `zion-witness-release-audit-head-v2\n${head.count}\n${head.hash}\n${head.contextHash}\n`
  : `zion-witness-release-audit-head-v1\n${head.count}\n${head.hash}\n`);
// Context binding: a signed head attests one run shape (n, k,
// operator, checkpoint set), not any run sharing signers. Canonical
// hash over validated fields only; null on malformed context.
// Optional epoch+nonce (both or neither) bind freshness identity:
// legacy contexts hash exactly as before; epoch/nonce contexts use a
// v2 payload so the two can never collide.
export function releaseAuditContextHash(context) {
  try {
    if (!context || context.v !== 1 ||
        !Number.isSafeInteger(context.n) || context.n < 2 || context.n > 64 ||
        !Number.isSafeInteger(context.k) || context.k < 1 || context.k > context.n ||
        typeof context.operator !== 'string' || !context.operator ||
        context.operator.length > 1024 ||
        !Array.isArray(context.checkpoints) ||
        !context.checkpoints.length || context.checkpoints.length > 4 ||
        context.checkpoints.some((c) => !Number.isSafeInteger(c?.size) ||
          c.size < 0 || typeof c?.root !== 'string' ||
          Buffer.from(c.root, 'base64').length !== 32) ||
        (context.epoch === undefined) !== (context.nonce === undefined) ||
        (context.epoch !== undefined &&
          (!Number.isSafeInteger(context.epoch) || context.epoch < 0 ||
           typeof context.nonce !== 'string' ||
           !/^[0-9a-f]{32,64}$/.test(context.nonce) ||
           context.nonce.length % 2 !== 0)))
      return null;
    const base = [context.n, context.k, context.operator,
      context.checkpoints.map((c) => [c.size, c.root])];
    return createHash('sha256').update(JSON.stringify(
      context.epoch === undefined ? base
        : ['v2', ...base, context.epoch, context.nonce])).digest('hex');
  } catch { return null; }
}
export function verifyReleaseAuditHeadQuorum(head, signatures,
    witnessPublicKeys, k, expectedContext = null) {
  const roster = new Map((witnessPublicKeys ?? []).map((key) => [keyId(key), key]));
  let count = 0;
  try {
    if (!head || !Number.isSafeInteger(head.count) || head.count < 0 ||
        typeof head.hash !== 'string' || !/^[0-9a-f]{64}$/.test(head.hash) ||
        (head.contextHash !== undefined &&
          (typeof head.contextHash !== 'string' ||
           !/^[0-9a-f]{64}$/.test(head.contextHash))) ||
        !Array.isArray(signatures) || signatures.length > 64 ||
        !Number.isSafeInteger(k) || k < 1) return { count: 0, quorum: false };
    // Anti-replay: expected context must hash to the signed
    // contextHash; mismatch (or unbound head) counts zero.
    if (expectedContext !== null &&
        releaseAuditContextHash(expectedContext) !== head.contextHash)
      return { count: 0, quorum: false };
    const bytes = releaseAuditHeadBytes(head), seen = new Set();
    for (const e of signatures) {
      const key = roster.get(e?.witness);
      if (!key || seen.has(e.witness)) continue; // one witness, one vote
      const sig = Buffer.from(e.signature, 'base64');
      if (sig.length === 64 && cachedEd25519Verify(key, bytes, sig)) {
        seen.add(e.witness); count++;
      }
    }
  } catch { return { count: 0, quorum: false }; }
  return { count, quorum: count >= k };
}

// Verified attestation: sign only a transcript that verifies.
// Refuses (null) a broken/truncated chain, a context-bound head
// without its context or with a mismatched one, and own records
// that are duplicated per checkpoint or outside the context set.
// A malicious signer can ignore this; honest signers using it can
// no longer be tricked into attesting a forged transcript.
export function attestReleaseAuditHead({ records, head, context = null,
    cosigner } = {}) {
  try {
    if (!cosigner?.privateKey || !cosigner?.publicKey) return null;
    if (!verifyReleaseAuditChain(records, head).valid) return null;
    if (head.contextHash !== undefined || context !== null) {
      if (!context || releaseAuditContextHash(context) !== head.contextHash)
        return null;
    }
    const id = keyId(cosigner.publicKey);
    const ownCheckpoints = new Set();
    for (const r of records) {
      if (r.witness !== id) continue;
      const key = `${r.checkpoint.size}:${r.checkpoint.root}`;
      if (ownCheckpoints.has(key)) return null;
      ownCheckpoints.add(key);
      if (context && !context.checkpoints.some((c) =>
          c.size === r.checkpoint.size && c.root === r.checkpoint.root))
        return null;
    }
    return { witness: id, signature: cachedEd25519Sign(cosigner.privateKey,
      releaseAuditHeadBytes(head)).toString('base64') };
  } catch { return null; }
}

// External epoch anchor checkpoint: an independent anchor signer
// countersigns {subject, epoch, count} (subject = guard operator id
// or attester witness id; count = nonces/heads held at that epoch),
// giving guard/attester an epoch floor that survives state deletion
// or rollback to an older validly signed snapshot on cold restart.
// Opt-in only; anchor honesty/checkpoint freshness are out of band.
const ANCHOR_KIND = 'zion-release-audit-epoch-anchor';
const anchorBytes = (anchor, subject, epoch, count) => Buffer.from(
  `${ANCHOR_KIND}-v1\n${JSON.stringify([anchor, subject, epoch, count])}\n`);
const validAnchorFields = (subject, epoch, count) =>
  typeof subject === 'string' && !!subject && subject.length <= 1024 &&
  Number.isSafeInteger(epoch) && epoch >= 0 &&
  Number.isSafeInteger(count) && count >= 0 && count <= 65536;
export function createReleaseAuditEpochAnchorCheckpoint(
    { signer, subject, epoch, count } = {}) {
  if (!signer?.privateKey || !signer?.publicKey ||
      !validAnchorFields(subject, epoch, count))
    throw new Error('invalid release audit epoch anchor checkpoint');
  const anchor = keyId(signer.publicKey);
  return { v: 1, kind: ANCHOR_KIND, anchor, subject, epoch, count,
    signature: cachedEd25519Sign(signer.privateKey,
      anchorBytes(anchor, subject, epoch, count)).toString('base64') };
}
// Anchor keys: singular (original) or a list during key rotation --
// a checkpoint must verify under a listed key whose id matches its
// `anchor` field. Listing a previous key keeps trusting it until
// callers drop it; rotation is explicit, never implicit.
const anchorKeyList = (anchorPublicKey, anchorPublicKeys) => {
  if (anchorPublicKey !== null && anchorPublicKeys !== null) return null;
  if (anchorPublicKeys !== null)
    return Array.isArray(anchorPublicKeys) &&
      anchorPublicKeys.length >= 1 && anchorPublicKeys.length <= 16
      ? anchorPublicKeys : null;
  return anchorPublicKey === null ? [] : [anchorPublicKey];
};
function parseAnchorCheckpoint(checkpoint, anchorKeys) {
  const bad = () => {
    throw new Error('invalid release audit epoch anchor checkpoint'); };
  const keys = Array.isArray(anchorKeys) ? anchorKeys : [anchorKeys];
  let anchorPublicKey = null;
  try {
    anchorPublicKey = keys.find((k) => k && checkpoint &&
      keyId(k) === checkpoint.anchor) ?? null;
  } catch { bad(); }
  if (!anchorPublicKey || !checkpoint || checkpoint.v !== 1 ||
      checkpoint.kind !== ANCHOR_KIND ||
      !validAnchorFields(checkpoint.subject, checkpoint.epoch,
        checkpoint.count) ||
      typeof checkpoint.signature !== 'string') bad();
  try {
    if (!cachedEd25519Verify(anchorPublicKey,
        anchorBytes(checkpoint.anchor, checkpoint.subject,
        checkpoint.epoch, checkpoint.count),
        Buffer.from(checkpoint.signature, 'base64'))) bad();
  } catch (e) {
    if (e.message ===
        'invalid release audit epoch anchor checkpoint') throw e;
    bad();
  }
  return { subject: checkpoint.subject, epoch: checkpoint.epoch,
    count: checkpoint.count };
}
export function verifyReleaseAuditEpochAnchorCheckpoint(checkpoint,
    anchorPublicKey) {
  try { parseAnchorCheckpoint(checkpoint,
    Array.isArray(anchorPublicKey) ? anchorPublicKey
      : [anchorPublicKey]); return true; }
  catch { return false; }
}
// subject -> {epoch, count}; duplicate subjects throw (ambiguous floor).
function parseAnchorFloors(checkpoints, anchorKeys) {
  const floors = new Map();
  for (const cp of checkpoints) {
    const f = parseAnchorCheckpoint(cp, anchorKeys);
    if (floors.has(f.subject))
      throw new Error('invalid release audit epoch anchor checkpoint');
    floors.set(f.subject, f);
  }
  return floors;
}
// A held state satisfies a floor iff epoch is above it, or equal
// with at least the anchored count (shrinking at equal epoch is a
// rollback). Absent state (epoch null) never satisfies a floor.
const meetsFloor = (epoch, count, floor) => epoch !== null &&
  (epoch > floor.epoch || (epoch === floor.epoch && count >= floor.count));

// Anti-rollback attester: stateful wrapper over the verified
// attestation. State advances only on a signature actually issued,
// so a forged transcript cannot poison the epoch window. Refuses
// stale epochs and a different head under an attested epoch+nonce
// (operator equivocation within an epoch); same-head re-attestation
// is idempotent. Opt-in persistence: exportState()/restore via
// {state}, always signed by the cosigner key, strict fail-closed
// validation, so a restart no longer forgets. Opt-in external epoch
// anchor ({anchorPublicKey, anchorCheckpoint}) floors the epoch so
// rollback to an older signed snapshot -- or deleting state -- is
// detected/refused on cold restart (see docs).
const ATTESTER_STATE_KIND = 'zion-release-audit-attester';
const attesterStateBytes = (witness, epoch, heads) => Buffer.from(
  `${ATTESTER_STATE_KIND}-state-v1\n${JSON.stringify([witness, epoch, heads])}\n`);
function parseAttesterState(state, cosigner, maxHeadsPerEpoch) {
  const bad = () => { throw new Error('invalid release audit attester state'); };
  const witness = keyId(cosigner.publicKey);
  if (!state || state.v !== 1 || state.kind !== ATTESTER_STATE_KIND ||
      state.witness !== witness ||
      !(state.epoch === null ||
        (Number.isSafeInteger(state.epoch) && state.epoch >= 0)) ||
      !Array.isArray(state.heads) ||
      state.heads.length > maxHeadsPerEpoch ||
      (state.epoch === null && state.heads.length !== 0) ||
      typeof state.signature !== 'string') bad();
  const heads = new Map();
  for (const entry of state.heads) {
    if (!Array.isArray(entry) || entry.length !== 2 ||
        typeof entry[0] !== 'string' ||
        !/^[0-9a-f]{32,64}$/.test(entry[0]) || entry[0].length % 2 !== 0 ||
        typeof entry[1] !== 'string' || !/^[0-9a-f]{64}$/.test(entry[1]) ||
        heads.has(entry[0])) bad();
    heads.set(entry[0], entry[1]);
  }
  const canonical = [...heads.entries()].sort(([a], [b]) => (a < b ? -1 : 1));
  try {
    if (!cachedEd25519Verify(cosigner.publicKey,
        attesterStateBytes(witness, state.epoch, canonical),
        Buffer.from(state.signature, 'base64'))) bad();
  } catch (e) {
    if (e.message === 'invalid release audit attester state') throw e;
    bad();
  }
  return { lastEpoch: state.epoch, heads };
}
export function createReleaseAuditAttester(cosigner,
    { requireEpochNonce = true, maxHeadsPerEpoch = 1024,
      state = null, anchorPublicKey = null, anchorPublicKeys = null,
      anchorCheckpoint = null } = {}) {
  const anchorKeys = anchorKeyList(anchorPublicKey, anchorPublicKeys);
  if (!cosigner?.privateKey || !cosigner?.publicKey ||
      !Number.isSafeInteger(maxHeadsPerEpoch) || maxHeadsPerEpoch < 1 ||
      maxHeadsPerEpoch > 65536 || anchorKeys === null ||
      (anchorKeys.length === 0) !== (anchorCheckpoint === null))
    throw new Error('invalid release audit attester parameters');
  const floor = anchorCheckpoint === null ? null
    : parseAnchorCheckpoint(anchorCheckpoint, anchorKeys);
  if (floor && floor.subject !== keyId(cosigner.publicKey))
    throw new Error('invalid release audit epoch anchor checkpoint');
  const restored = state === null ? { lastEpoch: null, heads: new Map() }
    : parseAttesterState(state, cosigner, maxHeadsPerEpoch);
  // Restored state below the anchor floor is a rollback: refuse to
  // start. No state at all is allowed; attest() enforces the floor.
  if (floor && state !== null &&
      !meetsFloor(restored.lastEpoch, restored.heads.size, floor))
    throw new Error('invalid release audit epoch anchor checkpoint');
  let lastEpoch = restored.lastEpoch;
  let heads = restored.heads; // nonce -> head hash, current epoch only
  return Object.freeze({
    attest({ records, head, context = null } = {}) {
      try {
        if (requireEpochNonce && context?.epoch === undefined) return null;
        const epoch = context?.epoch;
        // Anchor floor: below-floor (or epoch-less) attestation is
        // refused even with no restored state.
        if (floor && (epoch === undefined || epoch < floor.epoch))
          return null;
        if (epoch !== undefined && lastEpoch !== null && epoch < lastEpoch)
          return null;
        if (epoch !== undefined && epoch === lastEpoch &&
            heads.has(context.nonce) && heads.get(context.nonce) !== head?.hash)
          return null;
        if (epoch !== undefined && epoch === lastEpoch &&
            !heads.has(context.nonce) && heads.size >= maxHeadsPerEpoch)
          return null;
        const att = attestReleaseAuditHead({ records, head, context, cosigner });
        if (!att) return null;
        if (epoch !== undefined) {
          if (lastEpoch === null || epoch > lastEpoch) heads = new Map();
          lastEpoch = epoch;
          heads.set(context.nonce, head.hash);
        }
        return att;
      } catch { return null; }
    },
    snapshot() {
      return { epoch: lastEpoch, attested: heads.size };
    },
    // Monotonic merge of a signed checkpoint state: higher epoch
    // replaces, equal epoch unions heads, lower epoch is ignored
    // (an old signed snapshot cannot roll a live attester back).
    // Atomic: same nonce bound to a different head, or cap overflow,
    // throws with live state untouched.
    importState(state) {
      const incoming = parseAttesterState(state, cosigner,
        maxHeadsPerEpoch);
      if (incoming.lastEpoch === null ||
          (lastEpoch !== null && incoming.lastEpoch < lastEpoch)) {
        if (floor && !meetsFloor(lastEpoch, heads.size, floor))
          throw new Error('invalid release audit epoch anchor checkpoint');
        return this.snapshot();
      }
      if (lastEpoch === null || incoming.lastEpoch > lastEpoch) {
        if (floor && !meetsFloor(incoming.lastEpoch,
            incoming.heads.size, floor))
          throw new Error('invalid release audit epoch anchor checkpoint');
        lastEpoch = incoming.lastEpoch;
        heads = new Map(incoming.heads);
        return this.snapshot();
      }
      const merged = new Map(heads);
      for (const [nonce, hash] of incoming.heads) {
        if (merged.has(nonce) && merged.get(nonce) !== hash)
          throw new Error('invalid release audit attester state');
        merged.set(nonce, hash);
      }
      if (merged.size > maxHeadsPerEpoch)
        throw new Error('invalid release audit attester state');
      if (floor && !meetsFloor(lastEpoch, merged.size, floor))
        throw new Error('invalid release audit epoch anchor checkpoint');
      heads = merged;
      return this.snapshot();
    },
    exportState() {
      const witness = keyId(cosigner.publicKey);
      const sorted = [...heads.entries()]
        .sort(([a], [b]) => (a < b ? -1 : 1));
      return { v: 1, kind: ATTESTER_STATE_KIND, witness,
        epoch: lastEpoch, heads: sorted,
        signature: cachedEd25519Sign(cosigner.privateKey,
          attesterStateBytes(witness, lastEpoch, sorted)).toString('base64') };
    },
  });
}

// Offline audit bundle: one JSON-safe object + one verifier, so an
// operator cannot forget the context or roster-size check. Roster
// authenticity and run freshness remain out of band (see docs).
export function verifyReleaseAuditBundle(bundle, witnessPublicKeys,
    expectedContext = null) {
  const invalid = (error) => ({ valid: false, count: 0, quorum: false,
    released: 0, error });
  try {
    if (!bundle || bundle.v !== 1 || !Array.isArray(bundle.records) ||
        bundle.records.length > 4096 || !Array.isArray(bundle.signatures) ||
        bundle.signatures.length > 64 || !bundle.head || !bundle.context)
      return invalid('bundle-shape');
    const contextHash = releaseAuditContextHash(bundle.context);
    if (!contextHash || contextHash !== bundle.head.contextHash)
      return invalid('context-mismatch');
    if (expectedContext !== null &&
        releaseAuditContextHash(expectedContext) !== contextHash)
      return invalid('expected-context-mismatch');
    const rosterIds = new Set((witnessPublicKeys ?? []).map(keyId));
    if (rosterIds.size !== bundle.context.n) return invalid('roster-size');
    const chain = verifyReleaseAuditChain(bundle.records, bundle.head);
    if (!chain.valid) return invalid(chain.error);
    const head = verifyReleaseAuditHeadQuorum(bundle.head,
      bundle.signatures, witnessPublicKeys, bundle.context.k,
      bundle.context);
    if (!head.quorum) return { valid: false, count: head.count,
      quorum: false, released: 0, error: 'head-quorum' };
    return { valid: true, count: head.count, quorum: true,
      released: bundle.records.filter((r) => r.decision === 'released').length,
      error: null };
  } catch { return invalid('bundle-error'); }
}

// Monotonic freshness guard: stateful verifier wrapper. State
// advances only on a fully valid epoch/nonce-bound bundle, so a
// tampered future-epoch bundle cannot poison the window. Opt-in
// persistence: exportState()/restore via {state} (strict, fail-closed
// validation; optionally signed with {stateSigner}) so a restart no
// longer forgets. Opt-in external epoch anchor ({anchorPublicKey,
// anchorCheckpoints}) floors each anchored operator so rollback to
// an older signed snapshot -- or deleting state -- is detected/
// refused on cold restart; unanchored first-seen epoch still trusted.
const GUARD_STATE_KIND = 'zion-release-audit-freshness-guard';
const guardStateBytes = (operators) => Buffer.from(
  `${GUARD_STATE_KIND}-state-v1\n${JSON.stringify(operators)}\n`);
function parseGuardState(state, { maxNoncesPerEpoch, maxOperators,
    stateSigner }) {
  const bad = () => { throw new Error('invalid freshness guard state'); };
  if (!state || state.v !== 1 || state.kind !== GUARD_STATE_KIND ||
      !Array.isArray(state.operators) ||
      state.operators.length > maxOperators) bad();
  const tracked = new Map();
  for (const o of state.operators) {
    if (!o || typeof o.operator !== 'string' || !o.operator ||
        o.operator.length > 1024 || tracked.has(o.operator) ||
        !Number.isSafeInteger(o.epoch) || o.epoch < 0 ||
        !Array.isArray(o.nonces) || !o.nonces.length ||
        o.nonces.length > maxNoncesPerEpoch ||
        o.nonces.some((n) => typeof n !== 'string' ||
          !/^[0-9a-f]{32,64}$/.test(n) || n.length % 2 !== 0) ||
        new Set(o.nonces).size !== o.nonces.length) bad();
    tracked.set(o.operator, { epoch: o.epoch, nonces: new Set(o.nonces) });
  }
  const canonical = [...tracked.entries()]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([operator, t]) => ({ operator, epoch: t.epoch,
      nonces: [...t.nonces].sort() }));
  if (stateSigner) {
    // Signed restore: signature must be present and verify under the
    // configured signer over the canonical (sorted) state.
    try {
      if (state.signer !== keyId(stateSigner.publicKey) ||
          typeof state.signature !== 'string' ||
          !cachedEd25519Verify(stateSigner.publicKey, guardStateBytes(canonical),
            Buffer.from(state.signature, 'base64'))) bad();
    } catch (e) {
      if (e.message === 'invalid freshness guard state') throw e;
      bad();
    }
  } else if (state.signature !== undefined || state.signer !== undefined) {
    bad(); // signed state without its signer: refuse, never ignore
  }
  return tracked;
}
export function createReleaseAuditFreshnessGuard(
    { maxNoncesPerEpoch = 1024, maxOperators = 64,
      state = null, stateSigner = null, anchorPublicKey = null,
      anchorPublicKeys = null, anchorCheckpoints = null } = {}) {
  const anchorKeys = anchorKeyList(anchorPublicKey, anchorPublicKeys);
  if (!Number.isSafeInteger(maxNoncesPerEpoch) || maxNoncesPerEpoch < 1 ||
      maxNoncesPerEpoch > 65536 ||
      !Number.isSafeInteger(maxOperators) || maxOperators < 1 ||
      maxOperators > 1024 ||
      (stateSigner !== null &&
        (!stateSigner?.privateKey || !stateSigner?.publicKey)) ||
      anchorKeys === null ||
      (anchorKeys.length === 0) !== (anchorCheckpoints === null) ||
      (anchorCheckpoints !== null &&
        (!Array.isArray(anchorCheckpoints) ||
          anchorCheckpoints.length > 1024)))
    throw new Error('invalid freshness guard parameters');
  const floors = anchorCheckpoints === null ? new Map()
    : parseAnchorFloors(anchorCheckpoints, anchorKeys);
  const tracked = state === null ? new Map()
    : parseGuardState(state, { maxNoncesPerEpoch, maxOperators,
        stateSigner }); // operator -> {epoch, nonces:Set}
  // Restored state below an anchor floor (or missing an anchored
  // operator) is a rollback: refuse to start. No state at all is
  // allowed; verify() enforces the floor per anchored operator.
  if (state !== null)
    for (const [subject, floor] of floors) {
      const cur = tracked.get(subject);
      if (!cur || !meetsFloor(cur.epoch, cur.nonces.size, floor))
        throw new Error('invalid release audit epoch anchor checkpoint');
    }
  const reject = (v, error) => ({ ...v, valid: false, fresh: false, error });
  return Object.freeze({
    verify(bundle, witnessPublicKeys, expectedContext = null) {
      const v = verifyReleaseAuditBundle(bundle, witnessPublicKeys,
        expectedContext);
      if (!v.valid) return reject(v, v.error);
      const { operator, epoch, nonce } = bundle.context;
      if (epoch === undefined) return reject(v, 'epoch-nonce-required');
      const cur = tracked.get(operator);
      const floor = floors.get(operator);
      if (!cur && floor && epoch < floor.epoch)
        return reject(v, 'stale-epoch'); // below external anchor floor
      if (!cur && tracked.size >= maxOperators)
        return reject(v, 'operator-window-full');
      if (cur && epoch < cur.epoch) return reject(v, 'stale-epoch');
      if (cur && epoch === cur.epoch && cur.nonces.has(nonce))
        return reject(v, 'replay-nonce');
      if (cur && epoch === cur.epoch && cur.nonces.size >= maxNoncesPerEpoch)
        return reject(v, 'nonce-window-full');
      if (!cur || epoch > cur.epoch)
        tracked.set(operator, { epoch, nonces: new Set([nonce]) });
      else cur.nonces.add(nonce);
      return { ...v, fresh: true, epoch };
    },
    snapshot() {
      return [...tracked.entries()].map(([operator, t]) =>
        ({ operator, epoch: t.epoch, nonces: t.nonces.size }));
    },
    // Monotonic merge of a checkpoint state: per operator the higher
    // epoch wins, equal epoch unions nonces, lower epoch is ignored
    // (importing an old snapshot never rolls the window back).
    // Atomic: cap overflow throws with live state untouched.
    importState(state) {
      const incoming = parseGuardState(state,
        { maxNoncesPerEpoch, maxOperators, stateSigner });
      const merged = new Map([...tracked.entries()].map(([op, t]) =>
        [op, { epoch: t.epoch, nonces: new Set(t.nonces) }]));
      for (const [op, t] of incoming) {
        const cur = merged.get(op);
        if (!cur || t.epoch > cur.epoch)
          merged.set(op, { epoch: t.epoch, nonces: new Set(t.nonces) });
        else if (t.epoch === cur.epoch)
          for (const n of t.nonces) cur.nonces.add(n);
      }
      if (merged.size > maxOperators ||
          [...merged.values()].some((t) => t.nonces.size > maxNoncesPerEpoch))
        throw new Error('invalid freshness guard state');
      for (const [subject, floor] of floors) {
        const cur = merged.get(subject);
        if (!cur || !meetsFloor(cur.epoch, cur.nonces.size, floor))
          throw new Error(
            'invalid release audit epoch anchor checkpoint');
      }
      tracked.clear();
      for (const [op, t] of merged) tracked.set(op, t);
      return this.snapshot();
    },
    exportState() {
      const operators = [...tracked.entries()]
        .sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([operator, t]) => ({ operator, epoch: t.epoch,
          nonces: [...t.nonces].sort() }));
      const out = { v: 1, kind: GUARD_STATE_KIND, operators };
      if (stateSigner) {
        out.signer = keyId(stateSigner.publicKey);
        out.signature = cachedEd25519Sign(stateSigner.privateKey,
          guardStateBytes(operators)).toString('base64');
      }
      return out;
    },
  });
}

// One full protocol execution. views[i] is the checkpoint the operator
// showed node i (null = shown nothing); checkpoints lists every fork a
// certificate is attempted for. Honest nodes are only asked to cosign
// their own view; malicious nodes cosign all checkpoints.
const guardCache = new Map();
function guardFor(cfg) { // evaluateWitnessGossipConfig is pure; memoize per config
  const key = JSON.stringify(cfg);
  if (!guardCache.has(key)) {
    if (guardCache.size >= 64) guardCache.clear();
    guardCache.set(key, evaluateWitnessGossipConfig(cfg));
  }
  return guardCache.get(key);
}
export function runExperimentalWitnessGossip({ nodes, views, checkpoints, operatorKeyPair,
    fanout = 2, rounds = 4, seed = 1, config, acknowledgeExperimental = false,
    unavailableIndices = [], recoverBeforeDecision = false, recoveryFanout = 2,
    partitionIndices = [], healBeforeDecision = false, healFanout = 2,
    healRounds = 2, healChurnIndices = [],
    rejoinSyncBeforeDecision = false, healBlindPeers = false,
    healDispersedPeers = false, healDispersedRotation = false,
    recoveryBlindPeers = false, recoveryRounds = 1,
    recoveryRequireCorroboration = false, recoveryCorroborationMinPeers = 1,
    recoveryEscalateUntilCorroborated = false,
    recoveryEscalateUntilNovelWire = false,
    recoveryRetryAfterRejoin = false,
    recoveryAbstainWithoutNovelWire = false,
    recoveryReleaseAbstainersToQuorum = false,
    recoveryReleaseFloorCap = false,
    recoveryReleaseHonestFloorCap = false,
    recoveryReleaseHybridCorroboration = false,
    recoveryReleaseCorroborationSweep = false,
    recoveryReleaseCorroborationSweepEarlyStop = false,
    recoveryReleaseHybridOptOutAdjustedT = false,
    recoveryReleaseAudit = false,
    recoveryReleaseAuditChain = false,
    recoveryReleaseAuditQuorumSign = false,
    recoveryReleaseAuditContextBind = false,
    recoveryReleaseAuditVerifiedAttest = false,
    recoveryReleaseAuditBundle = false,
    recoveryReleaseAuditEpochNonce = false,
    releaseAuditEpoch = null, releaseAuditNonce = null,
    releaseAuditAttesters = null } = {}) {
  if (!Array.isArray(nodes) || nodes.length < 2 || nodes.length > 64 ||
      !Array.isArray(views) || views.length !== nodes.length ||
      !Array.isArray(checkpoints) || !checkpoints.length || checkpoints.length > 4 ||
      !operatorKeyPair?.privateKey || !operatorKeyPair?.publicKey ||
      !Number.isSafeInteger(fanout) || fanout < 0 || fanout > 16 ||
      !Number.isSafeInteger(rounds) || rounds < 0 || rounds > 32 || !config?.k ||
      !Array.isArray(unavailableIndices) ||
      unavailableIndices.some((i) => !Number.isSafeInteger(i) || i < 0 || i >= nodes.length) ||
      !Number.isSafeInteger(recoveryFanout) || recoveryFanout < 0 || recoveryFanout > 16 ||
      !Number.isSafeInteger(recoveryRounds) || recoveryRounds < 1 || recoveryRounds > 8 ||
      !Number.isSafeInteger(recoveryCorroborationMinPeers) ||
      recoveryCorroborationMinPeers < 1 || recoveryCorroborationMinPeers > 64 ||
      !Array.isArray(partitionIndices) ||
      partitionIndices.some((i) => !Number.isSafeInteger(i) || i < 0 || i >= nodes.length) ||
      !Number.isSafeInteger(healFanout) || healFanout < 0 || healFanout > 16 ||
      !Number.isSafeInteger(healRounds) || healRounds < 0 || healRounds > 8 ||
      !Array.isArray(healChurnIndices) ||
      healChurnIndices.some((i) => !Number.isSafeInteger(i) || i < 0 || i >= nodes.length))
    throw new Error('invalid protocol inputs');
  if (releaseAuditAttesters !== null &&
      !(releaseAuditAttesters instanceof Map))
    throw new Error('invalid protocol inputs: attesters');
  if (recoveryReleaseAuditEpochNonce &&
      (!Number.isSafeInteger(releaseAuditEpoch) || releaseAuditEpoch < 0 ||
       typeof releaseAuditNonce !== 'string' ||
       !/^[0-9a-f]{32,64}$/.test(releaseAuditNonce) ||
       releaseAuditNonce.length % 2 !== 0))
    throw new Error('invalid protocol inputs: epoch/nonce');
  const parameters = validateWitnessGossipParameters(
    { n: nodes.length, fanout, rounds, ...config });
  if (!parameters.ok)
    throw new Error(`unsafe witness gossip parameters: ${parameters.errors.join(',')}`);
  const guard = guardFor({ n: nodes.length, ...config, contacts: fanout * rounds });
  if (!acknowledgeExperimental)
    return { status: 'refused-unacknowledged', guard, parameters, certificates: [], contacts: 0 };
  const seedWires = new Map();
  nodes.forEach((node, i) => {
    if (!views[i]) return;
    const key = `${views[i].size}:${Buffer.from(views[i].root).toString('hex')}`;
    if (!seedWires.has(key)) seedWires.set(key, encodeForkAnnouncement(
      createForkAnnouncement(operatorKeyPair, views[i])));
    node.receive(seedWires.get(key));
  });
  const unavailable = new Set(unavailableIndices);
  unavailable.forEach((i) => nodes[i].setAvailable(false));
  // Partition: partitionIndices = side A, rest = side B (empty = none).
  // Cross-partition contacts are blocked/wasted during gossip and
  // recovery; only the heal phase (below) crosses the partition.
  const sideA = new Set(partitionIndices);
  const partitioned = sideA.size > 0 && sideA.size < nodes.length;
  const crossPartition = (i, j) => partitioned && sideA.has(i) !== sideA.has(j);
  const rand = rng(seed);
  let contacts = 0, deliveries = 0, recoveryContacts = 0, recovered = 0;
  let blockedContacts = 0, healContacts = 0, healed = 0;
  let rejoined = 0, rejoinContacts = 0, rejoinFailClosed = 0, recoveryFailClosed = 0;
  const recoveryPending = new Map(); // i -> corroborator set, deferred fail-close
  const abstainCandidates = []; // no-novel abstainers eligible for deficit release
  const candidateCorroborators = new Map(); // i -> distinct wire-returning peers, none novel
  const wirePeers = new Map(); // i -> peers who ever delivered wires to i
  const noteWire = (from, to) => { if (!nodes[from].announcementWires().length) return;
    if (!wirePeers.has(to)) wirePeers.set(to, new Set()); wirePeers.get(to).add(from); };
  let recoveryReleased = 0, withheldLateCosignatures = 0, corroborationSweepContacts = 0;
  let corroborationSweepCandidates = 0;
  const releaseAudit = [];
  const healWirePeers = new Map(); // i -> Set of heal peers returning a wire
  const relays = (node) => node.optedIn && !node.malicious && node.available;
  for (let round = 0; round < rounds; round++) {
    for (let i = 0; i < nodes.length; i++) {
      if (!relays(nodes[i])) continue;
      const peers = new Set();
      while (peers.size < Math.min(fanout, nodes.length - 1)) {
        const j = Math.floor(rand() * nodes.length);
        if (j !== i) peers.add(j);
      }
      for (const j of peers) {
        contacts++;
        if (crossPartition(i, j)) { blockedContacts++; continue; }
        if (!relays(nodes[j])) continue; // malicious/opted-out: no relay, contact wasted
        const mine = nodes[i].announcementWires(), theirs = nodes[j].announcementWires();
        noteWire(j, i); noteWire(i, j);
        for (const w of theirs) { nodes[i].receive(w); deliveries++; }
        for (const w of mine) { nodes[j].receive(w); deliveries++; }
      }
    }
  }
  // Blind recovery passes for node i; returns distinct corroborators.
  // Novel-wire escalation: echoes return only already-known wires, so
  // stopping at the corroboration count lets >=minPeers echoes hide an
  // honest peer beyond them. Continue until a peer returns a wire the
  // node did not know before recovery, or offsets are exhausted.
  const blindRecover = (i) => {
    const stride = recoveryFanout > 0
      ? Math.max(1, Math.floor((nodes.length - 1) / recoveryFanout)) : 1;
    const offsets = [];
    for (let base = 1; base <= stride; base++)
      for (let o = base; o < nodes.length; o += stride) offsets.push(o);
    const knownBefore = new Set(nodes[i].announcementWires().map(wireId));
    const corroborators = new Set();
    let novelWire = false;
    const escalate = recoveryEscalateUntilCorroborated || recoveryEscalateUntilNovelWire;
    const maxPasses = escalate && recoveryFanout > 0
      ? Math.max(recoveryRounds, Math.ceil(offsets.length / recoveryFanout))
      : recoveryRounds;
    for (let pass = 0; pass < maxPasses; pass++) {
      const rot = offsets.length ? (pass * recoveryFanout) % offsets.length : 0;
      const ordered = rot ? [...offsets.slice(rot), ...offsets.slice(0, rot)] : offsets;
      let spent = 0;
      for (const step of ordered) {
        if (spent >= recoveryFanout) break;
        const j = (i + step) % nodes.length;
        if (!nodes[j].optedIn || !nodes[j].available) continue;
        recoveryContacts++; spent++;
        if (crossPartition(i, j)) { blockedContacts++; continue; }
        const wires = nodes[j].announcementWires(); noteWire(j, i); noteWire(i, j);
        if (!relays(nodes[j])) {
          if (nodes[j].malicious && nodes[j].echoWire && wires.length) {
            corroborators.add(j);
            if (wires.some((w) => !knownBefore.has(wireId(w)))) novelWire = true;
            deliveries += wires.filter((w) => nodes[i].receive(w) === 'accepted').length;
          }
          continue;
        }
        if (wires.length) {
          corroborators.add(j);
          if (wires.some((w) => !knownBefore.has(wireId(w)))) novelWire = true;
        }
        const r = syncExperimentalWitnessNodes(nodes[i], nodes[j]);
        deliveries += r.acceptedByA + r.acceptedByB;
      }
      if (escalate && corroborators.size >= recoveryCorroborationMinPeers &&
          (!recoveryEscalateUntilNovelWire || novelWire)) break;
    }
    return corroborators;
  };
  if (recoverBeforeDecision) {
    for (const i of unavailable) {
      nodes[i].setAvailable(true); recovered++;
      if (!relays(nodes[i])) continue;
      // Retry other peers when a contact is wasted on an unavailable/
      // malicious/opted-out node, bounded: <=4 attempts per wanted sync.
      let synced = 0;
      if (recoveryBlindPeers) {
        const knownBefore = new Set(nodes[i].announcementWires().map(wireId));
        const corroborators = blindRecover(i);
        // Abstain-without-novel policy: total echo cut is transcript-
        // identical to honest single fork; fail-close on the
        // indistinguishable no-novel transcript instead of cosigning
        // stale there (liveness cost: recovered nodes abstain in
        // honest single fork too). Deferred: heal/rejoin/retry may
        // still deliver a novel wire before the decision.
        const noNovel = recoveryAbstainWithoutNovelWire &&
          !nodes[i].announcementWires().some((w) => !knownBefore.has(wireId(w)));
        if (recoveryRequireCorroboration &&
            (corroborators.size < recoveryCorroborationMinPeers || noNovel)) {
          if (healBeforeDecision || rejoinSyncBeforeDecision)
            recoveryPending.set(i, { corroborators, knownBefore });
          else if (noNovel && recoveryReleaseAbstainersToQuorum &&
              corroborators.size >= recoveryCorroborationMinPeers) {
            nodes[i].setAvailable(false); abstainCandidates.push(i);
            candidateCorroborators.set(i, corroborators.size);
          } else { nodes[i].setAvailable(false); recoveryFailClosed++; }
        }
        continue;
      }
      for (let attempt = 0; synced < recoveryFanout &&
           attempt < recoveryFanout * 4; attempt++) {
        const j = Math.floor(rand() * nodes.length);
        if (j === i) continue;
        recoveryContacts++;
        if (crossPartition(i, j)) { blockedContacts++; continue; }
        if (!relays(nodes[j])) continue;
        const r = syncExperimentalWitnessNodes(nodes[i], nodes[j]);
        deliveries += r.acceptedByA + r.acceptedByB; synced++;
      }
    }
  }
  // Partition heal: deterministic roster-ring anti-entropy. Random
  // heal peers left 1/21 honest nodes undetected in unit testing
  // (both syncs same-side, nobody synced back), so each honest
  // opted-in available node syncs the next healFanout usable peers
  // in roster order (wrapping, skipping unusable), for healRounds
  // passes. Two passes over the honest ring propagate every known
  // announcement to every honest node, for any partition.
  const ringHeal = (countHealed) => {
    const syncedBy = new Map();
    for (let pass = 0; pass < healRounds; pass++) {
      for (let i = 0; i < nodes.length; i++) {
        if (!relays(nodes[i])) continue;
        if (countHealed && pass === 0) healed++;
        let synced = 0;
        // Dispersed blind heal: same fanout/budget, candidate offsets
        // strided over the roster (1, 1+stride, ... then 2, 2+stride,
        // ...) so a contiguous malicious run >= healFanout wastes at
        // most one contact instead of blocking the arc.
        const stride = healDispersedPeers && healFanout > 0
          ? Math.max(1, Math.floor((nodes.length - 1) / healFanout)) : 1;
        const offsets = [];
        for (let base = 1; base <= stride; base++)
          for (let o = base; o < nodes.length; o += stride) offsets.push(o);
        // Rotating dispersed heal: later passes start healFanout
        // offsets further along, contacting distinct peers instead
        // of repeating pass 1 -- a vertex cut must then block every
        // pass's neighbour set, at the same per-pass budget.
        const rot = healDispersedRotation && offsets.length
          ? (pass * healFanout) % offsets.length : 0;
        const ordered = rot ? [...offsets.slice(rot), ...offsets.slice(0, rot)] : offsets;
        for (const step of ordered) {
          if (synced >= healFanout) break;
          const j = (i + step) % nodes.length;
          // Blind heal: malicious status is unknowable, so a malicious
          // peer fake-empties and the attempt counts toward fanout
          // (only observable opted-out/unavailable peers are skipped).
          if (healBlindPeers && (!nodes[j].optedIn || !nodes[j].available)) continue;
          healContacts++;
          if (!relays(nodes[j])) { if (healBlindPeers) synced++; continue; }
          if (nodes[j].announcementWires().length) {
            if (!healWirePeers.has(i)) healWirePeers.set(i, new Set());
            healWirePeers.get(i).add(j);
          }
          noteWire(j, i); noteWire(i, j);
          const r = syncExperimentalWitnessNodes(nodes[i], nodes[j]);
          deliveries += r.acceptedByA + r.acceptedByB; synced++;
        }
        syncedBy.set(i, (syncedBy.get(i) ?? 0) + synced);
      }
    }
    return syncedBy;
  };
  // Heal churn: these nodes miss the heal phase entirely, then rejoin.
  const churned = [...new Set(healChurnIndices)]
    .filter((i) => nodes[i].available);
  churned.forEach((i) => nodes[i].setAvailable(false));
  if (healBeforeDecision) ringHeal(true);
  churned.forEach((i) => nodes[i].setAvailable(true));
  rejoined = churned.length;
  if (rejoinSyncBeforeDecision && rejoined) {
    // A rejoin invalidates heal completeness (the healed side may
    // never have seen the rejoiners' fork), so re-run the full ring
    // over all usable honest nodes, not just the rejoiners.
    // Fail-closed: a rejoiner syncing zero usable peers stays
    // unavailable for the decision rather than cosigning stale.
    const before = healContacts;
    const syncedBy = ringHeal(false);
    rejoinContacts = healContacts - before;
    for (const i of churned)
      if (nodes[i].optedIn && !nodes[i].malicious && !syncedBy.get(i)) {
        nodes[i].setAvailable(false); rejoinFailClosed++;
      }
  }
  for (const [i, { corroborators, knownBefore }] of recoveryPending) {
    const total = new Set([...corroborators, ...(healWirePeers.get(i) ?? [])]);
    const hasNovel = () => nodes[i].announcementWires()
      .some((w) => !knownBefore.has(wireId(w)));
    // Post-rejoin retry: neighbours unavailable/churned through
    // recovery+heal may be back; one more blind pass set before
    // fail-close restores liveness without lowering the threshold.
    if (recoveryRetryAfterRejoin && recoveryBlindPeers &&
        (total.size < recoveryCorroborationMinPeers ||
         (recoveryAbstainWithoutNovelWire && !hasNovel())) && nodes[i].available)
      for (const j of blindRecover(i)) total.add(j);
    if (total.size < recoveryCorroborationMinPeers ||
        (recoveryAbstainWithoutNovelWire && !hasNovel())) {
      nodes[i].setAvailable(false);
      if (recoveryReleaseAbstainersToQuorum &&
          total.size >= recoveryCorroborationMinPeers &&
          recoveryAbstainWithoutNovelWire && !hasNovel())
        { abstainCandidates.push(i); candidateCorroborators.set(i, total.size); }
      else recoveryFailClosed++;
    }
  }
  // Corroboration sweep: candidates exhaustively contact available
  // opted-in non-candidate peers not already wire peers (post-heal,
  // crosses partition; candidates excluded so abstainers cannot
  // corroborate each other). Hybrid T then applies unchanged.
  if (recoveryReleaseCorroborationSweep && recoveryReleaseHybridCorroboration &&
      recoveryReleaseHonestFloorCap && recoveryReleaseAbstainersToQuorum) {
    const cand = new Set(abstainCandidates);
    // Early-stop: T no-novel wire peers already bound conflicting
    // total <k (trusting bound); a known split already blocks
    // release. Either way further contacts cannot change decision.
    const sweepParams = witnessReleaseParameters(nodes.length, config.k,
      nodes.filter((n) => !n.optedIn).length);
    const sweepT = recoveryReleaseHybridOptOutAdjustedT
      ? sweepParams.optOutAdjustedT : sweepParams.hybridT;
    for (const i of abstainCandidates) {
      corroborationSweepCandidates++;
      nodes[i].setAvailable(true);
      for (let j = 0; j < nodes.length; j++) {
        if (recoveryReleaseCorroborationSweepEarlyStop &&
            ((wirePeers.get(i)?.size ?? 0) >= sweepT ||
             nodes[i].knowsSplit())) break;
        if (j === i || cand.has(j) || !nodes[j].optedIn || !nodes[j].available) continue;
        if (wirePeers.get(i)?.has(j)) continue;
        corroborationSweepContacts++;
        const wires = nodes[j].announcementWires();
        if (relays(nodes[j])) { noteWire(j, i);
          const r = syncExperimentalWitnessNodes(nodes[i], nodes[j]);
          deliveries += r.acceptedByA + r.acceptedByB;
        } else if (nodes[j].malicious && nodes[j].echoWire && wires.length) {
          noteWire(j, i);
          deliveries += wires.filter((w) => nodes[i].receive(w) === 'accepted').length;
        }
      }
      nodes[i].setAvailable(false);
    }
  }
  const certificates = checkpoints.map((cp) => {
    const entries = []; let honestCosignatures = 0, abstentions = 0, optedOut = 0, unavailableCount = 0;
    nodes.forEach((node, i) => {
      if (!node.optedIn) { optedOut++; return; }
      if (!node.available) { unavailableCount++; return; }
      if (!node.malicious && !sameCp(views[i], cp)) return; // not its view
      if (node.malicious && node.withholdCosign) return; // withheld until after release
      const r = node.decide(cp);
      if (r.decision === 'cosigned') {
        entries.push({ witness: node.id, signature: r.signature.toString('base64') });
        if (!node.malicious) honestCosignatures++;
      } else if (r.decision === 'abstained-split') abstentions++;
    });
    // Minimal quorum-deficit release: phase-1 count already >=
    // k+floor((n-1)/3) (e.g. total echo cut, 20>=18) releases nobody;
    // otherwise release only enough abstainers to reach that target
    // (honest quorum >=k even if up to floor((n-1)/3) cosigners are
    // malicious), bounding stale exposure to the deficit.
    if (recoveryReleaseAbstainersToQuorum) {
      const releaseParams = witnessReleaseParameters(nodes.length, config.k,
        nodes.filter((n) => !n.optedIn).length);
      const bound = releaseParams.bound;
      // Floor+cap mitigation: suppressed phase-1 (<k-bound) releases
      // nobody (withholding-manufactured deficit untrusted); release
      // capped at bound per checkpoint, bounding stale exposure.
      // Honest-floor cap: stale releases <= guaranteed-honest phase-1
      // count (entries-bound); phase1<=bound (e.g. publish-exactly-
      // floor adversary) releases nobody. Subsumes floor+cap.
      let deficit = recoveryReleaseHonestFloorCap
        ? Math.min(config.k + bound - entries.length,
            Math.max(0, entries.length - bound))
        : recoveryReleaseFloorCap && entries.length < config.k - bound
        ? 0 : Math.min(config.k + bound - entries.length,
            recoveryReleaseFloorCap ? bound : Infinity);
      // Hybrid: corroborators>=n-k+bound+1 (none novel) => >=that-bound
      // honest same-view, conflicting honest <=n-T, conflicting total
      // <k (trusting bound); such candidates may exceed the cap up to
      // full deficit. High-corroboration candidates release first.
      // Opt-out-adjusted T: roster opted-out nodes cannot cosign, so
      // they cannot join a conflicting quorum either (see docs).
      const hybridT = recoveryReleaseHybridOptOutAdjustedT
        ? releaseParams.optOutAdjustedT : releaseParams.hybridT;
      const fullDeficit = config.k + bound - entries.length;
      let releasedHere = 0;
      const corrOf = (i) => Math.max(candidateCorroborators.get(i) ?? 0,
        wirePeers.get(i)?.size ?? 0);
      const ordered = [...abstainCandidates].sort((x, y) => corrOf(y) - corrOf(x));
      for (const i of ordered) {
        const hybrid = recoveryReleaseHybridCorroboration &&
          recoveryReleaseHonestFloorCap &&
          corrOf(i) >= hybridT;
        const capBlocked = releasedHere >=
          (hybrid ? Math.max(deficit, fullDeficit) : deficit);
        const wrongView = !sameCp(views[i], cp);
        const conflict = !wrongView && nodes[i].knowsConflict(cp);
        const record = (recoveryReleaseAudit || recoveryReleaseAuditChain ||
          recoveryReleaseAuditQuorumSign || recoveryReleaseAuditContextBind ||
          recoveryReleaseAuditVerifiedAttest || recoveryReleaseAuditBundle ||
          recoveryReleaseAuditEpochNonce) ? {
          checkpoint: { size: cp.size,
            root: Buffer.from(cp.root).toString('base64') },
          witness: nodes[i].id, phase1Entries: entries.length -
            releasedHere, cap: deficit, fullDeficit,
          wirePeers: corrOf(i), hybridT,
          decision: capBlocked ? 'cap-blocked'
            : wrongView ? 'wrong-view' : conflict ? 'conflict'
            : 'released' } : null;
        if (record) releaseAudit.push(record);
        if (capBlocked || wrongView || conflict) continue;
        abstainCandidates.splice(abstainCandidates.indexOf(i), 1);
        nodes[i].setAvailable(true);
        const r = nodes[i].decide(cp);
        if (r.decision === 'cosigned') {
          entries.push({ witness: nodes[i].id,
            signature: r.signature.toString('base64') });
          honestCosignatures++; recoveryReleased++; releasedHere++;
        } else { if (record) record.decision = 'refused';
          nodes[i].setAvailable(false); recoveryFailClosed++; }
      }
    }
    // Withholding adversary publishes only now: total can exceed the
    // release target by at most the withheld count.
    nodes.forEach((node) => {
      if (!node.optedIn || !node.available || !node.malicious || !node.withholdCosign) return;
      const r = node.decide(cp);
      if (r.decision === 'cosigned') { entries.push({ witness: node.id,
        signature: r.signature.toString('base64') }); withheldLateCosignatures++; }
    });
    const cert = { v: 1, checkpoint: { size: cp.size, root: Buffer.from(cp.root).toString('base64') },
      k: config.k, entries };
    const { count, quorum } = verifyQuorumCertificate(
      cert, nodes.map((n) => n.cosigner.publicKey), config.k);
    return { certificate: cert, count, quorum, honestCosignatures, abstentions, optedOut,
      unavailable: unavailableCount };
  });
  recoveryFailClosed += abstainCandidates.length; // unreleased abstainers
  let equivocationEvidence = null;
  for (const node of nodes) {
    const anns = [...node.known.values()].map((e) => e.a);
    const pair = anns.flatMap((a) => anns.map((b) => [a, b]))
      .find(([a, b]) => a.size === b.size && !a.root.equals(b.root) &&
        verifyEquivocationEvidence(a, b, operatorKeyPair.publicKey));
    if (pair) { equivocationEvidence = pair.map(encodeForkAnnouncement); break; }
  }
  let releaseAuditHead = null;
  let releaseAuditContext = null;
  const releaseAuditHeadSignatures = [];
  let releaseAuditAttestRefusals = 0;
  if (recoveryReleaseAuditChain || recoveryReleaseAuditQuorumSign ||
      recoveryReleaseAuditContextBind || recoveryReleaseAuditVerifiedAttest ||
      recoveryReleaseAuditBundle || recoveryReleaseAuditEpochNonce) {
    let prevHash = RELEASE_AUDIT_GENESIS;
    releaseAudit.forEach((record, seq) => {
      record.seq = seq; record.prevHash = prevHash;
      record.hash = releaseAuditRecordHash(prevHash, record);
      prevHash = record.hash;
    });
    releaseAuditHead = { count: releaseAudit.length, hash: prevHash };
    if (recoveryReleaseAuditContextBind || recoveryReleaseAuditBundle ||
        recoveryReleaseAuditEpochNonce) {
      releaseAuditContext = { v: 1, n: nodes.length, k: config.k,
        operator: keyId(operatorKeyPair.publicKey),
        checkpoints: checkpoints.map((cp) => ({ size: cp.size,
          root: Buffer.from(cp.root).toString('base64') })),
        ...(recoveryReleaseAuditEpochNonce
          ? { epoch: releaseAuditEpoch, nonce: releaseAuditNonce } : {}) };
      releaseAuditHead.contextHash =
        releaseAuditContextHash(releaseAuditContext);
    }
    if (recoveryReleaseAuditQuorumSign || recoveryReleaseAuditContextBind ||
        recoveryReleaseAuditVerifiedAttest || recoveryReleaseAuditBundle ||
        recoveryReleaseAuditEpochNonce) {
      // Attesters are available opted-in witnesses (cosigners and
      // abstainers alike attest the transcript, not the checkpoint);
      // certificate-entry-only signing collapses in split views,
      // where honest witnesses abstain (measured, see docs).
      for (const node of nodes) {
        if (!node.optedIn || !node.available) continue;
        if (recoveryReleaseAuditVerifiedAttest || recoveryReleaseAuditBundle ||
            recoveryReleaseAuditEpochNonce) {
          const attester = releaseAuditAttesters?.get(node.id);
          const att = attester
            ? attester.attest({ records: releaseAudit,
                head: releaseAuditHead, context: releaseAuditContext })
            : attestReleaseAuditHead({ records: releaseAudit,
                head: releaseAuditHead, context: releaseAuditContext,
                cosigner: node.cosigner });
          if (att) releaseAuditHeadSignatures.push(att);
          else releaseAuditAttestRefusals++;
        } else releaseAuditHeadSignatures.push({ witness: node.id,
          signature: cachedEd25519Sign(node.cosigner.privateKey,
            releaseAuditHeadBytes(releaseAuditHead)).toString('base64') });
      }
    }
  }
  const releaseAuditBundle = recoveryReleaseAuditBundle &&
      releaseAuditHead ? { v: 1, records: releaseAudit,
        head: releaseAuditHead, context: releaseAuditContext,
        signatures: releaseAuditHeadSignatures } : null;
  const honest = nodes.filter((n) => n.optedIn && !n.malicious);
  return { status: 'completed', guard, parameters, fanout, rounds, contacts, deliveries, certificates,
    recoveryContacts, recovered, blockedContacts, healContacts, healed,
    rejoined, rejoinContacts, rejoinFailClosed, recoveryFailClosed, recoveryReleased, withheldLateCosignatures, corroborationSweepContacts,
    corroborationSweepCandidates, releaseAudit, releaseAuditHead,
    releaseAuditContext, releaseAuditHeadSignatures,
    releaseAuditAttestRefusals, releaseAuditBundle,
    equivocationEvidence,
    honestNodes: honest.length,
    detectedSplit: honest.filter((n) => n.knowsSplit()).length };
}
