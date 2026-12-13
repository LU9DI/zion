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
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { checkpointBytes } from './witness-cosigning.js';
import { createForkAnnouncement, evaluateWitnessGossipConfig,
  isValidForkAnnouncement, verifyEquivocationEvidence }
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
  constructor({ cosigner, optedIn = true, malicious = false, operatorPublicKey } = {}) {
    if (!cosigner?.privateKey || !cosigner?.publicKey || !operatorPublicKey)
      throw new Error('witness node requires cosigner and operatorPublicKey');
    this.cosigner = cosigner;
    this.optedIn = !!optedIn;
    this.malicious = !!malicious;
    this.operatorPublicKey = operatorPublicKey;
    this.operatorId = keyId(operatorPublicKey);
    this.id = keyId(cosigner.publicKey);
    this.known = new Map(); // announcementId -> {a, wire} verified operator announcement
    this.seenWires = new Set();
  }
  // Returns 'accepted' | 'duplicate' | 'uncorroborated' | 'invalid' | 'opted-out'.
  // Only operator-signed announcements enter the local view; a valid
  // witness-signed fork is uncorroborated and can never force abstention.
  receive(wire) {
    if (!this.optedIn) return 'opted-out';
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
  decide(checkpoint, proof = []) {
    if (!this.optedIn) return { decision: 'opted-out' };
    if (this.malicious) // adversary: cosigns every fork, ignores gossip/state
      return { decision: 'cosigned',
        signature: sign(null, checkpointBytes(checkpoint), this.cosigner.privateKey) };
    if (this.knowsConflict(checkpoint)) return { decision: 'abstained-split' };
    try { return { decision: 'cosigned', signature: this.cosigner.cosign(checkpoint, proof) }; }
    catch { return { decision: 'refused' }; } // fork/rollback vs persisted state
  }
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
        () => verify(null, bytes, key, sig))) { seen.add(e.witness); count++; }
    }
  } catch { return { count: 0, quorum: false }; }
  return { count, quorum: count >= k };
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
    fanout = 2, rounds = 4, seed = 1, config, acknowledgeExperimental = false } = {}) {
  if (!Array.isArray(nodes) || nodes.length < 2 || nodes.length > 64 ||
      !Array.isArray(views) || views.length !== nodes.length ||
      !Array.isArray(checkpoints) || !checkpoints.length || checkpoints.length > 4 ||
      !operatorKeyPair?.privateKey || !operatorKeyPair?.publicKey ||
      !Number.isSafeInteger(fanout) || fanout < 0 || fanout > 16 ||
      !Number.isSafeInteger(rounds) || rounds < 0 || rounds > 32 || !config?.k)
    throw new Error('invalid protocol inputs');
  const guard = guardFor({ n: nodes.length, ...config, contacts: fanout * rounds });
  if (!acknowledgeExperimental)
    return { status: 'refused-unacknowledged', guard, certificates: [], contacts: 0 };
  const seedWires = new Map();
  nodes.forEach((node, i) => {
    if (!views[i]) return;
    const key = `${views[i].size}:${Buffer.from(views[i].root).toString('hex')}`;
    if (!seedWires.has(key)) seedWires.set(key, encodeForkAnnouncement(
      createForkAnnouncement(operatorKeyPair, views[i])));
    node.receive(seedWires.get(key));
  });
  const rand = rng(seed);
  let contacts = 0, deliveries = 0;
  const relays = (node) => node.optedIn && !node.malicious;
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
        if (!relays(nodes[j])) continue; // malicious/opted-out: no relay, contact wasted
        const mine = nodes[i].announcementWires(), theirs = nodes[j].announcementWires();
        for (const w of theirs) { nodes[i].receive(w); deliveries++; }
        for (const w of mine) { nodes[j].receive(w); deliveries++; }
      }
    }
  }
  const certificates = checkpoints.map((cp) => {
    const entries = []; let honestCosignatures = 0, abstentions = 0, optedOut = 0;
    nodes.forEach((node, i) => {
      if (!node.optedIn) { optedOut++; return; }
      if (!node.malicious && !sameCp(views[i], cp)) return; // not its view
      const r = node.decide(cp);
      if (r.decision === 'cosigned') {
        entries.push({ witness: node.id, signature: r.signature.toString('base64') });
        if (!node.malicious) honestCosignatures++;
      } else if (r.decision === 'abstained-split') abstentions++;
    });
    const cert = { v: 1, checkpoint: { size: cp.size, root: Buffer.from(cp.root).toString('base64') },
      k: config.k, entries };
    const { count, quorum } = verifyQuorumCertificate(
      cert, nodes.map((n) => n.cosigner.publicKey), config.k);
    return { certificate: cert, count, quorum, honestCosignatures, abstentions, optedOut };
  });
  let equivocationEvidence = null;
  for (const node of nodes) {
    const anns = [...node.known.values()].map((e) => e.a);
    const pair = anns.flatMap((a) => anns.map((b) => [a, b]))
      .find(([a, b]) => a.size === b.size && !a.root.equals(b.root) &&
        verifyEquivocationEvidence(a, b, operatorKeyPair.publicKey));
    if (pair) { equivocationEvidence = pair.map(encodeForkAnnouncement); break; }
  }
  const honest = nodes.filter((n) => n.optedIn && !n.malicious);
  return { status: 'completed', guard, fanout, rounds, contacts, deliveries, certificates,
    equivocationEvidence,
    honestNodes: honest.length,
    detectedSplit: honest.filter((n) => n.knowsSplit()).length };
}
