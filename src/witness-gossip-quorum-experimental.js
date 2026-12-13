// EXPERIMENTAL, opt-in only -- not wired into any default path, no
// maturity/security claim. Executable form of the approved gossip +
// abstain-on-split + k-of-n quorum mechanism (PRs #165-#167), built on
// the real WitnessCosigner/countCosigningQuorum. Honest guards encode
// the N=13,k=8 fragility lesson: a config is only "qualified" if the
// baseline AND its neighborhood (optIn-0.05, +1 malicious witness,
// 2% induced abstention) keep quorum>0.90 and conflict<0.01 under
// perfect gossip; otherwise it is reported "fragile"/"unqualified"
// and a round refuses to certify under it unless the caller passes
// allowFragile:true explicitly. Finite-contact gossip is weaker than
// the perfect-gossip numbers used here, so contacts<Infinity never
// qualifies. Abstention trades liveness for safety: one conflicting
// announcement makes every honest witness abstain (measured in tests).
import { sign, verify } from 'node:crypto';
import { countCosigningQuorum } from './witness-cosigning.js';
import { exactWitnessAbstention, exactWitnessGossip } from './witness-policy-simulation.js';

const pass = (r) => r.pHonestQuorum > 0.90 && r.pConflictingQuorums < 0.01;
export function evaluateWitnessGossipConfig({ n, k, optIn = 1, malicious = 0.25, contacts = Infinity } = {}) {
  const base = exactWitnessGossip({ n, k, optIn, malicious, contacts });
  const neighborhood = {
    optInMinus5pp: exactWitnessGossip({ n, k, optIn: Math.max(0.01, optIn - 0.05), malicious, contacts }),
    plusOneMalicious: exactWitnessGossip({ n, k, optIn, malicious: Math.min(0.99, malicious + 1 / n), contacts }),
    abstain2pct: exactWitnessAbstention({ n, k, optIn, malicious, abstain: 0.02 }),
  };
  const fragile = pass(base) && !Object.values(neighborhood).every(pass);
  const qualified = contacts === Infinity && pass(base) && !fragile;
  return { n, k, optIn, malicious, contacts, base, neighborhood, fragile, qualified,
           status: qualified ? 'qualified' : fragile ? 'fragile' : 'unqualified' };
}

// Signed fork announcement (domain-separated from cosignatures).
// Only the log OPERATOR's signature counts (CT signed-tree-head model):
// witness/outsider-signed announcements are uncorroborated and never
// trigger abstention, closing the 1-announcement abstention DoS measured
// in PR #167/#168. Two conflicting operator announcements are
// attributable equivocation evidence (verifyEquivocationEvidence).
const announceBytes = (cp) => Buffer.from(
  `zion-witness-gossip-v1\n${cp.size}\n${Buffer.from(cp.root).toString('base64')}\n`);
export function createForkAnnouncement(cosigner, checkpoint) { // signer = operator keypair holder
  if (!cosigner?.privateKey || !cosigner?.publicKey) throw new Error('witness keys required');
  return Object.freeze({ size: checkpoint.size, root: Buffer.from(checkpoint.root),
    publicKey: cosigner.publicKey,
    signature: sign(null, announceBytes(checkpoint), cosigner.privateKey) });
}
function validAnnouncement(a) {
  try {
    return Number.isSafeInteger(a.size) && a.size >= 0 && Buffer.isBuffer(a.root) &&
      a.root.length === 32 && Buffer.isBuffer(a.signature) &&
      verify(null, announceBytes(a), a.publicKey, a.signature);
  } catch { return false; }
}

export const isValidForkAnnouncement = (a) => validAnnouncement(a);
const keyId = (key) => { try {
  return key.export({ type: 'spki', format: 'der' }).toString('base64'); } catch { return null; } };
// Attributable proof the operator equivocated: two valid operator-signed
// announcements, same size, different roots. Witness-signed pairs: false.
export function verifyEquivocationEvidence(a, b, operatorPublicKey) {
  const op = keyId(operatorPublicKey);
  return !!op && validAnnouncement(a) && validAnnouncement(b) &&
    keyId(a.publicKey) === op && keyId(b.publicKey) === op &&
    a.size === b.size && !a.root.equals(b.root);
}

// One quorum round. witnesses: [{cosigner, optedIn}] (opt-outs never
// cosign); announcements: gossip received before cosigning. A witness
// abstains if any valid announcement conflicts (same size, other root,
// or larger size it cannot extend); invalid announcements are ignored
// (counted, never trusted). Returns measured counts, not a claim.
export function runWitnessQuorumRound({ checkpoint, proof = [], witnesses, announcements = [],
    config, allowFragile = false, operatorPublicKey } = {}) {
  if (!Array.isArray(witnesses) || !witnesses.length || witnesses.length > 64 ||
      !Array.isArray(announcements) || announcements.length > 4096 || !keyId(operatorPublicKey))
    throw new Error('invalid round inputs');
  const guard = evaluateWitnessGossipConfig({ n: witnesses.length, ...config });
  if (!guard.qualified && !allowFragile)
    return { status: 'refused-by-guard', guard, cosignatures: [], abstentions: 0, optedOut: 0, invalidAnnouncements: 0 };
  const valid = announcements.filter(validAnnouncement);
  const op = keyId(operatorPublicKey);
  const operatorSigned = valid.filter((a) => keyId(a.publicKey) === op);
  const conflict = operatorSigned.some((a) => a.size === checkpoint.size && !a.root.equals(checkpoint.root));
  const cosignatures = []; let abstentions = 0, optedOut = 0;
  for (const w of witnesses) {
    if (!w.optedIn) { optedOut++; continue; }
    if (conflict) { abstentions++; continue; }
    try { cosignatures.push(w.cosigner.cosign(checkpoint, proof)); }
    catch { abstentions++; } // fork/rollback refusal = abstention
  }
  const count = countCosigningQuorum(checkpoint, cosignatures,
    witnesses.filter((w) => w.optedIn).map((w) => w.cosigner.publicKey));
  return { status: count >= guard.k ? 'quorum' : conflict ? 'abstained-split' : 'no-quorum',
           guard, cosignatures, count, abstentions, optedOut,
           invalidAnnouncements: announcements.length - valid.length,
           uncorroboratedAnnouncements: valid.length - operatorSigned.length };
}
