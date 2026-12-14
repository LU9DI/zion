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
import { KeyObject } from 'node:crypto';
import { cachedEd25519Sign, cachedEd25519Verify, countCosigningQuorum }
  from './witness-cosigning.js';
import { exactWitnessAbstention, exactWitnessGossip } from './witness-policy-simulation.js';

const pass = (r) => r.pHonestQuorum > 0.90 && r.pConflictingQuorums < 0.01;
export function evaluateWitnessGossipConfig({ n, k, optIn = 1, malicious = 0.25, contacts = Infinity } = {}) {
  const base = exactWitnessGossip({ n, k, optIn, malicious, contacts });
  const neighborhood = {
    optInMinus5pp: exactWitnessGossip({ n, k, optIn: Math.max(0.01, optIn - 0.05), malicious, contacts }),
    plusOneMalicious: exactWitnessGossip({ n, k, optIn, malicious: Math.min(0.99, malicious + 1 / n), contacts }),
    abstain2pct: exactWitnessAbstention({ n, k, optIn, malicious, abstain: 0.02 }),
  };
  const neighborhoodRobust = pass(base) && Object.values(neighborhood).every(pass);
  const fragile = pass(base) && !neighborhoodRobust;
  const qualified = contacts === Infinity && neighborhoodRobust;
  return { n, k, optIn, malicious, contacts, base, neighborhood, fragile,
           neighborhoodRobust, qualified,
           status: qualified ? 'qualified' : fragile ? 'fragile'
             : neighborhoodRobust ? 'robust-conditional' : 'unqualified' };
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
    signature: cachedEd25519Sign(cosigner.privateKey, announceBytes(checkpoint)) });
}
function validAnnouncement(a) {
  try {
    return Number.isSafeInteger(a.size) && a.size >= 0 && Buffer.isBuffer(a.root) &&
      a.root.length === 32 && Buffer.isBuffer(a.signature) &&
      cachedEd25519Verify(a.publicKey, announceBytes(a), a.signature);
  } catch { return false; }
}

export const isValidForkAnnouncement = (a) => validAnnouncement(a);
const keyIdCache = new WeakMap();
const keyId = (key) => { try {
  let id = (key instanceof KeyObject) ? keyIdCache.get(key) : undefined;
  if (id === undefined) {
    id = key.export({ type: 'spki', format: 'der' }).toString('base64');
    if (key instanceof KeyObject) keyIdCache.set(key, id);
  }
  return id; } catch { return null; } };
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

// Parameter guards (experimental, opt-in). 13/8 and 16/9 are fragile
// under the neighborhood guard (16/9 +1-malicious conflict 0.0334);
// 21/12 is the minimal neighborhood-robust point of the exact scan
// below (worst quorum 0.9356 / worst conflict 0.00843 over base +
// neighborhood, finite contacts=12 and perfect gossip). No preset is
// "qualified" at finite contacts; none is a policy recommendation.
export const WITNESS_GOSSIP_PRESETS = Object.freeze({
  experimental13of8: Object.freeze({ n: 13, k: 8, optIn: 1, malicious: 0.25, fanout: 2, rounds: 6 }),
  experimental16of9: Object.freeze({ n: 16, k: 9, optIn: 1, malicious: 0.25, fanout: 2, rounds: 6 }),
  experimental21of12: Object.freeze({ n: 21, k: 12, optIn: 1, malicious: 0.25, fanout: 2, rounds: 6 }),
});
export function validateWitnessGossipParameters({ n, k, optIn = 1, malicious = 0.25,
    fanout = 2, rounds = 4 } = {}) {
  const errors = [], warnings = [];
  if (!Number.isSafeInteger(n) || n < 2 || n > 64) errors.push('n-out-of-range');
  if (!Number.isSafeInteger(k) || k < 1) errors.push('k-out-of-range');
  if (!errors.length && k > n) errors.push('k-exceeds-n');
  if (!errors.length && k * 2 <= n) errors.push('k-not-above-half'); // disjoint quorums possible
  if (!(optIn > 0 && optIn <= 1)) errors.push('optIn-out-of-range');
  if (!(malicious >= 0 && malicious < 1 / 3)) errors.push('malicious-at-or-above-one-third');
  if (!Number.isSafeInteger(fanout) || fanout < 0 || fanout > 16) errors.push('fanout-out-of-range');
  if (!Number.isSafeInteger(rounds) || rounds < 0 || rounds > 32) errors.push('rounds-out-of-range');
  if (!errors.length && n * optIn * (1 - malicious) < k)
    errors.push('expected-honest-opted-in-below-k');
  if (fanout === 0 || rounds === 0) warnings.push('no-gossip-split-undetectable');
  let guard = null;
  if (!errors.length) {
    guard = evaluateWitnessGossipConfig({ n, k, optIn, malicious, contacts: fanout * rounds });
    if (guard.status !== 'qualified') warnings.push(`guard-${guard.status}`);
    warnings.push('finite-contacts-never-qualify');
  }
  return { ok: errors.length === 0, errors, warnings, guard,
           requiresAcknowledgement: true }; // witness stays opt-in, always
}

// Robust-region scan (experimental, opt-in; thresholds pre-fixed in docs
// before measuring). Exact scan n=minN..maxN, k> n/2: a point is robust
// iff base + guard neighborhood (optIn-0.05, malicious+1/n, 2% abstention)
// all keep quorum>0.90 and conflict<0.01 under BOTH perfect gossip and
// finite `contacts`. Returns the robust k interval per n (contiguous:
// quorum and conflict both fall as k grows) plus the minimal-n point set
// with worst-case margins. Conditional region only: robust inside the
// scanned regime/shifts; finite contacts never "qualify" (see guard),
// acknowledgement still required, no default/crypto change.
export function scanWitnessGossipRobustRegion({ minN = 17, maxN = 64,
    optIn = 1, malicious = 0.25, contacts = 12 } = {}) {
  if (!Number.isSafeInteger(minN) || !Number.isSafeInteger(maxN) ||
      minN < 2 || maxN > 64 || minN > maxN ||
      !(optIn > 0 && optIn <= 1) || !(malicious >= 0 && malicious < 1 / 3) ||
      !(Number.isSafeInteger(contacts) && contacts >= 0 && contacts <= 64))
    throw new Error('invalid robust-region scan inputs');
  const byN = [];
  for (let n = minN; n <= maxN; n++) {
    const points = [];
    for (let k = Math.floor(n / 2) + 1; k <= n; k++) {
      const finite = evaluateWitnessGossipConfig({ n, k, optIn, malicious, contacts });
      if (finite.neighborhood.optInMinus5pp.pHonestQuorum <= 0.90) break;
      if (!finite.neighborhoodRobust) continue;
      const perfect = evaluateWitnessGossipConfig(
        { n, k, optIn, malicious, contacts: Infinity });
      if (!perfect.neighborhoodRobust) continue;
      const rows = [finite.base, ...Object.values(finite.neighborhood),
                    perfect.base, ...Object.values(perfect.neighborhood)];
      points.push({ n, k,
        worstQuorum: Math.min(...rows.map((r) => r.pHonestQuorum)),
        worstConflict: Math.max(...rows.map((r) => r.pConflictingQuorums)) });
    }
    if (points.length) byN.push({ n, kInterval: [points[0].k, points.at(-1).k], points });
  }
  const minimal = byN[0] ?? null;
  return { optIn, malicious, contacts, minN, maxN, byN,
           found: !!minimal, minimalN: minimal?.n ?? null,
           minimalKInterval: minimal?.kInterval ?? null,
           minimalPoints: minimal?.points ?? [],
           requiresAcknowledgement: true };
}
