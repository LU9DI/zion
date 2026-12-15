// Default witness policy (owner decision 2026-12-15: "prossiga com
// witness"). Choice follows the existing evidence, not a new claim:
// n=21, k=12 is the minimal neighborhood-robust point of the exact scan
// in witness-gossip-quorum-experimental.js (base + optIn-5pp /
// +1-malicious / 2%-abstention neighborhood all keep quorum > 0.90 and
// conflicting quorums < 0.01 at finite contacts=12 and perfect gossip;
// worst quorum 0.9356, worst conflict 0.00843). The smaller studied
// points (13/8, 16/9) are fragile under that guard, so they are NOT the
// default. See docs/WITNESS_DEFAULT_POLICY.md.
//
// Reversible/configurable by construction: every field can be
// overridden, witness participation stays opt-in per node, and
// { enabled: false } turns the policy off entirely. Finite-contact
// gossip never "qualifies" (see guard) -- this default is a starting
// configuration for opted-in deployments, not a production/security
// claim and not wired into any non-witness default path.
import { createHash } from 'node:crypto';
import { validateWitnessGossipParameters }
  from './witness-gossip-quorum-experimental.js';

export const DEFAULT_WITNESS_POLICY = Object.freeze({
  name: 'zion-witness-default-v1',
  enabled: true,
  participation: 'opt-in', // per node; opted-out nodes neither relay nor cosign
  n: 21, // witness set size the threshold below was measured for
  k: 12, // cosignatures required for a quorum certificate
  optIn: 1, // assumed opted-in fraction in the guard model
  maliciousAssumption: 0.25, // assumed malicious fraction (< 1/3 required)
  fanout: 2, // gossip contacts per round
  rounds: 6, // gossip rounds (fanout * rounds = 12 finite contacts)
  abstainOnOperatorFork: true, // honest witness abstains on split view
});

const FIELDS = Object.keys(DEFAULT_WITNESS_POLICY);

/**
 * Resolve the effective witness policy: defaults + operator overrides,
 * validated by the same guard the experiments use. Throws on unknown
 * fields or invalid parameters; guard warnings (e.g. finite contacts
 * never qualify, fragile overrides) are returned, never hidden.
 */
export function resolveWitnessPolicy(overrides = {}) {
  if (!overrides || typeof overrides !== 'object' || Array.isArray(overrides) ||
      Reflect.ownKeys(overrides).some(key => !FIELDS.includes(key))) {
    throw new TypeError('Unknown witness policy field');
  }
  const policy = Object.freeze({ ...DEFAULT_WITNESS_POLICY, ...overrides });
  if (typeof policy.enabled !== 'boolean' ||
      typeof policy.abstainOnOperatorFork !== 'boolean' ||
      policy.participation !== 'opt-in' ||
      typeof policy.name !== 'string' || !policy.name) {
    throw new TypeError('Invalid witness policy');
  }
  if (!policy.enabled) {
    return Object.freeze({ policy, validation: null, requiresAcknowledgement: false });
  }
  const validation = validateWitnessGossipParameters({
    n: policy.n, k: policy.k, optIn: policy.optIn,
    malicious: policy.maliciousAssumption,
    fanout: policy.fanout, rounds: policy.rounds,
  });
  if (!validation.ok) {
    throw new RangeError(
      `Invalid witness policy: ${validation.errors.join(', ')}`);
  }
  return Object.freeze({ policy, validation, requiresAcknowledgement: true });
}

/**
 * Auditable registry of witness-policy resolutions: append-only,
 * hash-chained (each entry binds the previous entry hash), so an
 * operator can later prove which policy was in effect and detect
 * tampering/reordering of the record. In-memory here; persist
 * `entries` through the operator's own durable store. Recording is
 * explicit -- resolveWitnessPolicy() alone writes nothing.
 */
export class WitnessPolicyAuditLog {
  #entries = [];
  record(resolved, { at = Date.now(), actor = 'operator' } = {}) {
    if (!resolved?.policy || typeof actor !== 'string' || !actor ||
        !Number.isSafeInteger(at) || at < 0) {
      throw new TypeError('Invalid witness policy audit record');
    }
    const prevHash = this.#entries.at(-1)?.hash ?? '0'.repeat(64);
    const body = { seq: this.#entries.length, at, actor,
      policy: resolved.policy, prevHash };
    const hash = createHash('sha256')
      .update(JSON.stringify(body)).digest('hex');
    const entry = Object.freeze({ ...body, hash });
    this.#entries.push(entry);
    return entry;
  }
  get entries() { return Object.freeze([...this.#entries]); }
  verify() {
    let prevHash = '0'.repeat(64);
    for (const [i, entry] of this.#entries.entries()) {
      const { hash, ...body } = entry;
      if (entry.seq !== i || entry.prevHash !== prevHash ||
          createHash('sha256').update(JSON.stringify(body)).digest('hex') !== hash) {
        return Object.freeze({ ok: false, atSeq: i });
      }
      prevHash = hash;
    }
    return Object.freeze({ ok: true, entries: this.#entries.length });
  }
}
