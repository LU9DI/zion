const STAGES = Object.freeze(['paused', 'pilot', 'cohort', 'scale']);

const DEFAULT_CAPS = Object.freeze({
  paused: 0,
  pilot: 25,
  cohort: 100,
  scale: 500,
});

/**
 * Explicit, operator-controlled rollout gate. Every stage still uses the normal
 * voucher checks; advancing a stage never disables invite-only admission.
 * This is a local policy, not a distributed/global network-wide cap.
 */
export class AdmissionRolloutPolicy {
  constructor(options = {}) {
    const known = ['stage', 'caps'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
      throw new TypeError('Unknown admission rollout option');
    }
    const { stage = 'pilot', caps = DEFAULT_CAPS } = options;
    if (!STAGES.includes(stage) || !caps || typeof caps !== 'object') {
      throw new TypeError('Invalid admission rollout configuration');
    }
    const normalized = {};
    for (const name of STAGES) {
      const cap = caps[name];
      if (!Number.isSafeInteger(cap) || cap < 0 || cap > 1_000_000 || (name !== 'paused' && cap < 1) ||
        (name === 'paused' && cap !== 0)) {
        throw new TypeError('Every rollout stage requires a valid non-negative integer cap');
      }
      normalized[name] = cap;
    }
    // Advancing a stage must never silently lower the cap: a mis-ordered
    // config would otherwise throttle admission exactly when the operator
    // intended to widen it.
    if (!(normalized.pilot <= normalized.cohort && normalized.cohort <= normalized.scale)) {
      throw new TypeError('Rollout stage caps must be non-decreasing (pilot <= cohort <= scale)');
    }
    this.stage = stage;
    this.caps = Object.freeze(normalized);
  }

  setStage(stage) {
    if (!STAGES.includes(stage)) throw new TypeError('Unknown admission rollout stage');
    this.stage = stage;
    return this.snapshot();
  }

  evaluate(capacity) {
    if (capacity && typeof capacity === 'object' && !Array.isArray(capacity) &&
      Reflect.ownKeys(capacity).some(k => k !== 'activePeers')) throw new TypeError('Unknown admission rollout evaluation option');
    if (!capacity || !Number.isSafeInteger(capacity.activePeers) || capacity.activePeers < 0) {
      return Object.freeze({ allowed: false, reason: 'capacity-unavailable', stage: this.stage });
    }
    const stageCap = this.caps[this.stage];
    if (this.stage === 'paused' || stageCap === 0) {
      return Object.freeze({ allowed: false, reason: 'rollout-paused', stage: this.stage, stageCap });
    }
    if (capacity.activePeers >= stageCap) {
      return Object.freeze({ allowed: false, reason: 'rollout-stage-cap-reached', stage: this.stage, stageCap });
    }
    return Object.freeze({ allowed: true, reason: 'rollout-stage-open', stage: this.stage, stageCap });
  }

  snapshot() {
    return Object.freeze({ stage: this.stage, stageCap: this.caps[this.stage] });
  }
}

export const ADMISSION_ROLLOUT_STAGES = STAGES;
