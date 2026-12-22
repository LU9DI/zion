// 4th-domain 72h soak packet: preflight + evidence judging only.
//
// This module creates no host, account or deploy and starts no soak.
// Launching is Lucas's gate (provider choice, scale-to-zero OFF,
// explicit GO). It exists so that decision is one reviewed config
// away, with every criterion fixed BEFORE measuring (same posture as
// src/netns-netem.js and src/external-canary-72h.js; that module
// covers a paid 3-host canary budget, this one the zero-cost
// 4-domain soak with scale-to-zero disabled).
//
// CA/genesis never enter this config: only SHA-256 fingerprints/pins.
// Cost is exactly zero: any card, charge or paid plan blocks. The
// N1-N4 netem gate (0 corrupted bytes, 100% recovery) is a
// prerequisite input, judged by src/netns-netem.js, not re-measured
// or fabricated here. Canary remains 0/72h until a real run passes
// judgeSoakEvidence; a ready preflight credits zero hours.
export const SOAK_GATE = Object.freeze({
  durationHours: 72,
  domains: 4,
  corruptedBytes: 0,
  minRecoveryShare: 1,
  maxExposurePctExclusive: 1,
  costUsd: 0,
  scaleToZero: false,
  hourlyCheckpoints: 72,
  maxCheckpointGapMinutes: 75,
  unauthenticatedAdmitted: 0,
});

const HEX64 = /^[a-f0-9]{64}$/;
const HEX40 = /^[a-f0-9]{40}$/;

/**
 * Validate a proposed soak config. Returns { ready, errors } and
 * never throws on malformed input. `ready` means only that Lucas's
 * GO decision has a complete packet to decide on; nothing launches.
 */
export function validateSoakPreflight(config) {
  const errors = [];
  const err = (m) => errors.push(m);
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    return { ready: false, errors: ['config must be an object'] };
  }
  if (!HEX40.test(config.commitSha ?? '')) {
    err('commitSha (40 hex, frozen soak revision) required');
  }
  if (!HEX64.test(config.genesisPinSha256 ?? '')) {
    err('genesisPinSha256 (pin hash only, never genesis material) required');
  }
  if (!HEX64.test(config.caFingerprintSha256 ?? '')) {
    err('caFingerprintSha256 (fingerprint only, never CA material) required');
  }
  const domains = config.domains;
  if (!Array.isArray(domains) || domains.length !== SOAK_GATE.domains) {
    err(`exactly ${SOAK_GATE.domains} failure domains required`);
  } else {
    const asns = new Set(); const providers = new Set();
    domains.forEach((d, i) => {
      if (!d || typeof d !== 'object') { err(`domains[${i}] invalid`); return; }
      for (const field of ['id', 'provider', 'region', 'hostKind']) {
        if (typeof d[field] !== 'string' || !d[field].trim() ||
            /[<>]/.test(d[field])) err(`domains[${i}].${field} required`);
      }
      if (!Number.isSafeInteger(d.asn) || d.asn < 1) {
        err(`domains[${i}].asn (measured, not assumed) required`);
      } else if (asns.has(d.asn)) {
        err(`domains[${i}].asn ${d.asn} duplicates another domain`);
      } else asns.add(d.asn);
      if (typeof d.provider === 'string') {
        if (providers.has(d.provider)) {
          err(`provider ${d.provider} repeats: domains must be independent`);
        }
        providers.add(d.provider);
      }
      // The whole point of the 4th domain: a host that sleeps cannot
      // soak. Scale-to-zero must be explicitly OFF, never assumed.
      if (d.scaleToZero !== false) {
        err(`domains[${i}].scaleToZero must be explicitly false`);
      }
    });
  }
  const cost = config.cost ?? {};
  if (cost.actualUsd !== 0 || cost.cardUsed !== false) {
    err('cost must be exactly US$0 with no card used');
  }
  const netem = config.netemEvidence ?? {};
  if (netem.verdict !== 'pass-with-restrictions' ||
      netem.corruptedBytes !== 0 || netem.fragmentRecoveryShare !== 1) {
    err('N1-N4 netem evidence required: pass-with-restrictions, ' +
      '0 corrupted bytes, 100% recovery');
  }
  if (!(typeof config.exposureMeasuredPct === 'number' &&
        config.exposureMeasuredPct >= 0 &&
        config.exposureMeasuredPct < SOAK_GATE.maxExposurePctExclusive)) {
    err('exposureMeasuredPct must be measured (not simulated) and < 1');
  }
  if (config.operatorGo !== true ||
      typeof config.operatorGoRecordedAt !== 'string' ||
      Number.isNaN(Date.parse(config.operatorGoRecordedAt))) {
    err('explicit operator GO with recorded timestamp required (Lucas gate)');
  }
  return { ready: errors.length === 0, errors };
}

/**
 * Judge recorded soak evidence fail-closed. Accumulated windows are
 * never reported as continuous: only continuousHours counts toward
 * the 72h, and the best verdict is pass-with-restrictions.
 */
export function judgeSoakEvidence(evidence) {
  const errors = [];
  const err = (m) => errors.push(m);
  if (!evidence || typeof evidence !== 'object') {
    return { verdict: 'blocked', errors: ['evidence missing'] };
  }
  if (!(evidence.continuousHours >= SOAK_GATE.durationHours)) {
    err(`continuousHours ${evidence.continuousHours} < 72 ` +
      '(accumulated windows do not count as continuous)');
  }
  if (evidence.corruptedBytes !== 0) {
    err(`corruptedBytes=${evidence.corruptedBytes}`);
  }
  if (!(evidence.fragmentsTotal > 0) ||
      evidence.fragmentsRecovered !== evidence.fragmentsTotal) {
    err(`recovery ${evidence.fragmentsRecovered}/${evidence.fragmentsTotal}`);
  }
  if (evidence.unauthenticatedAdmitted !== 0) {
    err(`unauthenticatedAdmitted=${evidence.unauthenticatedAdmitted}`);
  }
  if (evidence.actualCostUsd !== 0 || evidence.cardUsed !== false) {
    err('cost must be exactly US$0 with no card used');
  }
  if (!Array.isArray(evidence.domains) ||
      evidence.domains.length !== SOAK_GATE.domains ||
      evidence.domains.some((d) => d?.scaleToZeroOffAttested !== true)) {
    err('all 4 domains must attest scale-to-zero OFF for the whole run');
  }
  const checkpoints = evidence.checkpointTimestampsMs;
  if (!Array.isArray(checkpoints) ||
      checkpoints.length < SOAK_GATE.hourlyCheckpoints) {
    err(`hourly checkpoints ${checkpoints?.length ?? 0} < 72`);
  } else {
    const sorted = [...checkpoints].sort((a, b) => a - b);
    const maxGapMs = SOAK_GATE.maxCheckpointGapMinutes * 60_000;
    if (sorted.some((t, i) => i > 0 && t - sorted[i - 1] > maxGapMs)) {
      err('checkpoint gap above 75 minutes (unobserved window)');
    }
  }
  return errors.length
    ? { verdict: 'blocked', errors }
    : { verdict: 'pass-with-restrictions', errors,
        restrictions: ['soak evidence only: canary promotion and any ' +
          'WAN claim remain separate Lucas gates'] };
}
