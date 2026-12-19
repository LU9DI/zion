// Aggregator for cloud canary window manifests (pure, no I/O).
//
// Each GitHub Actions window emits one evidence_manifest/v1 per peer
// (same runId, overlapping sessions). The 72h goal is ACCUMULATED wall
// clock across windows, so hours are the UNION of all session intervals:
// two peers in the same window never double-count, and accumulated hours
// are never reported as continuous. Longest continuous = longest union
// segment; gaps are the holes between union segments.
//
// Fail-closed: a malformed or internally inconsistent manifest (hours or
// verdict that do not recompute from its own metrics/sessions) poisons
// the whole aggregate. Nothing is silently dropped except exact
// duplicate manifests (same canonical JSON, e.g. an artifact downloaded
// twice), which are counted in duplicatesIgnored.
//
// Ceiling: cloud topology declares exactly 2 ASNs (Actions + Render), so
// the best possible aggregate verdict is 'pass-with-restrictions', and
// only once accumulated union hours reach 72. Below that, with every
// gate green, the verdict is 'in-progress-below-72h' (not a pass).
import {
  CANARY_TRAFFIC_CAP_BYTES,
  evaluateZeroCostCanary,
  summarizeSessions,
} from './canary-zero-cost.js';

export const CANARY_AGGREGATE_TARGET_HOURS = 72;
export const CANARY_CLOUD_DISTINCT_ASNS = 2;
// Actions job timeout is 300 min; a single peer session longer than that
// cannot come from a cloud window.
export const CANARY_MAX_SESSION_MS = 300 * 60000;

const COUNT_FIELDS = [
  'corruptedBytes', 'fragmentsSent', 'fragmentsRecovered',
  'dropOrIpChangeDrills', 'dropOrIpChangeRecovered',
  'unauthenticatedAdmitted', 'trafficBytes', 'trafficCapBytes',
  'distinctAsns', 'expectedDistinctAsns',
];
const BOOL_FIELDS = [
  'cardUsed', 'cloudAccountCreated', 'newAccountCreated',
  'renderExistingWorkspace', 'hubSpokeDeclared',
];

const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const round4 = (n) => Math.round(n * 10000) / 10000;
const hoursOf = (ms) => round4(ms / 3600000);

function validateManifest(m, nowMs) {
  const errors = [];
  if (!isObj(m)) return ['manifest-not-an-object'];
  if (m.schema !== 'evidence_manifest/v1') errors.push('schema');
  if (m.runKind !== 'external-canary-zero-cost') errors.push('runKind');
  if (typeof m.runId !== 'string' || m.runId.length === 0) errors.push('runId');
  if (typeof m.commitSha !== 'string' || m.commitSha.length === 0) errors.push('commitSha');
  if (m.dirty !== false) errors.push('dirty');
  if (!Number.isFinite(m.costBrl) || m.costBrl < 0) errors.push('costBrl');
  if (!isObj(m.metrics)) { errors.push('metrics'); return errors; }
  const t = m.metrics;
  if (!Number.isFinite(t.costBrl) || t.costBrl < 0) errors.push('metrics.costBrl');
  for (const f of COUNT_FIELDS) {
    if (!Number.isSafeInteger(t[f]) || t[f] < 0) errors.push(`metrics.${f}`);
  }
  for (const f of BOOL_FIELDS) {
    if (typeof t[f] !== 'boolean') errors.push(`metrics.${f}`);
  }
  if (Number.isSafeInteger(t.fragmentsSent) && Number.isSafeInteger(t.fragmentsRecovered)
    && t.fragmentsRecovered > t.fragmentsSent) errors.push('fragmentsRecovered>fragmentsSent');
  if (Number.isSafeInteger(t.dropOrIpChangeDrills)
    && Number.isSafeInteger(t.dropOrIpChangeRecovered)
    && t.dropOrIpChangeRecovered > t.dropOrIpChangeDrills) {
    errors.push('dropOrIpChangeRecovered>dropOrIpChangeDrills');
  }
  const sessions = t.sessions;
  if (!Array.isArray(sessions) || sessions.length === 0) {
    errors.push('metrics.sessions');
    return errors;
  }
  let prevEnd = null;
  let totalSessionMs = 0;
  for (const s of sessions) {
    if (isObj(s) && Number.isFinite(s.startMs) && Number.isFinite(s.endMs)) {
      totalSessionMs += s.endMs - s.startMs;
    }
    if (!isObj(s) || !Number.isFinite(s.startMs) || !Number.isFinite(s.endMs)
      || s.endMs <= s.startMs) { errors.push('session-interval'); break; }
    if (s.endMs - s.startMs > CANARY_MAX_SESSION_MS) { errors.push('session-too-long'); break; }
    // Hours cannot be claimed before they happen (5 min clock skew).
    if (s.endMs > nowMs + 5 * 60000) { errors.push('session-in-future'); break; }
    if (prevEnd !== null && s.startMs < prevEnd) { errors.push('sessions-overlap-or-unordered'); break; }
    prevEnd = s.endMs;
  }
  if (totalSessionMs > CANARY_MAX_SESSION_MS) errors.push('sessions-total-too-long');
  if (errors.length > 0) return errors;
  // Internal consistency: declared hours/verdict must recompute exactly
  // from the manifest's own metrics and sessions. A hand-edited claim
  // (e.g. inflated hours) is invalid, not merely failed.
  const hours = summarizeSessions(sessions);
  if (!isObj(m.hours)
    || m.hours.accumulatedHours !== hours.accumulatedHours
    || m.hours.longestContinuousHours !== hours.longestContinuousHours
    || m.hours.sessions !== hours.sessions
    || m.hours.gaps !== hours.gaps
    || m.hours.claim !== hours.claim) errors.push('hours-inconsistent');
  if (t.claim !== hours.claim) errors.push('metrics.claim-inconsistent');
  const evaluation = evaluateZeroCostCanary({ ...t, sessions });
  if (!isObj(m.evaluation) || m.evaluation.verdict !== evaluation.verdict
    || m.verdict !== evaluation.verdict
    || JSON.stringify([...(m.evaluation.failed ?? [])].sort())
      !== JSON.stringify([...evaluation.failed].sort())) {
    errors.push('verdict-inconsistent');
  }
  return errors;
}

function unionSegments(sessions) {
  const sorted = [...sessions].sort((a, b) => a.startMs - b.startMs);
  const segments = [];
  for (const s of sorted) {
    const last = segments[segments.length - 1];
    if (last && s.startMs <= last.endMs) last.endMs = Math.max(last.endMs, s.endMs);
    else segments.push({ startMs: s.startMs, endMs: s.endMs });
  }
  return segments;
}

export function aggregateCanaryManifests(manifests, nowMs = Date.now()) {
  const list = Array.isArray(manifests) ? manifests : [];
  const invalid = [];
  const seen = new Set();
  const valid = [];
  let duplicatesIgnored = 0;
  list.forEach((m, index) => {
    const errors = validateManifest(m, nowMs);
    if (errors.length > 0) {
      invalid.push({ index, runId: isObj(m) && typeof m.runId === 'string' ? m.runId : null, errors });
      return;
    }
    const key = JSON.stringify(m);
    if (seen.has(key)) { duplicatesIgnored += 1; return; }
    seen.add(key);
    valid.push(m);
  });

  const sum = (f) => valid.reduce((acc, m) => acc + m.metrics[f], 0);
  const allSessions = valid.flatMap((m) => m.metrics.sessions);
  const segments = unionSegments(allSessions);
  const accumulatedMs = segments.reduce((acc, s) => acc + (s.endMs - s.startMs), 0);
  const longestMs = segments.reduce((acc, s) => Math.max(acc, s.endMs - s.startMs), 0);
  const gapMsList = segments.slice(1).map((s, i) => s.startMs - segments[i].endMs);
  const windows = new Set(valid.map((m) => m.runId)).size;
  const targetMs = CANARY_AGGREGATE_TARGET_HOURS * 3600000;

  const totals = {
    manifests: valid.length,
    windows,
    duplicatesIgnored,
    accumulatedHours: hoursOf(accumulatedMs),
    longestContinuousHours: hoursOf(longestMs),
    // Naive per-manifest sum, reported only to expose peer double-count;
    // the claim always uses the union above.
    sumManifestHours: round4(valid.reduce((acc, m) => acc + m.hours.accumulatedHours, 0)),
    segments: segments.length,
    gaps: gapMsList.length,
    totalGapHours: hoursOf(gapMsList.reduce((a, b) => a + b, 0)),
    largestGapHours: hoursOf(gapMsList.reduce((a, b) => Math.max(a, b), 0)),
    corruptedBytes: sum('corruptedBytes'),
    fragmentsSent: sum('fragmentsSent'),
    fragmentsRecovered: sum('fragmentsRecovered'),
    dropOrIpChangeDrills: sum('dropOrIpChangeDrills'),
    dropOrIpChangeRecovered: sum('dropOrIpChangeRecovered'),
    unauthenticatedAdmitted: sum('unauthenticatedAdmitted'),
    trafficBytes: sum('trafficBytes'),
    trafficCapBytes: CANARY_TRAFFIC_CAP_BYTES,
    costBrl: round4(valid.reduce((acc, m) => acc + m.metrics.costBrl, 0)),
    distinctAsns: valid.length
      ? Math.min(...valid.map((m) => m.metrics.distinctAsns)) : 0,
  };
  const claim = longestMs >= targetMs
    ? '72h-continuous'
    : accumulatedMs >= targetMs
      ? '72h-accumulated-in-windows-not-continuous'
      : 'below-72h';

  const checks = {
    allManifestsValid: list.length > 0 && invalid.length === 0,
    allWindowsPassRestricted: valid.length > 0
      && valid.every((m) => m.verdict === 'pass-with-restrictions'),
    zeroCost: valid.length > 0 && totals.costBrl === 0
      && valid.every((m) => m.costBrl === 0 && m.metrics.cardUsed === false
        && m.metrics.cloudAccountCreated === false && m.metrics.newAccountCreated === false),
    // Exactly the declared cloud topology: a 3-ASN claim here would be a
    // different (PC/phone) topology and must not ride this aggregate.
    distinctAsns2Ceiling: valid.length > 0 && valid.every(
      (m) => m.metrics.distinctAsns === CANARY_CLOUD_DISTINCT_ASNS
        && m.metrics.expectedDistinctAsns === CANARY_CLOUD_DISTINCT_ASNS),
    corruptedBytesZero: totals.corruptedBytes === 0,
    fragmentRecovery100: totals.fragmentsSent > 0
      && totals.fragmentsRecovered === totals.fragmentsSent,
    drillRecovery100: totals.dropOrIpChangeDrills >= Math.max(windows, 1)
      && totals.dropOrIpChangeRecovered === totals.dropOrIpChangeDrills,
    unauthenticatedAdmittedZero: totals.unauthenticatedAdmitted === 0,
    trafficWithinHardCap: totals.trafficBytes <= CANARY_TRAFFIC_CAP_BYTES,
    accumulated72h: accumulatedMs >= targetMs,
  };
  const failed = Object.entries(checks).filter(([, ok]) => !ok).map(([k]) => k);
  const gateFailed = failed.filter((k) => k !== 'accumulated72h');
  const verdict = gateFailed.length > 0
    ? 'fail'
    : checks.accumulated72h
      ? 'pass-with-restrictions'
      : 'in-progress-below-72h';
  return {
    schema: 'canary_window_aggregate/v1',
    valid: checks.allManifestsValid,
    invalid,
    pass: verdict === 'pass-with-restrictions',
    verdict,
    claim,
    checks,
    failed,
    totals,
    restrictions: [
      'accumulated-hours-are-union-of-windows-not-continuous-hours',
      'cloud-topology-2-asns-actions-plus-render-ceiling-pass-with-restrictions',
      'cost-brl-zero-exact-traffic-cap-500mb-aggregate',
    ],
  };
}
