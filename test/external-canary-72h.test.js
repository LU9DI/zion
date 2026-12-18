// External 72h canary executable definition: config validation is
// fail-closed (above budget ceiling, missing CA, or missing kill
// criteria all refuse), thresholds may only tighten, and recorded
// metrics evaluate against the same pre-fixed limits.
import test from 'node:test';
import assert from 'node:assert/strict';
import { CANARY_72H_LIMITS, CANARY_HOST_OPTIONS, CANARY_KILL_TRIGGERS,
  validateExternalCanaryConfig, evaluateExternalCanary72h }
  from '../src/external-canary-72h.js';

const host = (name, provider, region, role, estimatedCostUsd) =>
  ({ name, provider, region, role, estimatedCostUsd });
const good = () => ({
  runId: 'canary-72h-001',
  durationHours: 72,
  hosts: [
    host('a', 'hetzner', 'fsn1', 'bootstrap+relay', 4),
    host('b', 'vultr', 'ewr', 'bootstrap', 5),
    host('c', 'digitalocean', 'sgp1', 'bootstrap', 6),
  ],
  budgetCapUsd: 30,
  otherCostUsd: 2,
  thresholds: {
    maxErrorRate: 0.01, maxLatencyP50Ms: 250, maxLatencyP95Ms: 750,
    maxLatencyP99Ms: 1500, minControlPlaneAvailability: 0.99,
    minHourlyProbeSuccess: 0.99, minRelayDeliveryShare: 0.99,
  },
  ca: { fingerprintSha256: 'a'.repeat(64), custody: 'offline-root',
    leafValidityHours: 96, renewBeforeExpiryHours: 24,
    revocation: 'trust-manifest' },
  killCriteria: CANARY_KILL_TRIGGERS.map((trigger) => ({
    trigger, action: 'kill-switch-then-destroy', maxResponseMinutes: 15 })),
  recovery: { drillsAtHours: [24, 48, 72], maxReconnectMs: 15000,
    maxRepairMs: 60000, manifestReissueIntervalMinutes: 45 },
});

test('complete config passes with auditable cost arithmetic', () => {
  const v = validateExternalCanaryConfig(good());
  assert.equal(v.ok, true, v.errors.join('; '));
  assert.deepEqual(v.summary, { estimatedTotalCostUsd: 17, budgetCapUsd: 30,
    headroomUsd: 13, durationHours: 72, hosts: 3 });
  // Host options cover >= 3 providers with regions, as options only.
  assert.ok(CANARY_HOST_OPTIONS.length >= 3);
  assert.ok(CANARY_HOST_OPTIONS.every((o) => o.regions.length >= 3));
});

test('above ceiling / estimate above cap refuses before any spend', () => {
  const overCeiling = good();
  overCeiling.budgetCapUsd = CANARY_72H_LIMITS.maxBudgetCapUsd + 1;
  assert.equal(validateExternalCanaryConfig(overCeiling).ok, false);
  const overCap = good();
  overCap.hosts[0].estimatedCostUsd = 100;
  const v = validateExternalCanaryConfig(overCap);
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => e.includes('above budgetCapUsd')));
  assert.equal(validateExternalCanaryConfig({ ...good(), budgetCapUsd: 0 }).ok, false);
  assert.equal(validateExternalCanaryConfig({ ...good(), otherCostUsd: undefined }).ok, false);
});

test('missing/weak CA refuses: no fingerprint, online root, short leaf', () => {
  for (const ca of [undefined, {}, { ...good().ca, fingerprintSha256: '' },
    { ...good().ca, custody: 'on-host' },
    { ...good().ca, leafValidityHours: 72 },
    { ...good().ca, renewBeforeExpiryHours: 1 },
    { ...good().ca, revocation: 'crl' }])
    assert.equal(validateExternalCanaryConfig({ ...good(), ca }).ok, false);
});

test('missing/partial/slow kill criteria refuse', () => {
  for (const killCriteria of [undefined, [], good().killCriteria.slice(1),
    good().killCriteria.map((k) => ({ ...k, action: 'investigate-first' })),
    good().killCriteria.map((k) => ({ ...k, maxResponseMinutes: 60 }))])
    assert.equal(
      validateExternalCanaryConfig({ ...good(), killCriteria }).ok, false);
});

test('thresholds complete, tighten-only; hosts distinct; duration fixed', () => {
  const loose = good(); loose.thresholds.maxErrorRate = 0.05;
  assert.equal(validateExternalCanaryConfig(loose).ok, false);
  const missing = good(); delete missing.thresholds.maxLatencyP99Ms;
  assert.equal(validateExternalCanaryConfig(missing).ok, false);
  const tighter = good(); tighter.thresholds.maxLatencyP95Ms = 500;
  assert.equal(validateExternalCanaryConfig(tighter).ok, true);
  const sameProvider = good();
  sameProvider.hosts = sameProvider.hosts.map((h) => ({ ...h, provider: 'x' }));
  assert.equal(validateExternalCanaryConfig(sameProvider).ok, false);
  assert.equal(validateExternalCanaryConfig({ ...good(), durationHours: 48 }).ok, false);
  assert.equal(validateExternalCanaryConfig({ ...good(), extra: 1 }).ok, false);
  assert.equal(validateExternalCanaryConfig(null).ok, false);
});

test('metrics: full pass; error/latency/cost/unauthenticated breaches fail', () => {
  const metrics = { controlOk: 720, controlTotal: 720, probeOk: 72,
    probeTotal: 72, relayDelivered: 100, relayAttempted: 100,
    latencyP50Ms: 120, latencyP95Ms: 400, latencyP99Ms: 900,
    reconnectMs: 3000, h24RepairMs: 30000, h48RepairMs: 45000,
    unauthenticatedAdmitted: 0, revocationEffective: true,
    churnRecovered: true, killSwitchEffective: true, actualCostUsd: 17 };
  assert.equal(evaluateExternalCanary72h(metrics, 30).pass, true);
  for (const broken of [{}, { ...metrics, controlOk: 700 },
    { ...metrics, latencyP95Ms: 751 }, { ...metrics, latencyP99Ms: 1501 },
    { ...metrics, unauthenticatedAdmitted: 1 },
    { ...metrics, actualCostUsd: 31 }, { ...metrics, reconnectMs: 15000 },
    { ...metrics, killSwitchEffective: false }])
    assert.equal(evaluateExternalCanary72h(broken, 30).pass, false);
  // Cap itself above the pre-fixed ceiling never passes.
  assert.equal(evaluateExternalCanary72h(metrics, 61).pass, false);
});
