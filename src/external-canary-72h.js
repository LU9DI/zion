// External 72h canary: executable definition (docs/external-canary-72h.md).
//
// This module only validates a proposed run configuration and evaluates
// recorded metrics. It contracts nothing, spends nothing, opens no
// socket, and holds no key material. Host/provider/region entries below
// are options to choose from at authorization time (availability and
// price must be re-verified then); naming one here is not a purchase,
// a reservation, or a claim that it is currently offered.
//
// Every numeric limit is pre-fixed here, before any run: a config may
// tighten a threshold, never loosen it. Missing field = refusal
// (fail-closed), same posture as scripts/canary-chaos.mjs authorization.

export const CANARY_72H_LIMITS = Object.freeze({
  durationHours: 72,
  hostCount: 3,
  // Hard ceiling for the whole run (3 small hourly-billed hosts x 72h,
  // destroyed after, plus margin). A config cap above this is refused
  // even if the estimate fits under it.
  maxBudgetCapUsd: 60,
  minControlPlaneAvailability: 0.99,
  minHourlyProbeSuccess: 0.99,
  maxErrorRate: 0.01, // failed / attempted, control + probe combined
  maxLatencyP50Ms: 250,
  maxLatencyP95Ms: 750,
  maxLatencyP99Ms: 1_500,
  maxReconnectMs: 15_000, // strict: reconnect < 15s
  maxRepairMs: 60_000, // unattended auto-repair, H24 and H48 drills
  maxUnauthenticatedAdmitted: 0,
  minRelayDeliveryShare: 0.99, // relay-first NAT delivery
  // Announcements/manifests live 1h; re-issue must leave >= 15min margin.
  maxManifestReissueIntervalMinutes: 45,
  // Leaf must cover the 72h run plus a 24h renewal margin, and renewal
  // must start at least 24h before expiry (never mid-run improvisation).
  minLeafValidityHours: 96,
  minRenewBeforeExpiryHours: 24,
  maxKillResponseMinutes: 15,
  drillsAtHours: Object.freeze([24, 48, 72]),
});

// Options only: pick 3 hosts with 3 distinct providers AND 3 distinct
// regions (correlated failure spends the diversity). Region codes are
// the providers' public labels at writing time; re-verify before use.
export const CANARY_HOST_OPTIONS = Object.freeze([
  Object.freeze({ provider: 'hetzner', regions: Object.freeze(['fsn1', 'hel1', 'ash']) }),
  Object.freeze({ provider: 'vultr', regions: Object.freeze(['ewr', 'ord', 'fra', 'nrt']) }),
  Object.freeze({ provider: 'digitalocean', regions: Object.freeze(['nyc3', 'fra1', 'sgp1']) }),
  Object.freeze({ provider: 'akamai-linode', regions: Object.freeze(['us-east', 'eu-west', 'ap-south']) }),
  Object.freeze({ provider: 'ovhcloud', regions: Object.freeze(['gra', 'bhs', 'sgp']) }),
]);

// Mandatory kill triggers: a config missing any one is refused. Every
// trigger's action is kill-switch first (trusted=[operator], relay=[],
// all revoked), investigate after, destroy hosts within the budget cap.
export const CANARY_KILL_TRIGGERS = Object.freeze([
  'unauthenticated-admission',
  'manifest-rollback-accepted',
  'availability-below-0.99-rolling-6h',
  'host-compromise-suspected',
  'ca-compromise-suspected',
  'budget-cap-exceeded',
]);

const TOP_KEYS = ['runId', 'durationHours', 'hosts', 'budgetCapUsd',
  'otherCostUsd', 'thresholds', 'ca', 'killCriteria', 'recovery'];
const THRESHOLD_KEYS = ['maxErrorRate', 'maxLatencyP50Ms', 'maxLatencyP95Ms',
  'maxLatencyP99Ms', 'minControlPlaneAvailability', 'minHourlyProbeSuccess',
  'minRelayDeliveryShare'];
const placeholder = (v) => typeof v !== 'string' || !v.trim() || /[<>]/.test(v);
const num = (v) => Number.isFinite(v);

/**
 * Validate a proposed external-canary config. Returns
 * { ok, errors, summary } and never throws on malformed input.
 * summary carries the cost arithmetic so the cap check is auditable.
 */
export function validateExternalCanaryConfig(config, limits = CANARY_72H_LIMITS) {
  const errors = [];
  const err = (m) => errors.push(m);
  if (!config || typeof config !== 'object' || Array.isArray(config))
    return { ok: false, errors: ['config missing'], summary: null };
  for (const k of Reflect.ownKeys(config))
    if (!TOP_KEYS.includes(k)) err(`unknown field: ${String(k)}`);
  if (placeholder(config.runId)) err('runId required (non-placeholder)');
  if (config.durationHours !== limits.durationHours)
    err(`durationHours must be exactly ${limits.durationHours}`);

  // Hosts: exactly 3, distinct name/provider/region, one relay.
  let hostsCostUsd = null;
  if (!Array.isArray(config.hosts) || config.hosts.length !== limits.hostCount) {
    err(`exactly ${limits.hostCount} hosts required`);
  } else {
    const distinct = (f) => new Set(config.hosts.map((h) => h?.[f])).size;
    if (distinct('name') !== 3 || config.hosts.some((h) => placeholder(h?.name)))
      err('3 distinct non-placeholder host names required');
    if (distinct('provider') !== 3 || config.hosts.some((h) => placeholder(h?.provider)))
      err('3 distinct non-placeholder providers required');
    if (distinct('region') !== 3 || config.hosts.some((h) => placeholder(h?.region)))
      err('3 distinct non-placeholder regions required');
    if (config.hosts.filter((h) => h?.role === 'bootstrap+relay').length !== 1 ||
        config.hosts.some((h) => !['bootstrap+relay', 'bootstrap'].includes(h?.role)))
      err('exactly one bootstrap+relay and two bootstrap hosts required');
    if (config.hosts.some((h) => !num(h?.estimatedCostUsd) || h.estimatedCostUsd < 0))
      err('each host needs estimatedCostUsd >= 0');
    else hostsCostUsd = config.hosts.reduce((s, h) => s + h.estimatedCostUsd, 0);
  }

  // Cost: estimate must fit the config cap, and the cap itself must fit
  // the pre-fixed ceiling. Above either = refusal, before any spend.
  if (!num(config.otherCostUsd) || config.otherCostUsd < 0)
    err('otherCostUsd >= 0 required (0 if none)');
  if (!num(config.budgetCapUsd) || config.budgetCapUsd <= 0)
    err('budgetCapUsd > 0 required');
  else if (config.budgetCapUsd > limits.maxBudgetCapUsd)
    err(`budgetCapUsd ${config.budgetCapUsd} above pre-fixed ceiling ${limits.maxBudgetCapUsd}`);
  const estimatedTotalCostUsd = hostsCostUsd !== null && num(config.otherCostUsd)
    ? hostsCostUsd + config.otherCostUsd : null;
  if (estimatedTotalCostUsd !== null && num(config.budgetCapUsd) &&
      estimatedTotalCostUsd > config.budgetCapUsd)
    err(`estimated cost ${estimatedTotalCostUsd} above budgetCapUsd ${config.budgetCapUsd}`);

  // Thresholds: complete and never looser than the pre-fixed limits.
  const t = config.thresholds;
  if (!t || typeof t !== 'object' || Array.isArray(t)) err('thresholds required');
  else {
    for (const k of Reflect.ownKeys(t))
      if (!THRESHOLD_KEYS.includes(k)) err(`unknown threshold: ${String(k)}`);
    for (const k of THRESHOLD_KEYS) {
      if (!num(t[k])) { err(`thresholds.${k} required (number)`); continue; }
      const isMin = k.startsWith('min');
      if (isMin ? t[k] < limits[k] : t[k] > limits[k])
        err(`thresholds.${k} ${t[k]} loosens pre-fixed limit ${limits[k]}`);
    }
    if (num(t.maxLatencyP50Ms) && num(t.maxLatencyP95Ms) &&
        num(t.maxLatencyP99Ms) &&
        !(t.maxLatencyP50Ms <= t.maxLatencyP95Ms &&
          t.maxLatencyP95Ms <= t.maxLatencyP99Ms))
      err('latency thresholds must satisfy p50 <= p95 <= p99');
  }

  // CA: operator private CA (public CAs will not issue the node SAN).
  // Root custody is offline; leaves are per-host, renewed before expiry;
  // revocation travels in the signed trust manifest. No CA = no run.
  const ca = config.ca;
  if (!ca || typeof ca !== 'object' || Array.isArray(ca)) err('ca required');
  else {
    if (!/^[0-9a-f]{64}$/i.test(ca.fingerprintSha256 ?? ''))
      err('ca.fingerprintSha256 (64 hex) required');
    if (ca.custody !== 'offline-root')
      err("ca.custody must be 'offline-root' (root key never on a host)");
    if (!num(ca.leafValidityHours) ||
        ca.leafValidityHours < limits.minLeafValidityHours)
      err(`ca.leafValidityHours >= ${limits.minLeafValidityHours} required`);
    if (!num(ca.renewBeforeExpiryHours) ||
        ca.renewBeforeExpiryHours < limits.minRenewBeforeExpiryHours)
      err(`ca.renewBeforeExpiryHours >= ${limits.minRenewBeforeExpiryHours} required`);
    if (ca.revocation !== 'trust-manifest')
      err("ca.revocation must be 'trust-manifest'");
  }

  // Kill criteria: every mandatory trigger, kill-switch action, bounded
  // response time. Absent or partial criteria = refusal.
  if (!Array.isArray(config.killCriteria) || config.killCriteria.length === 0) {
    err('killCriteria required (non-empty)');
  } else {
    const byTrigger = new Map(config.killCriteria.map((k) => [k?.trigger, k]));
    for (const trigger of CANARY_KILL_TRIGGERS) {
      const k = byTrigger.get(trigger);
      if (!k) { err(`killCriteria missing trigger: ${trigger}`); continue; }
      if (k.action !== 'kill-switch-then-destroy')
        err(`killCriteria.${trigger}.action must be 'kill-switch-then-destroy'`);
      if (!num(k.maxResponseMinutes) || k.maxResponseMinutes <= 0 ||
          k.maxResponseMinutes > limits.maxKillResponseMinutes)
        err(`killCriteria.${trigger}.maxResponseMinutes must be in (0, ${limits.maxKillResponseMinutes}]`);
    }
  }

  // Recovery: drill schedule fixed at H24/H48/H72; reconnect/repair and
  // manifest re-issue bounds may only tighten.
  const r = config.recovery;
  if (!r || typeof r !== 'object' || Array.isArray(r)) err('recovery required');
  else {
    if (JSON.stringify(r.drillsAtHours) !== JSON.stringify([...limits.drillsAtHours]))
      err(`recovery.drillsAtHours must be [${limits.drillsAtHours.join(',')}]`);
    if (!num(r.maxReconnectMs) || r.maxReconnectMs <= 0 ||
        r.maxReconnectMs > limits.maxReconnectMs)
      err(`recovery.maxReconnectMs must be in (0, ${limits.maxReconnectMs}]`);
    if (!num(r.maxRepairMs) || r.maxRepairMs <= 0 ||
        r.maxRepairMs > limits.maxRepairMs)
      err(`recovery.maxRepairMs must be in (0, ${limits.maxRepairMs}]`);
    if (!num(r.manifestReissueIntervalMinutes) ||
        r.manifestReissueIntervalMinutes <= 0 ||
        r.manifestReissueIntervalMinutes > limits.maxManifestReissueIntervalMinutes)
      err(`recovery.manifestReissueIntervalMinutes must be in (0, ${limits.maxManifestReissueIntervalMinutes}]`);
  }

  return {
    ok: errors.length === 0,
    errors,
    summary: {
      estimatedTotalCostUsd,
      budgetCapUsd: num(config.budgetCapUsd) ? config.budgetCapUsd : null,
      headroomUsd: estimatedTotalCostUsd !== null && num(config.budgetCapUsd)
        ? config.budgetCapUsd - estimatedTotalCostUsd : null,
      durationHours: config.durationHours ?? null,
      hosts: Array.isArray(config.hosts) ? config.hosts.length : null,
    },
  };
}

/**
 * Evaluate recorded 72h metrics against the pre-fixed limits.
 * Fail-closed: any missing metric fails its check. `budgetCapUsd` is
 * the validated config cap; actual spend above it fails the run.
 */
export function evaluateExternalCanary72h(m, budgetCapUsd,
  limits = CANARY_72H_LIMITS) {
  const ratio = (ok, total) =>
    num(ok) && num(total) && total > 0 ? ok / total : null;
  const control = ratio(m?.controlOk, m?.controlTotal);
  const probe = ratio(m?.probeOk, m?.probeTotal);
  const relay = ratio(m?.relayDelivered, m?.relayAttempted);
  const attempted = num(m?.controlTotal) && num(m?.probeTotal)
    ? m.controlTotal + m.probeTotal : null;
  const failed = attempted !== null && num(m?.controlOk) && num(m?.probeOk)
    ? attempted - m.controlOk - m.probeOk : null;
  const errorRate = attempted > 0 && failed !== null ? failed / attempted : null;
  const checks = {
    controlPlane: control !== null &&
      control >= limits.minControlPlaneAvailability,
    hourlyProbe: probe !== null && probe >= limits.minHourlyProbeSuccess,
    errorRate: errorRate !== null && errorRate <= limits.maxErrorRate,
    latencyP50: num(m?.latencyP50Ms) && m.latencyP50Ms <= limits.maxLatencyP50Ms,
    latencyP95: num(m?.latencyP95Ms) && m.latencyP95Ms <= limits.maxLatencyP95Ms,
    latencyP99: num(m?.latencyP99Ms) && m.latencyP99Ms <= limits.maxLatencyP99Ms,
    reconnect: num(m?.reconnectMs) && m.reconnectMs < limits.maxReconnectMs,
    h24Repair: num(m?.h24RepairMs) && m.h24RepairMs <= limits.maxRepairMs,
    h48Repair: num(m?.h48RepairMs) && m.h48RepairMs <= limits.maxRepairMs,
    unauthenticated: m?.unauthenticatedAdmitted ===
      limits.maxUnauthenticatedAdmitted,
    relayFirstDelivery: relay !== null &&
      relay >= limits.minRelayDeliveryShare,
    revocationDrill: m?.revocationEffective === true,
    churnDrill: m?.churnRecovered === true,
    killSwitchDrill: m?.killSwitchEffective === true,
    withinBudget: num(m?.actualCostUsd) && num(budgetCapUsd) &&
      budgetCapUsd <= limits.maxBudgetCapUsd &&
      m.actualCostUsd <= budgetCapUsd,
  };
  return { pass: Object.values(checks).every(Boolean), checks,
    measured: { control, probe, relay, errorRate,
      latencyP50Ms: m?.latencyP50Ms ?? null,
      latencyP95Ms: m?.latencyP95Ms ?? null,
      latencyP99Ms: m?.latencyP99Ms ?? null,
      actualCostUsd: m?.actualCostUsd ?? null } };
}
