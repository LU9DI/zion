// evidence_manifest/v1: hard gate ("porteira dura") for the 72h canary.
//
// One manifest binds config + hourly ledger + aggregate metrics +
// artifact hashes + cost declaration, and this validator is the only
// verdict path. Fail-closed, never throws, contracts/spends nothing.
//
// Verdicts are strictly separated:
//   'blocked'               any hard error: schema/field/commit/hash
//                           invalid, config/ledger/metrics failing their
//                           pre-fixed gates, cross-inconsistency between
//                           ledger and metrics (cherry-picking), paid
//                           mode without explicit operator approval, or
//                           cost above cap / cap above US$60.
//   'pass-with-restrictions' no hard error, but near-threshold margins
//                           or declared scope restrictions exist. This
//                           is NOT a plain pass and must be reported
//                           with its restrictions attached.
//   'pass'                  zero errors AND zero restrictions.
// A restriction can never be silently upgraded to pass, and a blocked
// manifest can never be downgraded to restrictions.
//
// runKind 'local-wan' (order: stabilization -> local WAN -> 72h canary)
// goes through this same gate with its own pre-fixed limits below, but
// it can NEVER earn a plain 'pass': loopback + simulated impairment
// does not prove external WAN, NAT traversal, public reachability or
// the 72h canary, so those restrictions are forced by the validator
// itself (not merely declared), cost must be exactly zero, and any
// external-WAN claim or non-loopback bind is blocked. Plain 'pass'
// remains reserved for a clean external-canary manifest.
import { validateExternalCanaryConfig, evaluateExternalCanary72h }
  from './external-canary-72h.js';
import { validateCanaryEvidenceLedger } from './canary-evidence-ledger.js';
import { NETNS_PROFILES, NETNS_GATE, judgeNetnsRun, netnsArtifactDigest,
  stableStringify } from './netns-netem.js';

export const EVIDENCE_MANIFEST_SCHEMA = 'evidence_manifest/v1';
export const EVIDENCE_MANIFEST_LIMITS = Object.freeze({
  maxBudgetCapUsd: 60,
  requiredArtifacts: Object.freeze(['config', 'ledger', 'metrics']),
  // Margins inside these bands are restrictions, not clean passes.
  nearAvailabilityMargin: 0.005, // within 0.5pp of the 0.99 floor
  nearLatencyShare: 0.9,         // above 90% of a latency ceiling
  lowCostHeadroomShare: 0.1,     // headroom below 10% of cap
});
// Pre-fixed local-WAN limits, set before any run: a config may tighten
// a threshold, never loosen it. Latency/error ceilings mirror the
// canary's so local evidence is comparable, not easier.
export const LOCAL_WAN_LIMITS = Object.freeze({
  minNodes: 3, maxNodes: 9, minProbesPerLink: 5, maxProbesPerLink: 100,
  maxErrorRate: 0.01, minDeliveryShare: 0.99,
  maxLatencyP50Ms: 250, maxLatencyP95Ms: 750, maxLatencyP99Ms: 1_500,
  maxRecoveryMs: 15_000, maxUnauthenticatedAdmitted: 0,
  maxBudgetCapUsd: 0, // local WAN is zero-cost by definition
});
export const LOCAL_WAN_FORCED_RESTRICTIONS = Object.freeze([
  'local-loopback-only: external WAN not proven',
  'simulated impairment (in-process delay/drop), not a real LAN/WAN path',
  'does not prove NAT traversal, public reachability, or the 72h canary',
]);
const TOP_KEYS = ['schema', 'runKind', 'runId', 'commitSha', 'createdAt',
  'cost', 'provenance', 'licenseSpdx', 'config', 'ledger', 'metrics',
  'artifacts', 'restrictionsDeclared'];
export const NETNS_FORCED_RESTRICTIONS = Object.freeze([
  'netns-netem-single-host: distinct hosts/ISPs/NAT/jurisdictions not proven',
  'external 72h canary not run; no spend/account/card/deploy authorized',
]);
const COST_KEYS = ['mode', 'budgetCapUsd', 'actualCostUsd',
  'spendApprovedByOperator'];
const SECRET_KEY = /private[-_]?key|secret|password|token|credential/i;
const num = (v) => Number.isFinite(v);
const plain = (v) => v && typeof v === 'object' && !Array.isArray(v);

function scanSecrets(v, path, err) {
  if (Array.isArray(v)) return v.forEach((x, i) => scanSecrets(x, `${path}[${i}]`, err));
  if (!plain(v)) return;
  for (const k of Reflect.ownKeys(v)) {
    if (SECRET_KEY.test(String(k))) err(`secret-like field forbidden: ${path}.${String(k)}`);
    scanSecrets(v[k], `${path}.${String(k)}`, err);
  }
}

const LW_CFG_KEYS = ['scope','externalWanProven','bindHost','nodes',
  'probesPerLink','impairment','thresholds'];
const LW_IMP_KEYS = ['baseDelayMs','jitterMs','dropEvery','seed','maxAttempts'];
const LW_THR_KEYS = ['maxErrorRate','minDeliveryShare','maxLatencyP50Ms',
  'maxLatencyP95Ms','maxLatencyP99Ms','maxRecoveryMs'];
const LW_LED_KEYS = ['phase','probeOk','probeTotal',
  'unauthenticatedAdmitted','cumulativeCostUsd'];
const LW_MET_KEYS = ['probeOk','probeTotal','attempts','simulatedDrops',
  'retries','errorRate','deliveryShare','latencyP50Ms','latencyP95Ms',
  'latencyP99Ms','recoveryMs','recoveryProbeFailures',
  'unauthenticatedAdmitted','replayRejected','actualCostUsd',
  'failureClasses','corruptedBytes','recoveryPeersOk',
  'recoveryPeersTotal','recoveryComplete'];
const intIn = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;

// Local-WAN sub-gate. Fail-closed; every claim beyond loopback blocks.
function validateLocalWan(m, c, err, res) {
  const L = LOCAL_WAN_LIMITS;
  for (const r of LOCAL_WAN_FORCED_RESTRICTIONS) res(r);
  if (!plain(c) || c.mode !== 'zero' || c.budgetCapUsd !== 0 ||
      c.actualCostUsd !== 0)
    err('local-wan must be exactly zero-cost (mode zero, cap 0, actual 0)');
  const cfg = m.config;
  if (!plain(cfg)) { err('config required'); return null; }
  for (const k of Reflect.ownKeys(cfg))
    if (!LW_CFG_KEYS.includes(k)) err(`unknown config field: ${String(k)}`);
  if (cfg.scope !== 'loopback-simulated-wan')
    err("config.scope must be exactly 'loopback-simulated-wan'");
  if (cfg.externalWanProven !== false)
    err('config.externalWanProven must be false: local run proves no external WAN');
  if (cfg.bindHost !== '127.0.0.1')
    err("config.bindHost must be '127.0.0.1' (loopback only)");
  if (!intIn(cfg.nodes, L.minNodes, L.maxNodes))
    err(`config.nodes must be an integer in [${L.minNodes}, ${L.maxNodes}]`);
  if (!intIn(cfg.probesPerLink, L.minProbesPerLink, L.maxProbesPerLink))
    err(`config.probesPerLink must be an integer in [${L.minProbesPerLink}, ${L.maxProbesPerLink}]`);
  const prov = m.provenance;
  if (!plain(prov) || prov.dirty !== false ||
      !/^[0-9a-f]{64}$/i.test(prov.inputsSha256 ?? '') ||
      prov.seeds?.impairment !== cfg.impairment?.seed ||
      !plain(prov.environment) ||
      ['node','platform','arch'].some((k) =>
        typeof prov.environment[k] !== 'string' || !prov.environment[k]))
    err('provenance required: dirty=false, inputsSha256, seeds, environment');
  const imp = cfg.impairment;
  if (!plain(imp)) err('config.impairment required');
  else {
    for (const k of Reflect.ownKeys(imp))
      if (!LW_IMP_KEYS.includes(k)) err(`unknown impairment field: ${String(k)}`);
    if (!num(imp.baseDelayMs) || imp.baseDelayMs < 0 || imp.baseDelayMs > 200)
      err('impairment.baseDelayMs must be in [0, 200]');
    if (!num(imp.jitterMs) || imp.jitterMs < 0 || imp.jitterMs > 200)
      err('impairment.jitterMs must be in [0, 200]');
    if (!(imp.dropEvery === 0 || intIn(imp.dropEvery, 3, 1000)))
      err('impairment.dropEvery must be 0 (none) or an integer >= 3');
    if (!Number.isInteger(imp.seed)) err('impairment.seed (integer) required');
    if (!intIn(imp.maxAttempts, 1, 5))
      err('impairment.maxAttempts must be an integer in [1, 5]');
    if (imp.baseDelayMs === 0 && imp.jitterMs === 0 && imp.dropEvery === 0)
      res('no impairment simulated: clean loopback only');
  }
  const t = cfg.thresholds;
  if (!plain(t)) err('config.thresholds required');
  else {
    for (const k of Reflect.ownKeys(t))
      if (!LW_THR_KEYS.includes(k)) err(`unknown threshold: ${String(k)}`);
    for (const k of LW_THR_KEYS) {
      if (!num(t[k])) { err(`thresholds.${k} required (number)`); continue; }
      if (k.startsWith('min') ? t[k] < L[k] : t[k] > L[k])
        err(`thresholds.${k} ${t[k]} loosens pre-fixed limit ${L[k]}`);
    }
  }
  // Ledger: exactly baseline + recovery rows, zero cost throughout.
  const led = m.ledger;
  if (!Array.isArray(led) || led.length !== 2 ||
      led[0]?.phase !== 'baseline' || led[1]?.phase !== 'recovery')
    err("ledger must be exactly [{phase:'baseline'},{phase:'recovery'}]");
  else for (const row of led) {
    if (!plain(row)) { err('ledger row must be an object'); continue; }
    for (const k of Reflect.ownKeys(row))
      if (!LW_LED_KEYS.includes(k)) err(`unknown ledger field: ${String(k)}`);
    if (!intIn(row.probeTotal, 1, 1_000_000) ||
        !intIn(row.probeOk, 0, row.probeTotal ?? -1))
      err(`ledger.${row.phase}: 0 <= probeOk <= probeTotal required`);
    if (row.unauthenticatedAdmitted !== 0)
      err(`ledger.${row.phase}: unauthenticatedAdmitted must be 0`);
    if (row.cumulativeCostUsd !== 0)
      err(`ledger.${row.phase}: cumulativeCostUsd must be 0`);
  }
  if (Array.isArray(led) && intIn(cfg.nodes, L.minNodes, L.maxNodes) &&
      intIn(cfg.probesPerLink, L.minProbesPerLink, L.maxProbesPerLink)) {
    const want = cfg.nodes * (cfg.nodes - 1) * cfg.probesPerLink;
    if (led[0]?.probeTotal !== want)
      err(`ledger.baseline.probeTotal ${led[0]?.probeTotal} != nodes*(nodes-1)*probesPerLink ${want}`);
    if (!(led[1]?.probeTotal >= cfg.nodes - 1))
      err('ledger.recovery.probeTotal must cover every peer of the restarted node');
  }
  const met = m.metrics;
  if (!plain(met)) { err('metrics required'); return null; }
  for (const k of Reflect.ownKeys(met))
    if (!LW_MET_KEYS.includes(k)) err(`unknown metrics field: ${String(k)}`);
  // Cross-consistency: aggregates are exactly the ledger sums.
  if (Array.isArray(led)) {
    const sum = (f) => led.reduce((a, r) => a + (num(r?.[f]) ? r[f] : NaN), 0);
    for (const k of ['probeOk','probeTotal','unauthenticatedAdmitted'])
      if (met[k] !== sum(k)) err(`metrics.${k} ${met[k]} != ledger sum ${sum(k)}`);
  }
  if (num(met.probeOk) && num(met.probeTotal) && met.probeTotal > 0) {
    const share = met.probeOk / met.probeTotal;
    if (!num(met.deliveryShare) || Math.abs(met.deliveryShare - share) > 1e-9)
      err('metrics.deliveryShare inconsistent with probeOk/probeTotal');
    if (!num(met.errorRate) || Math.abs(met.errorRate - (1 - share)) > 1e-9)
      err('metrics.errorRate inconsistent with probeOk/probeTotal');
  } else err('metrics.probeOk/probeTotal required');
  if (!intIn(met.attempts, 0, 10_000_000) ||
      !intIn(met.simulatedDrops, 0, met.attempts ?? -1) ||
      met.retries !== met.attempts - met.probeTotal)
    err('metrics attempts/simulatedDrops/retries inconsistent');
  if (met.actualCostUsd !== 0) err('metrics.actualCostUsd must be 0');
  if (met.unauthenticatedAdmitted !== L.maxUnauthenticatedAdmitted)
    err('metrics.unauthenticatedAdmitted must be 0');
  if (!intIn(met.recoveryProbeFailures, 1, 1000))
    err('recovery drill must observe >= 1 failed probe while node is down');
  if (!intIn(met.replayRejected, 1, 1000))
    err('replay drill must reject >= 1 replayed frame');
  const fc = met.failureClasses;
  const fcKeys = ['simulated-drop-exhausted','timeout','connect-error',
    'rejected','node-unavailable'];
  if (!plain(fc) || fcKeys.some((k) => !intIn(fc[k], 0, 1_000_000)) ||
      Object.keys(fc).length !== fcKeys.length ||
      fcKeys.reduce((a,k) => a + fc[k], 0) !== met.probeTotal - met.probeOk)
    err('metrics.failureClasses must classify every failed probe');
  if (met.corruptedBytes !== 0) err('metrics.corruptedBytes must be 0');
  if (met.recoveryPeersTotal !== cfg.nodes - 1 ||
      met.recoveryPeersOk !== met.recoveryPeersTotal ||
      met.recoveryComplete !== true ||
      led?.[1]?.probeOk !== led?.[1]?.probeTotal)
    err('recovery after victim restart must be complete for every peer');
  // Pre-fixed thresholds (config may only have tightened them).
  const thr = plain(t) ? t : {};
  const check = (name, ok) => { if (!ok) err(`metrics check failed: ${name}`); };
  check('errorRate', num(met.errorRate) &&
    met.errorRate <= Math.min(L.maxErrorRate, thr.maxErrorRate ?? Infinity));
  check('deliveryShare', num(met.deliveryShare) &&
    met.deliveryShare >= Math.max(L.minDeliveryShare, thr.minDeliveryShare ?? 0));
  for (const [k, lim] of [['latencyP50Ms','maxLatencyP50Ms'],
      ['latencyP95Ms','maxLatencyP95Ms'],['latencyP99Ms','maxLatencyP99Ms']])
    check(k, num(met[k]) && met[k] >= 0 &&
      met[k] <= Math.min(L[lim], thr[lim] ?? Infinity));
  if (num(met.latencyP50Ms) && num(met.latencyP95Ms) && num(met.latencyP99Ms) &&
      !(met.latencyP50Ms <= met.latencyP95Ms &&
        met.latencyP95Ms <= met.latencyP99Ms))
    err('latency percentiles must satisfy p50 <= p95 <= p99');
  check('recoveryMs', num(met.recoveryMs) && met.recoveryMs >= 0 &&
    met.recoveryMs <= Math.min(L.maxRecoveryMs, thr.maxRecoveryMs ?? Infinity));
  return { nodes: cfg.nodes ?? null, errorRate: met.errorRate ?? null,
    deliveryShare: met.deliveryShare ?? null,
    latencyP95Ms: met.latencyP95Ms ?? null,
    recoveryMs: met.recoveryMs ?? null, externalWanProven: false };
}



const NN_CFG_KEYS = ['scope','externalWanProven','nodes','mode','profiles'];
const NN_STAGE_KEYS = ['id','seconds','probesOk','probesTotal',
  'fragmentsRecovered','fragmentsTotal','corruptedBytes','partitionObserved'];
const NN_MET_KEYS = ['stages','corruptedBytes','fragmentsRecovered',
  'fragmentsTotal','actualCostUsd'];

// Netns/netem N1-N4 sub-gate. Same porteira, own pre-fixed limits:
// exactly zero cost, registered profiles only, ledger == metrics.stages
// (anti cherry-picking), artifact hashes recomputed from the sections
// they claim to bind, and pass-with-restrictions is the ceiling.
function validateNetnsNetem(m, c, err, res) {
  for (const r of NETNS_FORCED_RESTRICTIONS) res(r);
  if (!plain(c) || c.mode !== 'zero' || c.budgetCapUsd !== 0 ||
      c.actualCostUsd !== 0 || c.spendApprovedByOperator !== false)
    err('netns-netem must be exactly zero-cost (mode zero, cap 0, actual 0, no spend approval)');
  if (m.licenseSpdx !== null)
    err('licenseSpdx must be null: no license text applied by this evidence');
  const prov = m.provenance;
  if (!plain(prov) || prov.dirty !== false ||
      !/^[0-9a-f]{64}$/i.test(prov.inputsSha256 ?? '') ||
      !plain(prov.environment) ||
      ['node','platform','arch'].some((k) =>
        typeof prov.environment[k] !== 'string' || !prov.environment[k]))
    err('provenance required: dirty=false, inputsSha256, environment');
  const cfg = m.config;
  if (!plain(cfg)) { err('config required'); return null; }
  for (const k of Reflect.ownKeys(cfg))
    if (!NN_CFG_KEYS.includes(k)) err(`unknown config field: ${String(k)}`);
  if (cfg.scope !== 'netns-netem-single-host')
    err("config.scope must be exactly 'netns-netem-single-host'");
  if (cfg.externalWanProven !== false)
    err('config.externalWanProven must be false: namespaces prove no external WAN');
  if (cfg.nodes !== NETNS_GATE.nodes)
    err(`config.nodes must be ${NETNS_GATE.nodes}`);
  if (!['ci-scaled','full'].includes(cfg.mode))
    err("config.mode must be 'ci-scaled' or 'full'");
  const wantProfiles = NETNS_PROFILES.map(({ id, label, netem }) =>
    ({ id, label, netem }));
  if (stableStringify(cfg.profiles) !== stableStringify(wantProfiles))
    err('config.profiles must equal the pre-registered N1-N4 profiles');
  const led = m.ledger;
  if (!Array.isArray(led) || led.length !== NETNS_PROFILES.length)
    err('ledger must be exactly the N1-N4 stage rows');
  else led.forEach((row, i) => {
    const prof = NETNS_PROFILES[i];
    if (!plain(row)) { err(`ledger[${i}] must be an object`); return; }
    for (const k of Reflect.ownKeys(row))
      if (!NN_STAGE_KEYS.includes(k)) err(`unknown ledger field: ${String(k)}`);
    if (row.id !== prof.id) err(`ledger[${i}].id must be ${prof.id}`);
    const wantSeconds = cfg.mode === 'full' ? prof.fullSeconds : prof.ciSeconds;
    if (row.seconds !== wantSeconds)
      err(`ledger.${prof.id}.seconds ${row.seconds} != registered ${wantSeconds} for mode ${cfg.mode}`);
    if (!intIn(row.probesTotal, 1, 1_000_000) ||
        !intIn(row.probesOk, 0, row.probesTotal ?? -1))
      err(`ledger.${prof.id}: 0 <= probesOk <= probesTotal required`);
    if (!intIn(row.fragmentsTotal, 1, 1_000_000) ||
        row.fragmentsRecovered !== row.fragmentsTotal)
      err(`ledger.${prof.id}: fragment recovery must be 100%`);
    if (row.corruptedBytes !== 0)
      err(`ledger.${prof.id}: corruptedBytes must be 0`);
    if (prof.id === 'N4' && row.partitionObserved !== true)
      err('ledger.N4: partitionObserved must be true');
    if (prof.id !== 'N4' && row.partitionObserved !== undefined)
      err(`ledger.${prof.id}: partitionObserved is N4-only`);
  });
  const gate = judgeNetnsRun(Array.isArray(led) ? led : []);
  for (const e of gate.errors) err(`netns gate: ${e}`);
  const met = m.metrics;
  if (!plain(met)) { err('metrics required'); return null; }
  for (const k of Reflect.ownKeys(met))
    if (!NN_MET_KEYS.includes(k)) err(`unknown metrics field: ${String(k)}`);
  if (stableStringify(met.stages) !== stableStringify(led))
    err('metrics.stages must equal ledger exactly (anti cherry-picking)');
  if (Array.isArray(led)) {
    const sum = (f) => led.reduce((a, r) => a + (num(r?.[f]) ? r[f] : NaN), 0);
    for (const k of ['corruptedBytes','fragmentsRecovered','fragmentsTotal'])
      if (met[k] !== sum(k)) err(`metrics.${k} ${met[k]} != ledger sum ${sum(k)}`);
  }
  if (met.actualCostUsd !== 0) err('metrics.actualCostUsd must be 0');
  // Artifact hashes must recompute from the bound sections.
  if (Array.isArray(m.artifacts))
    for (const name of ['config','ledger','metrics']) {
      const a = m.artifacts.find((x) => x?.name === name);
      const want = netnsArtifactDigest(name, m[name]);
      if (a && (a.sha256 !== want.sha256 || a.bytes !== want.bytes))
        err(`artifact ${name}: sha256/bytes do not recompute from manifest section`);
    }
  const recoveryShare = met.fragmentsTotal > 0
    ? met.fragmentsRecovered / met.fragmentsTotal : null;
  return { nodes: cfg.nodes ?? null, mode: cfg.mode ?? null,
    stages: Array.isArray(led) ? led.map((r) => r?.id) : null,
    corruptedBytes: met.corruptedBytes ?? null,
    fragmentsRecovered: met.fragmentsRecovered ?? null,
    fragmentsTotal: met.fragmentsTotal ?? null,
    fragmentRecoveryShare: recoveryShare, externalWanProven: false };
}

export function validateEvidenceManifest(m, limits = EVIDENCE_MANIFEST_LIMITS) {
  const errors = [], restrictions = [];
  const err = (s) => errors.push(s), res = (s) => restrictions.push(s);
  const done = (summary = null) => ({
    verdict: errors.length ? 'blocked'
      : restrictions.length ? 'pass-with-restrictions' : 'pass',
    ok: errors.length === 0 && restrictions.length === 0,
    errors, restrictions, summary,
  });
  if (!plain(m)) { err('manifest missing/not an object'); return done(); }
  scanSecrets(m, 'manifest', err);
  for (const k of Reflect.ownKeys(m))
    if (!TOP_KEYS.includes(k)) err(`unknown field: ${String(k)}`);
  if (m.schema !== EVIDENCE_MANIFEST_SCHEMA)
    err(`schema must be exactly '${EVIDENCE_MANIFEST_SCHEMA}'`);
  const localWan = m.runKind === 'local-wan';
  const netnsNetem = m.runKind === 'netns-netem';
  if (m.runKind !== undefined && !localWan && !netnsNetem &&
      m.runKind !== 'external-canary-72h')
    err(`unknown runKind: ${String(m.runKind)}`);
  if (typeof m.runId !== 'string' || !m.runId.trim() || /[<>]/.test(m.runId))
    err('runId required (non-placeholder)');
  if (!/^[0-9a-f]{40}$/i.test(m.commitSha ?? ''))
    err('commitSha (40 hex) required: evidence must name the code it ran');
  if (typeof m.createdAt !== 'string' ||
      Number.isNaN(Date.parse(m.createdAt)) ||
      new Date(m.createdAt).toISOString() !== m.createdAt)
    err('createdAt must be canonical ISO-8601 UTC');

  // Cost: zero-cost is the approved default. Paid mode is blocked
  // unless the operator explicitly approved the spend, and even then
  // the US$60 hard ceiling applies. Approval is never inferred.
  const c = m.cost;
  if (!plain(c)) err('cost required');
  else {
    for (const k of Reflect.ownKeys(c))
      if (!COST_KEYS.includes(k)) err(`unknown cost field: ${String(k)}`);
    if (!['zero', 'paid'].includes(c.mode)) err("cost.mode must be 'zero' or 'paid'");
    if (!num(c.budgetCapUsd) || c.budgetCapUsd < 0 ||
        c.budgetCapUsd > limits.maxBudgetCapUsd)
      err(`cost.budgetCapUsd must be in [0, ${limits.maxBudgetCapUsd}]`);
    if (!num(c.actualCostUsd) || c.actualCostUsd < 0)
      err('cost.actualCostUsd >= 0 required');
    if (c.mode === 'zero' && c.actualCostUsd !== 0)
      err('cost.mode zero but actualCostUsd > 0 (undeclared spend)');
    if (c.mode === 'paid' && c.spendApprovedByOperator !== true)
      err('paid canary blocked: spendApprovedByOperator !== true');
    if (num(c.actualCostUsd) && num(c.budgetCapUsd) &&
        c.actualCostUsd > c.budgetCapUsd)
      err('actualCostUsd above budgetCapUsd');
  }

  // Sub-gates: config, ledger and metrics each fail closed on their own.
  let cap, led, met, localSummary = null, netnsSummary = null;
  if (netnsNetem) {
    cap = 0;
    netnsSummary = validateNetnsNetem(m, c, err, res);
  } else if (localWan) {
    cap = 0;
    localSummary = validateLocalWan(m, c, err, res);
  } else {
    const cfg = validateExternalCanaryConfig(m.config);
    if (!cfg.ok) cfg.errors.forEach((e) => err(`config: ${e}`));
    if (plain(m.config) && m.config.runId !== m.runId)
      err('runId mismatch manifest vs config');
    if (plain(c) && plain(m.config) && c.budgetCapUsd !== m.config.budgetCapUsd)
      err('budgetCapUsd mismatch manifest cost vs config');
    cap = plain(m.config) ? m.config.budgetCapUsd : undefined;
    led = validateCanaryEvidenceLedger(m.ledger, cap);
    if (!led.ok) led.errors.forEach((e) => err(`ledger: ${e}`));
    met = evaluateExternalCanary72h(m.metrics, cap);
    if (!met.pass)
      for (const [k, v] of Object.entries(met.checks))
        if (!v) err(`metrics check failed: ${k}`);

    // Cross-consistency: aggregates must be exactly the ledger's sums,
    // so a good aggregate cannot hide a bad hour (or vice versa).
    if (Array.isArray(m.ledger) && plain(m.metrics)) {
      const sum = (f) => m.ledger.reduce((s, r) => s + (num(r?.[f]) ? r[f] : NaN), 0);
      const pairs = [['controlOk', sum('controlOk')], ['controlTotal', sum('controlTotal')],
        ['probeOk', sum('probeOk')], ['probeTotal', sum('probeTotal')],
        ['unauthenticatedAdmitted', sum('unauthenticatedAdmitted')]];
      for (const [k, v] of pairs)
        if (m.metrics[k] !== v) err(`metrics.${k} ${m.metrics[k]} != ledger sum ${v}`);
      const finalCost = m.ledger.at(-1)?.cumulativeCostUsd;
      if (num(finalCost) && m.metrics.actualCostUsd !== finalCost)
        err(`metrics.actualCostUsd ${m.metrics.actualCostUsd} != ledger final cost ${finalCost}`);
      if (plain(c) && num(finalCost) && c.actualCostUsd !== finalCost)
        err(`cost.actualCostUsd ${c.actualCostUsd} != ledger final cost ${finalCost}`);
    }
  }

  // Artifacts: the three evidence pieces must be present and hashed;
  // duplicates or malformed hashes block (evidence must be pin-able).
  if (!Array.isArray(m.artifacts) || m.artifacts.length === 0)
    err('artifacts required');
  else {
    const names = m.artifacts.map((a) => a?.name);
    for (const req of limits.requiredArtifacts)
      if (!names.includes(req)) err(`artifact missing: ${req}`);
    if (new Set(names).size !== names.length) err('duplicate artifact name');
    for (const a of m.artifacts) {
      if (!plain(a) || typeof a.name !== 'string' || !a.name.trim())
        { err('artifact name required'); continue; }
      if (!/^[0-9a-f]{64}$/i.test(a.sha256 ?? ''))
        err(`artifact ${a.name}: sha256 (64 hex) required`);
      if (!Number.isInteger(a.bytes) || a.bytes <= 0)
        err(`artifact ${a.name}: bytes > 0 required`);
    }
  }

  // Declared restrictions stay attached to the verdict forever.
  if (m.restrictionsDeclared !== undefined) {
    if (!Array.isArray(m.restrictionsDeclared) ||
        m.restrictionsDeclared.some((s) => typeof s !== 'string' || !s.trim()))
      err('restrictionsDeclared must be an array of non-empty strings');
    else m.restrictionsDeclared.forEach((s) => res(`declared: ${s}`));
  }

  // Near-threshold margins: passing, but only just -> restriction.
  if (!errors.length && !localWan && !netnsNetem) {
    const avail = Math.min(met.measured.control ?? 1, met.measured.probe ?? 1,
      led.summary?.worstRolling6h ?? 1);
    if (avail < 0.99 + limits.nearAvailabilityMargin)
      res(`availability margin thin: worst ${avail} vs floor 0.99`);
    for (const [k, ceil] of [['latencyP50Ms', 250], ['latencyP95Ms', 750],
        ['latencyP99Ms', 1500]])
      if (met.measured[k] > ceil * limits.nearLatencyShare)
        res(`${k} ${met.measured[k]} above 90% of ceiling ${ceil}`);
    if (num(cap) && cap > 0 && plain(c) &&
        cap - c.actualCostUsd < cap * limits.lowCostHeadroomShare)
      res(`cost headroom below 10% of cap ${cap}`);
    if (c?.mode === 'paid')
      res('paid run: verdict covers this run only, not a standing spend approval');
  }
  if (netnsNetem) return done({ runId: m.runId ?? null,
    commitSha: m.commitSha ?? null, runKind: 'netns-netem',
    costMode: c?.mode ?? null, actualCostUsd: c?.actualCostUsd ?? null,
    budgetCapUsd: 0, licenseSpdx: m.licenseSpdx ?? null,
    ...(netnsSummary ?? { externalWanProven: false }) });
  if (localWan) return done({ runId: m.runId ?? null,
    commitSha: m.commitSha ?? null, runKind: 'local-wan',
    costMode: c?.mode ?? null, actualCostUsd: c?.actualCostUsd ?? null,
    budgetCapUsd: 0, ...(localSummary ?? { externalWanProven: false }) });
  return done({ runId: m.runId ?? null, commitSha: m.commitSha ?? null,
    costMode: c?.mode ?? null, actualCostUsd: c?.actualCostUsd ?? null,
    budgetCapUsd: cap ?? null, availability: led.summary?.availability ?? null,
    worstRolling6h: led.summary?.worstRolling6h ?? null });
}
