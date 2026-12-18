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
import { validateExternalCanaryConfig, evaluateExternalCanary72h }
  from './external-canary-72h.js';
import { validateCanaryEvidenceLedger } from './canary-evidence-ledger.js';

export const EVIDENCE_MANIFEST_SCHEMA = 'evidence_manifest/v1';
export const EVIDENCE_MANIFEST_LIMITS = Object.freeze({
  maxBudgetCapUsd: 60,
  requiredArtifacts: Object.freeze(['config', 'ledger', 'metrics']),
  // Margins inside these bands are restrictions, not clean passes.
  nearAvailabilityMargin: 0.005, // within 0.5pp of the 0.99 floor
  nearLatencyShare: 0.9,         // above 90% of a latency ceiling
  lowCostHeadroomShare: 0.1,     // headroom below 10% of cap
});
const TOP_KEYS = ['schema', 'runId', 'commitSha', 'createdAt', 'cost',
  'config', 'ledger', 'metrics', 'artifacts', 'restrictionsDeclared'];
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
  const cfg = validateExternalCanaryConfig(m.config);
  if (!cfg.ok) cfg.errors.forEach((e) => err(`config: ${e}`));
  if (plain(m.config) && m.config.runId !== m.runId)
    err('runId mismatch manifest vs config');
  if (plain(c) && plain(m.config) && c.budgetCapUsd !== m.config.budgetCapUsd)
    err('budgetCapUsd mismatch manifest cost vs config');
  const cap = plain(m.config) ? m.config.budgetCapUsd : undefined;
  const led = validateCanaryEvidenceLedger(m.ledger, cap);
  if (!led.ok) led.errors.forEach((e) => err(`ledger: ${e}`));
  const met = evaluateExternalCanary72h(m.metrics, cap);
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
  if (!errors.length) {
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
  return done({ runId: m.runId ?? null, commitSha: m.commitSha ?? null,
    costMode: c?.mode ?? null, actualCostUsd: c?.actualCostUsd ?? null,
    budgetCapUsd: cap ?? null, availability: led.summary?.availability ?? null,
    worstRolling6h: led.summary?.worstRolling6h ?? null });
}
