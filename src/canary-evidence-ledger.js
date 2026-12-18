// Canary 72h evidence ledger: integrity gate over hourly records,
// evaluated BEFORE aggregate metrics (src/external-canary-72h.js).
// Pre-fixed thresholds: exactly 72 hourly records (hours 0..71, unique,
// in order, no gaps), cumulative cost non-decreasing and never above
// the run cap (cap itself <= US$60), rolling-6h availability >= 0.99
// (the kill trigger), zero unauthenticated admissions in any hour.
// Fail-closed, never throws, spends/contracts nothing.
export const LEDGER_LIMITS = Object.freeze({
  hours: 72, maxBudgetCapUsd: 60, rollingWindowHours: 6,
  minRollingAvailability: 0.99, maxUnauthenticatedAdmitted: 0,
});
const num = (v) => Number.isFinite(v);
export function validateCanaryEvidenceLedger(records, budgetCapUsd, limits = LEDGER_LIMITS) {
  const errors = []; const err = (m) => errors.push(m);
  if (!num(budgetCapUsd) || budgetCapUsd <= 0 || budgetCapUsd > limits.maxBudgetCapUsd)
    err(`budgetCapUsd must be in (0, ${limits.maxBudgetCapUsd}]`);
  if (!Array.isArray(records) || records.length !== limits.hours) {
    err(`exactly ${limits.hours} hourly records required`);
    return { ok: false, errors, summary: null };
  }
  let prevCost = 0, totOk = 0, totAll = 0;
  const hourly = [];
  records.forEach((r, i) => {
    if (!r || typeof r !== 'object') { err(`hour ${i}: record missing`); return; }
    if (r.hour !== i) err(`hour ${i}: expected hour=${i}, got ${r.hour} (gap/reorder/duplicate)`);
    for (const k of ['controlOk','controlTotal','probeOk','probeTotal','cumulativeCostUsd','unauthenticatedAdmitted'])
      if (!num(r[k]) || r[k] < 0) err(`hour ${i}: ${k} >= 0 required`);
    if (num(r.controlOk) && num(r.controlTotal) && r.controlOk > r.controlTotal) err(`hour ${i}: controlOk > controlTotal`);
    if (num(r.probeOk) && num(r.probeTotal) && r.probeOk > r.probeTotal) err(`hour ${i}: probeOk > probeTotal`);
    if (r.controlTotal === 0 || r.probeTotal === 0) err(`hour ${i}: zero attempts (missing evidence)`);
    if (num(r.cumulativeCostUsd)) {
      if (r.cumulativeCostUsd < prevCost) err(`hour ${i}: cumulative cost decreased`);
      if (num(budgetCapUsd) && r.cumulativeCostUsd > budgetCapUsd) err(`hour ${i}: cumulative cost above cap`);
      prevCost = Math.max(prevCost, r.cumulativeCostUsd);
    }
    if (num(r.unauthenticatedAdmitted) && r.unauthenticatedAdmitted > limits.maxUnauthenticatedAdmitted)
      err(`hour ${i}: unauthenticated admitted (kill trigger)`);
    const ok = (r.controlOk||0) + (r.probeOk||0), all = (r.controlTotal||0) + (r.probeTotal||0);
    hourly.push({ ok, all }); totOk += ok; totAll += all;
  });
  let worstRolling = null;
  for (let s = 0; s + limits.rollingWindowHours <= limits.hours; s++) {
    const w = hourly.slice(s, s + limits.rollingWindowHours);
    const ok = w.reduce((a,x)=>a+x.ok,0), all = w.reduce((a,x)=>a+x.all,0);
    if (all > 0) { const a = ok/all; worstRolling = worstRolling === null ? a : Math.min(worstRolling, a); }
  }
  if (worstRolling === null || worstRolling < limits.minRollingAvailability)
    err(`rolling ${limits.rollingWindowHours}h availability ${worstRolling} below ${limits.minRollingAvailability} (kill trigger)`);
  return { ok: errors.length === 0, errors, summary: {
    hours: records.length, availability: totAll ? totOk/totAll : null,
    worstRolling6h: worstRolling, finalCostUsd: prevCost, budgetCapUsd } };
}
