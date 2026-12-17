// External 72h canary: guarded chaos drills + gates (docs/canary-72h.md).
// Relay-first alpha. Default is dry-run: prints the plan, touches nothing.
// Real execution refuses unless an operator authorization file proves
// Lucas approved the exact hosts, budget cap and CA fingerprint, AND
// ZION_CANARY_EXECUTE=1 is set. No spend, no public bind, no key handling
// happens in this script: manifest issuance/revocation/kill stay with the
// operator key holder; this script probes health (loopback-tunnel URLs
// from the auth file) and evaluates recorded metrics fail-closed.
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const CANARY_EXTERNAL_THRESHOLDS = Object.freeze({
  minControlPlaneAvailability: 0.99,
  minHourlyProbeSuccess: 0.99,
  maxReconnectMs: 15_000, // strict: reconnect < 15s (Lucas criterion)
  maxRepairMs: 60_000, // unattended shutdown auto-repair budget H24/H48
  maxUnauthenticatedAdmitted: 0,
  minRelayDeliveryShare: 0.99, // relay-first: NAT delivery via relay
});

export const DRILLS = Object.freeze({
  'h24-revoke': Object.freeze({
    atHour: 24,
    summary: 'Revoke canary peer (manifest seq+1 + SIGHUP) AND shut down one non-relay bootstrap; service manager auto-repairs it (restart same identity, rejoin, relay re-register) with no operator intervention; revoked dials must fail, honest relay-first traffic unaffected.',
    operatorSteps: [
      'issue trust manifest seq+1 revoking the canary peer (operator key, offline)',
      'distribute manifest to all 3 hosts, SIGHUP each node (hot-apply)',
      'probe: revoked peer dial + relay register must be refused on every host',
      'probe: honest relay-first delivery still succeeds (record counts)',
      'shutdown one non-relay bootstrap (pre-authorized drill); auto-repair = service-manager restart, same identity/certs, rejoin + relay re-register, no manual fix',
      'receipt: hash-chained JSONL receipt appended automatically (shutdown t0, repair t1, probes); missing/broken receipt = gate fail',
    ],
  }),
  'h48-churn': Object.freeze({
    atHour: 48,
    summary: 'kill -9 the relay host node; NAT traffic must fail closed (no silent direct) while down, service manager auto-repairs (restart same identity, relay re-register); measure kill->authenticated relay-first delivery, receipt unattended.',
    operatorSteps: [
      'record t0, kill -9 the chosen node (operator, via SSH)',
      'probe: dial to dead node fails closed, survivors keep relay delivery',
      'restart node with same identity/certs, rejoin + relay re-register',
      'probe: authenticated relay-first delivery succeeds; record reconnectMs',
      'receipt: hash-chained JSONL receipt appended automatically (kill t0, relay-repair t1, fail-closed probes); no operator receipt handling',
    ],
  }),
  'h72-killswitch': Object.freeze({
    atHour: 72,
    summary: 'Kill-switch last: trusted=[operator], relay=[], all revoked; then destroy hosts.',
    operatorSteps: [
      'issue kill-switch manifest seq+1 (trusted=[operator], relay=[])',
      'SIGHUP all hosts; probe: dials/registrations refused everywhere',
      'collect per-host logs/metrics with run ID, destroy the 3 hosts',
    ],
  }),
});

// Fail-closed authorization check. Every field is a Lucas decision;
// absence of any one blocks execution (never defaults to spend/expose).
export function validateCanaryAuthorization(auth) {
  const errors = [];
  if (!auth || typeof auth !== 'object') return ['authorization missing'];
  if (auth.approvedBy !== 'Lucas') errors.push('approvedBy must be Lucas');
  if (!Array.isArray(auth.hosts) || auth.hosts.length !== 3)
    errors.push('exactly 3 hosts required');
  else {
    const providers = new Set(auth.hosts.map((h) => h?.provider));
    const regions = new Set(auth.hosts.map((h) => h?.region));
    if (providers.size !== 3) errors.push('3 distinct providers required');
    if (regions.size !== 3) errors.push('3 distinct regions required');
    if (auth.hosts.filter((h) => h?.role === 'bootstrap+relay').length !== 1)
      errors.push('exactly one bootstrap+relay host required');
    const names = new Set(auth.hosts.map((h) => h?.name));
    if (names.size !== 3 || [...names].some((n) => !n || /[<>]/.test(n)))
      errors.push('3 distinct non-placeholder host names required');
    const ports = new Set();
    for (const h of auth.hosts) {
      if (/[<>]/.test(h?.provider ?? '') || /[<>]/.test(h?.region ?? ''))
        errors.push('provider/region placeholders refused');
      let u = null; try { u = new URL(h?.healthUrl); } catch {}
      if (!u || u.protocol !== 'http:' || u.hostname !== '127.0.0.1' || !u.port)
        errors.push('healthUrl must be loopback tunnel (never public)');
      else ports.add(u.port);
    }
    if (ports.size !== 3) errors.push('3 distinct loopback health ports required');
  }
  if (!(Number.isFinite(auth.budgetCapUsd) && auth.budgetCapUsd > 0)) errors.push('budgetCapUsd > 0 required');
  if (!/^[0-9a-f]{64}$/i.test(auth.caFingerprintSha256 ?? ''))
    errors.push('caFingerprintSha256 (64 hex) required');
  if (typeof auth.runId !== 'string' || !auth.runId || /[<>]/.test(auth.runId)) errors.push('runId required');
  if (auth.deliveryPolicy !== 'relay-first')
    errors.push("deliveryPolicy must be 'relay-first'");
  return errors;
}

// Fail-closed gate evaluation over recorded external metrics.
export function evaluateCanaryGates(m, t = CANARY_EXTERNAL_THRESHOLDS) {
  const checks = {};
  const ratio = (ok, total) =>
    Number.isFinite(ok) && Number.isFinite(total) && total > 0 ? ok / total : null;
  const control = ratio(m?.controlOk, m?.controlTotal);
  const probe = ratio(m?.probeOk, m?.probeTotal);
  const relay = ratio(m?.relayDelivered, m?.relayAttempted);
  checks.controlPlane = control !== null && control >= t.minControlPlaneAvailability;
  checks.hourlyProbe = probe !== null && probe >= t.minHourlyProbeSuccess;
  checks.reconnect = Number.isFinite(m?.reconnectMs) && m.reconnectMs < t.maxReconnectMs;
  checks.unauthenticated = m?.unauthenticatedAdmitted === t.maxUnauthenticatedAdmitted;
  checks.relayFirstDelivery = relay !== null && relay >= t.minRelayDeliveryShare;
  checks.revocationDrill = m?.revocationEffective === true;
  checks.churnDrill = m?.churnRecovered === true;
  // Unattended evidence: both shutdown drills auto-repaired within the
  // repair budget and the hash-chained receipt log verifies intact.
  checks.h24ShutdownRepair = Number.isFinite(m?.h24RepairMs) &&
    m.h24RepairMs <= t.maxRepairMs;
  checks.h48ShutdownRepair = Number.isFinite(m?.h48RepairMs) &&
    m.h48RepairMs <= t.maxRepairMs;
  checks.receiptsChain = m?.receiptsChainValid === true &&
    Number.isInteger(m?.receiptsCount) && m.receiptsCount >= 3;
  return { pass: Object.values(checks).every(Boolean), checks,
    measured: { control, probe, relay, reconnectMs: m?.reconnectMs ?? null } };
}

// Hash-chained receipts, appended automatically on execute/probe so the
// 72h evidence needs no operator handling: each receipt binds runId,
// drill/event, timestamps and the previous receipt hash. Any gap,
// reorder or edit breaks verification (fail-closed gate above).
const canonical = (v) => Array.isArray(v)
  ? '[' + v.map(canonical).join(',') + ']'
  : v && typeof v === 'object'
    ? '{' + Object.keys(v).sort()
        .map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}'
    : JSON.stringify(v);
export function makeReceipt(prevHash, event) {
  const body = { prevHash: prevHash ?? '0'.repeat(64), ...event };
  const hash = createHash('sha256').update(canonical(body)).digest('hex');
  return { ...body, hash };
}
export function verifyReceiptChain(receipts) {
  if (!Array.isArray(receipts) || receipts.length === 0) return false;
  let prev = '0'.repeat(64);
  for (const r of receipts) {
    if (!r || r.prevHash !== prev || typeof r.hash !== 'string') return false;
    const { hash, ...body } = r;
    if (createHash('sha256').update(canonical(body)).digest('hex') !== hash)
      return false;
    prev = hash;
  }
  return true;
}
export function appendReceipt(path, event) {
  const prior = existsSync(path)
    ? readFileSync(path, 'utf8').trim().split('\n').filter(Boolean)
        .map((l) => JSON.parse(l)) : [];
  if (prior.length && !verifyReceiptChain(prior))
    throw new Error('receipt chain broken; refusing to append');
  const receipt = makeReceipt(prior.at(-1)?.hash, event);
  appendFileSync(path, JSON.stringify(receipt) + '\n');
  return receipt;
}

export function planDrill(name, auth) {
  const drill = DRILLS[name];
  if (!drill) throw new Error(`unknown drill: ${name}`);
  const errors = validateCanaryAuthorization(auth);
  return { drill: name, atHour: drill.atHour, summary: drill.summary,
    operatorSteps: drill.operatorSteps,
    executable: errors.length === 0, blockers: errors };
}

async function probeHealth(auth) {
  const results = [];
  for (const h of auth.hosts) {
    const t0 = Date.now();
    try {
      const r = await fetch(h.healthUrl, { signal: AbortSignal.timeout(5000) });
      results.push({ host: h.name ?? h.provider, status: r.status, ms: Date.now() - t0 });
    } catch (e) {
      results.push({ host: h.name ?? h.provider, error: String(e?.cause?.code ?? e), ms: Date.now() - t0 });
    }
  }
  return results;
}

async function main(argv) {
  const arg = (flag) => { const i = argv.indexOf(flag); return i >= 0 ? argv[i + 1] : null; };
  const authPath = arg('--auth');
  const auth = authPath ? JSON.parse(readFileSync(authPath, 'utf8')) : null;
  if (arg('--verify-receipts')) {
    const receipts = readFileSync(arg('--verify-receipts'), 'utf8')
      .trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const valid = verifyReceiptChain(receipts);
    console.log(JSON.stringify({ receiptsChainValid: valid,
      receiptsCount: receipts.length }, null, 2));
    process.exit(valid ? 0 : 1);
  }
  if (arg('--evaluate')) {
    const metrics = JSON.parse(readFileSync(arg('--evaluate'), 'utf8'));
    const verdict = evaluateCanaryGates(metrics);
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.pass ? 0 : 1);
  }
  const drillName = arg('--drill') ?? 'h24-revoke';
  const plan = planDrill(drillName, auth);
  if (!argv.includes('--execute')) {
    console.log(JSON.stringify({ mode: 'dry-run', ...plan }, null, 2));
    return;
  }
  if (!plan.executable || process.env.ZION_CANARY_EXECUTE !== '1' ||
      !arg('--receipts')) {
    console.error(JSON.stringify({ mode: 'refused', blockers: plan.blockers,
      envGate: process.env.ZION_CANARY_EXECUTE === '1',
      receiptsPathRequired: true }, null, 2));
    process.exit(2);
  }
  const health = await probeHealth(auth);
  const receipt = appendReceipt(arg('--receipts'), { runId: auth.runId,
    drill: drillName, at: new Date().toISOString(), health });
  console.log(JSON.stringify({ mode: 'execute', drill: drillName,
    runId: auth.runId, operatorSteps: plan.operatorSteps, health,
    receiptHash: receipt.hash }, null, 2));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await main(process.argv.slice(2));
