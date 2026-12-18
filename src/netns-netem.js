// N1-N4 netns/netem validation (docs/netns-netem-canary.md).
// Pure gate/manifest logic; orchestration lives in
// scripts/netns-netem.mjs. Honesty boundary: 3 network namespaces on
// ONE host prove kernel netem behaviour (delay/loss/dup/reorder/
// partition) and fragment recovery under it. They do NOT prove
// distinct hosts, ISPs, NAT, jurisdictions or the external 72h
// canary, so the best verdict is pass-with-restrictions.
import { createHash } from 'node:crypto';

export const NETNS_PROFILES = Object.freeze([
  Object.freeze({ id: 'N1', label: 'clean-lan', netem: null,
    fullSeconds: 180, ciSeconds: 20 }),
  Object.freeze({ id: 'N2', label: 'wan-intercontinental',
    netem: 'delay 120ms 30ms loss 1%', fullSeconds: 600, ciSeconds: 40 }),
  Object.freeze({ id: 'N3', label: 'mobile-degraded',
    netem: 'delay 200ms 80ms loss 5% duplicate 1% reorder 2%',
    fullSeconds: 600, ciSeconds: 40 }),
  Object.freeze({ id: 'N4', label: 'churn-partition',
    netem: 'loss 100% on node 3, then restore N2 profile',
    fullSeconds: 45, ciSeconds: 15 }),
]);
export const NETNS_GATE = Object.freeze({
  corruptedBytes: 0, minRecoveryShare: 1, maxErrorRate: 0.01,
  nodes: 3, costUsd: 0,
});
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** Digest binding one manifest section (config/ledger/metrics). */
export function netnsArtifactDigest(name, value) {
  const body = stableStringify(value);
  return { name, sha256: sha256(body), bytes: Buffer.byteLength(body) };
}
export const stableStringify = (v) => Array.isArray(v)
  ? `[${v.map(stableStringify).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map((k) =>
        `${JSON.stringify(k)}:${stableStringify(v[k])}`).join(',')}}`
    : JSON.stringify(v);

/** Judge one N1-N4 run. Fail-closed: any missing stage blocks. */
export function judgeNetnsRun(stages) {
  const errors = [];
  if (!Array.isArray(stages)) return { verdict: 'blocked',
    errors: ['stages missing'] };
  for (const p of NETNS_PROFILES) {
    const s = stages.find((x) => x?.id === p.id);
    if (!s) { errors.push(`${p.id} missing`); continue; }
    if (s.corruptedBytes !== 0)
      errors.push(`${p.id} corruptedBytes=${s.corruptedBytes}`);
    if (!(s.fragmentsTotal > 0) ||
        s.fragmentsRecovered !== s.fragmentsTotal)
      errors.push(`${p.id} recovery ${s.fragmentsRecovered}/${s.fragmentsTotal}`);
    if (p.id !== 'N4' && s.probesTotal > 0 &&
        1 - s.probesOk / s.probesTotal > NETNS_GATE.maxErrorRate)
      errors.push(`${p.id} errorRate above ${NETNS_GATE.maxErrorRate}`);
  }
  const n4 = stages.find((x) => x?.id === 'N4');
  if (n4 && n4.partitionObserved !== true)
    errors.push('N4 partition not observed');
  return errors.length
    ? { verdict: 'blocked', errors }
    : { verdict: 'pass-with-restrictions', errors,
        restrictions: ['single host, 3 namespaces: no distinct ' +
          'host/ISP/NAT/jurisdiction proven',
          'external 72h canary not run'] };
}

export function buildNetnsManifest({ runId, commitSha, inputsSha256,
  dirty, stages, mode }) {
  if (!/^[0-9a-f]{40}$/i.test(commitSha ?? ''))
    throw new TypeError('commitSha (40 hex) required');
  if (dirty !== false || !/^[0-9a-f]{64}$/i.test(inputsSha256 ?? ''))
    throw new TypeError('provenance {dirty:false, inputsSha256} required');
  const gate = judgeNetnsRun(stages);
  const config = { scope: 'netns-netem-single-host', externalWanProven: false,
    nodes: NETNS_GATE.nodes, mode: mode === 'full' ? 'full' : 'ci-scaled',
    profiles: NETNS_PROFILES.map(({ id, label, netem }) =>
      ({ id, label, netem })) };
  const metrics = { stages,
    corruptedBytes: stages.reduce((a, s) => a + (s.corruptedBytes ?? 0), 0),
    fragmentsRecovered: stages.reduce((a, s) =>
      a + (s.fragmentsRecovered ?? 0), 0),
    fragmentsTotal: stages.reduce((a, s) => a + (s.fragmentsTotal ?? 0), 0),
    actualCostUsd: 0 };
  const ledger = stages;
  return { manifest: { schema: 'evidence_manifest/v1',
      runKind: 'netns-netem', runId, commitSha,
      createdAt: new Date().toISOString(),
      cost: { mode: 'zero', budgetCapUsd: 0, actualCostUsd: 0,
        spendApprovedByOperator: false },
      provenance: { dirty: false, inputsSha256: inputsSha256.toLowerCase(),
        environment: { node: process.version, platform: process.platform,
          arch: process.arch } },
      licenseSpdx: null,
      config, ledger, metrics,
      restrictionsDeclared: [
        'single host, 3 namespaces: no distinct host/ISP/NAT/jurisdiction proven',
        'external 72h canary not run; this evidence authorizes no spend, account, card or deploy',
        'licenseSpdx is null: no license text applied'],
      artifacts: [netnsArtifactDigest('config', config),
        netnsArtifactDigest('ledger', ledger),
        netnsArtifactDigest('metrics', metrics)] },
    gate };
}
