// Zero-cost external canary accounting + blocking gates (pure, no I/O).
// Honesty rule: accumulated hours across windows are NEVER reported as
// continuous hours. Both numbers are always emitted side by side.

export const ZERO_COST_TOPOLOGY = Object.freeze([
  { node: 1, host: 'lucas-pc', network: 'residential-fiber-wifi', costBrl: 0 },
  { node: 2, host: 'phone-4g-5g', network: 'mobile-carrier-distinct-asn', costBrl: 0 },
  {
    node: 3,
    host: 'render-free-existing-workspace-hub',
    network: 'render-distinct-asn-wss-hub',
    costBrl: 0,
    newAccountCreated: false,
    cardUsed: false,
  },
]);

export const CANARY_TRAFFIC_CAP_BYTES = 500_000_000; // << Render free 5 GB; hard R$0 guard

export function summarizeSessions(sessions = []) {
  const clean = sessions
    .map((s) => ({ startMs: Number(s.startMs), endMs: Number(s.endMs) }))
    .filter((s) => Number.isFinite(s.startMs) && Number.isFinite(s.endMs) && s.endMs > s.startMs)
    .sort((a, b) => a.startMs - b.startMs);
  let accumulatedMs = 0;
  let longestContinuousMs = 0;
  let gaps = 0;
  let prevEnd = null;
  for (const s of clean) {
    const dur = s.endMs - s.startMs;
    accumulatedMs += dur;
    longestContinuousMs = Math.max(longestContinuousMs, dur);
    if (prevEnd !== null && s.startMs > prevEnd) gaps += 1;
    prevEnd = Math.max(prevEnd ?? s.endMs, s.endMs);
  }
  const h = (ms) => Math.round((ms / 3600000) * 10000) / 10000;
  return {
    sessions: clean.length,
    gaps,
    accumulatedHours: h(accumulatedMs),
    longestContinuousHours: h(longestContinuousMs),
    accumulated72h: accumulatedMs >= 72 * 3600000,
    continuous72h: longestContinuousMs >= 72 * 3600000,
    // Explicit label so a report can never inflate windows into continuity.
    claim: longestContinuousMs >= 72 * 3600000
      ? '72h-continuous'
      : accumulatedMs >= 72 * 3600000
        ? '72h-accumulated-in-windows-not-continuous'
        : 'below-72h',
  };
}

export function evaluateZeroCostCanary(m = {}) {
  const hours = summarizeSessions(m.sessions ?? []);
  const checks = {
    zeroCost: m.costBrl === 0 && m.cardUsed === false && m.cloudAccountCreated === false,
    // Cloud-only topology declares 2 ASNs (Actions + Render) in its design
    // doc and caps verdict at pass-with-restrictions; PC/phone topology
    // declares 3. Gate checks the declared count is met, never silently
    // upgrades a 2-ASN window to a 3-network claim.
    distinctNetworks: Number(m.distinctAsns) >= 2
      && Number(m.distinctAsns) >= Number(m.expectedDistinctAsns ?? 3),
    corruptedBytesZero: m.corruptedBytes === 0,
    fragmentRecovery100: m.fragmentsSent > 0 && m.fragmentsRecovered === m.fragmentsSent,
    recoveryAfterDropOrIpChange:
      m.dropOrIpChangeDrills > 0 && m.dropOrIpChangeRecovered === m.dropOrIpChangeDrills,
    unauthenticatedAdmittedZero: m.unauthenticatedAdmitted === 0,
    trafficWithinHardCap:
      Number.isFinite(m.trafficBytes) && m.trafficBytes >= 0
      && m.trafficBytes <= CANARY_TRAFFIC_CAP_BYTES
      && Number(m.trafficCapBytes) > 0 && Number(m.trafficCapBytes) <= CANARY_TRAFFIC_CAP_BYTES,
    renderExistingWorkspaceNoNewAccount:
      m.renderExistingWorkspace === true && m.newAccountCreated === false && m.cardUsed === false,
    hubSpokeDeclared: m.hubSpokeDeclared === true,
    hoursRecordedHonestly:
      typeof m.claim === 'string' && m.claim === hours.claim,
  };
  const failed = Object.entries(checks).filter(([, ok]) => !ok).map(([k]) => k);
  return {
    pass: failed.length === 0,
    // Even a full pass is restricted: Actions windows / phone NAT /
    // residential uptime are declared restrictions, never a public claim.
    verdict: failed.length === 0 ? 'pass-with-restrictions' : 'fail',
    checks,
    failed,
    hours,
    restrictions: [
      'node3-render-free-existing-workspace-hub-and-spoke-not-direct-mesh',
      'render-free-sleeps-15min-idle-node1-keepalive-7min-shared-750h-5gb-no-disk',
      'render-restart-spindown-recorded-as-gap-recovery-required-100',
      'accumulated-hours-are-not-continuous-hours',
      'phone-carrier-nat-and-battery',
      'residential-pc-uptime',
      'license-spdx-null',
    ],
  };
}

export function buildZeroCostManifest({ runId, commitSha, metrics, sessions }) {
  const evaluation = evaluateZeroCostCanary({ ...metrics, sessions });
  return {
    schema: 'evidence_manifest/v1',
    runKind: 'external-canary-zero-cost',
    runId: String(runId ?? ''),
    commitSha: String(commitSha ?? ''),
    dirty: false,
    licenseSpdx: null,
    costBrl: 0,
    topology: ZERO_COST_TOPOLOGY,
    metrics,
    hours: evaluation.hours,
    evaluation,
    verdict: evaluation.verdict,
  };
}
