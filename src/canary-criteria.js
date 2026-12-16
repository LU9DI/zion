// Explicit pass criteria for the 72h canary gate (Gemini gate, local
// accelerated equivalent in docs/canary-72h.md). Pure and fail-closed:
// a missing or malformed metric is a failed criterion, never a pass.
// The same evaluator shape is what the external 72h canary must report
// against; only the thresholds change (operator-set, before launch).

export const CANARY_LOCAL_THRESHOLDS = Object.freeze({
  // Control plane = join + authenticated handshake + relay
  // registration + soak-epoch dials, non-chaos attempts only.
  minControlPlaneAvailability: 0.99,
  // Every accelerated epoch must dial, deliver direct, deliver relay.
  minSoakSuccessRate: 1,
  // Kill-to-authenticated-dial, local loopback budget.
  maxReconnectMs: 5_000,
  // Stranger/unauthenticated admissions across the whole run.
  maxUnauthenticatedAdmitted: 0,
  requireChurnRecoveryDuringSoak: true,
  requireRevocationDuringSoak: true,
});

const ratio = (ok, attempts) =>
  Number.isSafeInteger(ok) && Number.isSafeInteger(attempts) &&
    attempts > 0 && ok >= 0 && ok <= attempts
    ? ok / attempts : null;

export function evaluateCanaryCriteria(metrics = {},
  thresholds = CANARY_LOCAL_THRESHOLDS) {
  const t = { ...CANARY_LOCAL_THRESHOLDS, ...thresholds };
  const controlPlaneAvailability = ratio(
    metrics.controlPlaneOk, metrics.controlPlaneAttempts);
  const soakSuccessRate = ratio(
    metrics.soakEpochsOk, metrics.soakEpochs);
  const reconnects = Array.isArray(metrics.reconnectionsMs)
    ? metrics.reconnectionsMs : [];
  const maxReconnectMs = reconnects.length &&
    reconnects.every(v => Number.isFinite(v) && v >= 0)
    ? Math.max(...reconnects) : null;
  const checks = {
    controlPlaneAvailability: controlPlaneAvailability !== null &&
      controlPlaneAvailability >= t.minControlPlaneAvailability,
    soakSuccessRate: soakSuccessRate !== null &&
      soakSuccessRate >= t.minSoakSuccessRate,
    reconnectWithinBudget: maxReconnectMs !== null &&
      maxReconnectMs <= t.maxReconnectMs,
    zeroUnauthenticatedAdmitted:
      Number.isSafeInteger(metrics.unauthenticatedAdmitted) &&
      metrics.unauthenticatedAdmitted >= 0 &&
      metrics.unauthenticatedAdmitted <= t.maxUnauthenticatedAdmitted,
    churnRecoveredDuringSoak: !t.requireChurnRecoveryDuringSoak ||
      metrics.churnRecoveredDuringSoak === true,
    revocationEffectiveDuringSoak: !t.requireRevocationDuringSoak ||
      metrics.revocationEffectiveDuringSoak === true,
  };
  return Object.freeze({
    pass: Object.values(checks).every(Boolean),
    checks: Object.freeze(checks),
    thresholds: Object.freeze(t),
    measured: Object.freeze({
      controlPlaneAvailability, soakSuccessRate, maxReconnectMs,
      unauthenticatedAdmitted: metrics.unauthenticatedAdmitted ?? null,
    }),
  });
}
