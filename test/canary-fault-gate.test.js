import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CANARY_FAULT_THRESHOLDS, evaluateCanaryFaultGate,
  runCanaryFaultExperiment,
} from '../src/canary-fault-gate.js';

// Gate pre-registered on issue #198 before the code: 72 emulated
// epochs x chat/control through epoch+codec pipeline -> reorder
// receiver, deterministic faults during the soak (reorder, exact
// duplicates, corrupt data cell, loss+retransmission, sender
// clock/invalid/over-cap). Local/emulated only: no hosts/cost/CA,
// and this does not replace the external 72h canary.
test('canary fault gate: 72-epoch emulated soak recovers fail-closed', () => {
  const r = runCanaryFaultExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r.metrics));
  assert.equal(r.perClass.chat.epochsOk, CANARY_FAULT_THRESHOLDS.epochs);
  assert.equal(r.perClass.control.epochsOk, CANARY_FAULT_THRESHOLDS.epochs);
  assert.equal(r.metrics.framesDeliveredExact, r.metrics.framesSent);
  assert.equal(r.metrics.unshapedEmissions, 0);
  assert.equal(r.metrics.partialOrDuplicateDeliveries, 0);
  assert.equal(r.metrics.rejectableFaultsRejected,
    r.metrics.rejectableFaultsInjected);
  assert.ok(r.metrics.rejectableFaultsInjected > 0);
  assert.equal(r.metrics.duplicatesDropped, r.metrics.duplicatesSent);
  assert.ok(r.metrics.duplicatesSent > 0);
  assert.ok(r.metrics.maxBufferedCells <=
    CANARY_FAULT_THRESHOLDS.maxBufferedCells);
  assert.equal(r.metrics.wireInvariantAcrossClasses, true);
  // Faults actually fired during the soak, not only around it.
  assert.ok(r.perClass.chat.lossFaults > 0);
  assert.ok(r.perClass.chat.corruptFaults > 0);
  assert.equal(r.sender.stateUnchanged, true);
  // Default off: no nackThrough wiring, no tail-loss fault, and the
  // original first-cell loss path is the one that fired.
  assert.equal(r.metrics.nackThroughRecovery, false);
  assert.equal(r.metrics.tailLossFaults, 0);
  assert.equal(r.metrics.nackThroughRounds, 0);
  assert.equal(r.metrics.retransmittedCells, 0);
});

// Opt-in wiring: same rig/replay, flag on. The loss fault becomes
// epoch tail loss (chat last 2 data cells, control its only data
// cell, every 8th epoch = 9/class) which plain nack() cannot see;
// recovery runs only through nackThrough(epochEndSeq) rounds into
// the retaining sender, byte-exact within the epoch. Forged and
// malformed epoch ends fail closed (counted as rejectable faults).
test('canary fault gate: nackThroughRecovery recovers tail loss byte-exact', () => {
  const r = runCanaryFaultExperiment({ nackThroughRecovery: true });
  assert.equal(r.gate.pass, true, JSON.stringify(r.metrics));
  assert.equal(r.gate.checks.tailLossRecovery, true);
  assert.equal(r.perClass.chat.epochsOk, CANARY_FAULT_THRESHOLDS.epochs);
  assert.equal(r.perClass.control.epochsOk, CANARY_FAULT_THRESHOLDS.epochs);
  assert.equal(r.metrics.framesDeliveredExact, r.metrics.framesSent);
  assert.equal(r.metrics.partialOrDuplicateDeliveries, 0);
  assert.equal(r.metrics.unshapedEmissions, 0);
  assert.equal(r.metrics.tailLossFaults, 18);
  assert.equal(r.metrics.tailLossRecoveredEpochs, 18);
  assert.equal(r.metrics.nackBlindTailLoss, 18); // nack() blind every time
  assert.equal(r.metrics.tailCellsWithheld, 27); // chat 2x9 + control 1x9
  assert.equal(r.metrics.retransmittedCells, 27);
  assert.equal(r.metrics.nackThroughRounds, 18); // one bounded round each
  assert.equal(r.metrics.tailLossViolations, 0);
  assert.equal(r.metrics.rejectableFaultsRejected,
    r.metrics.rejectableFaultsInjected);
  assert.equal(r.metrics.duplicatesDropped, r.metrics.duplicatesSent);
  assert.equal(r.metrics.wireInvariantAcrossClasses, true);
  // Deterministic replay: fixed seed reproduces the exact metrics.
  assert.deepEqual(
    runCanaryFaultExperiment({ nackThroughRecovery: true }).metrics,
    r.metrics);
  // Ambiguous flag values fail closed instead of guessing.
  assert.throws(
    () => runCanaryFaultExperiment({ nackThroughRecovery: 'yes' }),
    /boolean/);
});

test('canary fault gate evaluator: missing metric fails closed', () => {
  assert.equal(evaluateCanaryFaultGate({}).pass, false);
  assert.equal(evaluateCanaryFaultGate({
    epochs: 144, epochsOk: 144, framesSent: 10,
    framesDeliveredExact: 10, unshapedEmissions: 0,
    partialOrDuplicateDeliveries: 0, rejectableFaultsInjected: 1,
    rejectableFaultsRejected: 1, wireInvariantAcrossClasses: true,
    maxBufferedCells: 0, duplicatesSent: 0, duplicatesDropped: 0,
  }).pass, true);
  // One unshaped emission or one partial delivery fails the gate.
  const base = {
    epochs: 144, epochsOk: 144, framesSent: 10,
    framesDeliveredExact: 10, unshapedEmissions: 0,
    partialOrDuplicateDeliveries: 0, rejectableFaultsInjected: 1,
    rejectableFaultsRejected: 1, wireInvariantAcrossClasses: true,
    maxBufferedCells: 0, duplicatesSent: 0, duplicatesDropped: 0,
  };
  assert.equal(evaluateCanaryFaultGate(
    { ...base, unshapedEmissions: 1 }).pass, false);
  assert.equal(evaluateCanaryFaultGate(
    { ...base, partialOrDuplicateDeliveries: 1 }).pass, false);
  assert.equal(evaluateCanaryFaultGate(
    { ...base, epochs: 10, epochsOk: 10 }).pass, false);
  // Flagged run without tail-loss evidence fails closed; with exact
  // evidence it passes, and one unrecovered tail epoch fails it.
  assert.equal(evaluateCanaryFaultGate(
    { ...base, nackThroughRecovery: true }).pass, false);
  const tail = { ...base, nackThroughRecovery: true, tailLossFaults: 2,
    tailLossRecoveredEpochs: 2, nackBlindTailLoss: 2,
    nackThroughRounds: 2, tailCellsWithheld: 3, retransmittedCells: 3,
    tailLossViolations: 0 };
  assert.equal(evaluateCanaryFaultGate(tail).pass, true);
  assert.equal(evaluateCanaryFaultGate(
    { ...tail, tailLossRecoveredEpochs: 1 }).pass, false);
});
