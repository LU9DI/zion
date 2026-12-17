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
});
