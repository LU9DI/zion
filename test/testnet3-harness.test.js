// Falsifiable testnet3 milestone: 3 public-profile processes + 2 NAT
// clients, live join/handshake/direct/relay measured, accelerated soak
// epochs, provider-correlation (rho) stress, stranger and
// post-revocation dials refused. Loopback only (docs/testnet3-harness.md).
import test from 'node:test';
import { skipWithoutPq } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { runTestnet3Harness, simulateProviderCorrelation, summarizeMs }
  from '../src/testnet3-harness.js';
import { validateProtocolOperation }
  from '../src/protocol-operation-validator.js';
import { testnet3Genesis } from '../src/testnet3-harness.js';

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); openssl = true; } catch {}

test('summarizeMs reports min/median/p95/max', () => {
  assert.deepEqual(summarizeMs([1, 2, 3, 4, 100]),
    { min: 1, median: 3, p95: 100, max: 100 });
  assert.equal(summarizeMs([]), null);
});

test('rho stress: correlated provider failure dominates independent', () => {
  const rows = simulateProviderCorrelation({ trials: 20_000 });
  assert.equal(rows.length, 4);
  // Deterministic: identical rerun.
  assert.deepEqual(simulateProviderCorrelation({ trials: 20_000 }), rows);
  assert.ok(rows[0].empiricalRho < 0.05);
  assert.ok(rows[3].empiricalRho > 0.5);
  assert.ok(rows[3].pAllProvidersDown > 10 * rows[0].pAllProvidersDown);
  assert.ok(rows[3].pNodeIsolatedBothSeedsDown >
    3 * rows[0].pNodeIsolatedBothSeedsDown);
  for (const r of rows) {
    assert.ok(Math.abs(r.empiricalDownProb - 0.1) < 0.01);
  }
});

test('official validator accepts relay frame shapes, refuses smuggled', () => {
  const genesis = testnet3Genesis();
  const rid = 'a'.repeat(32);
  assert.equal(validateProtocolOperation(
    { type: 'RELAY_KEY_QUERY', requestId: rid, toNodeId: 'b'.repeat(64) },
    { genesis }).ok, true);
  assert.equal(validateProtocolOperation(
    { type: 'RELAY_RESULT', requestId: rid, ok: false, reason: 'replay' },
    { genesis }).ok, true);
  assert.equal(validateProtocolOperation(
    { type: 'RELAY_KEY_QUERY', requestId: rid, toNodeId: 'b'.repeat(64),
      admin: true }, { genesis }).ok, false);
  assert.equal(validateProtocolOperation(
    { type: 'RELAY_SEND', requestId: rid, toNodeId: 'b'.repeat(64),
      envelope: { forged: true } }, { genesis }).ok, false);
});

test('testnet3: 3 public + 2 NAT processes pass every gate',
  { skip: !openssl || skipWithoutPq.skip, timeout: 90_000 }, async () => {
    const report = await runTestnet3Harness({
      handshakeRounds: 2, directMessages: 10, relayMessages: 10,
      payloadBytes: 256, soakEpochs: 3 });
    assert.equal(report.ok, true, JSON.stringify(report.gates));
    assert.equal(report.publicProfileValidated, 3);
    assert.deepEqual(report.bootstrapSubnetsPerNode, [2, 2, 2]);
    assert.equal(report.join.ok, 3);
    assert.equal(report.handshake.ok, 12);
    assert.equal(report.direct.received, 60);
    assert.equal(report.relay.encryptedReceived, 10);
    assert.equal(report.nat.joinOk, 2);
    assert.equal(report.nat.outboundDialOk, 4);
    assert.equal(report.nat.inboundDirectOk, 0);
    assert.equal(report.nat.relayEncryptedReceived, 10);
    assert.equal(report.soak72h.dialOk, 3);
    assert.equal(report.eclipse.minProvidersToEclipse, 2);
    assert.equal(report.stranger.admitted, 0);
    assert.equal(report.stranger.attempts, 3);
    assert.equal(report.revocation.postRevokeDialOk, 0);
    assert.equal(report.natFallback.decision.path, 'relay-fallback');
    assert.equal(report.natFallback.decision.holePunchAttempted, false);
    assert.equal(report.churn.deadDialOk, 0);
    assert.equal(report.churn.redialOk, 2);
    assert.equal(report.relayChurn.directDuringRelayLossOk, 2);
    assert.equal(report.relayChurn.reRegistrations, 2);
    assert.deepEqual(report.sybilEclipse.map(r => r.acceptedSybil),
      [4, 32, 200, 0]);
    assert.equal(report.killSwitch.hotApplied, true);
    assert.equal(report.killSwitch.livePostKillDialOk, 0);
    assert.equal(report.availability.availability, 1);
    assert.equal(report.availability.authUnaccounted, 0);
    // Canary gate: faults injected DURING the accelerated soak.
    assert.equal(report.gates.canary72h, true);
    assert.equal(report.canary72h.pass, true);
    assert.equal(report.canary72h.measured.unauthenticatedAdmitted, 0);
    assert.equal(report.canary72h.measured.controlPlaneAvailability, 1);
    assert.equal(report.soak72h.epochsOk, 3);
    assert.equal(report.soak72h.strangerProbes.admitted, 0);
    assert.ok(report.soak72h.strangerProbes.attempts >= 1);
    assert.equal(report.soak72h.churnDuringSoak.recovered, true);
    assert.equal(report.soak72h.churnDuringSoak.deadDialOk, 0);
    assert.equal(report.soak72h.revocationDuringSoak.effective, true);
    assert.equal(report.soak72h.revocationDuringSoak.postRevokeDialOk, 0);
    assert.ok(report.soak72h.directShare > report.soak72h.relayShare);
  });
