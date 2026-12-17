import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DYNAMIC_PORT, DYNAMIC_PORT_GATE, acceptsPort, epochAt, portForEpoch,
  resolveEndpointPort, runDynamicPortExperiment,
} from '../src/dynamic-port-experiment.js';

const secret = Buffer.alloc(32, 0x5a);
const hour = 3600_000;

test('dynamic port gate: rotation, agreement, scanner cost', () => {
  const r = runDynamicPortExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r));
  assert.ok(r.distinctPorts >= DYNAMIC_PORT_GATE.minDistinctPorts);
  assert.equal(r.agreementRate, 1);
  assert.ok(r.wrongSecretMatchRate <= DYNAMIC_PORT_GATE.maxWrongSecretMatchRate);
  assert.ok(r.scannerHitRate <= DYNAMIC_PORT_GATE.maxScannerHitRate);
  assert.ok(r.scannerExpectedEpochsToHit >= 100);
});

test('disabled is exact fixed-port passthrough, rotation inputs ignored', () => {
  const r = resolveEndpointPort({ enabled: false, fixedPort: 8443 });
  assert.deepEqual({ ...r, acceptPorts: [...r.acceptPorts] },
    { port: 8443, acceptPorts: [8443], epoch: null, rotating: false });
  assert.throws(() => resolveEndpointPort({ enabled: false, fixedPort: 0 }),
    /Invalid fixed port/);
});

test('enabled resolves current epoch with previous-epoch grace only', () => {
  const nowMs = 100 * hour + 1234;
  const r = resolveEndpointPort({ enabled: true, secret, nowMs });
  assert.equal(r.epoch, 100);
  assert.equal(r.port, portForEpoch({ secret, epoch: 100 }));
  assert.ok(r.acceptPorts.length >= 1 && r.acceptPorts.length <= 2);
  assert.ok(r.acceptPorts.every(p =>
    p >= DYNAMIC_PORT.minPort && p <= DYNAMIC_PORT.maxPort));
  assert.equal(acceptsPort(r.port, { secret, nowMs }), true);
  // Stale (epoch 98) and future (epoch 101) ports are rejected unless
  // they collide with the accept set by chance.
  for (const epoch of [98, 101]) {
    const p = portForEpoch({ secret, epoch });
    if (!r.acceptPorts.includes(p)) {
      assert.equal(acceptsPort(p, { secret, nowMs }), false);
    }
  }
  assert.equal(acceptsPort(0, { secret, nowMs }), false);
  assert.equal(epochAt(nowMs), 100);
});

test('enabled is fail-closed: no fallback to fixed port on bad input', () => {
  const base = { enabled: true, fixedPort: 8443, nowMs: 100 * hour };
  assert.throws(() => resolveEndpointPort({ ...base }), /secret/);
  assert.throws(() => resolveEndpointPort({ ...base, secret: Buffer.alloc(16) }),
    /secret/);
  assert.throws(() => resolveEndpointPort({ ...base, secret: 'zz'.repeat(32) }),
    /secret/);
  assert.throws(() => resolveEndpointPort({ ...base, secret, epochSeconds: 10 }),
    /epoch clock/);
  assert.throws(() => resolveEndpointPort({ ...base, secret, minPort: 80 }),
    /range/);
  assert.throws(() => resolveEndpointPort(
    { ...base, secret, minPort: 50000, maxPort: 50100 }), /too small/);
  assert.throws(() => portForEpoch({ secret, epoch: -1 }), /Invalid epoch/);
  assert.throws(() => portForEpoch({ secret, epoch: 1.5 }), /Invalid epoch/);
});

test('hex secret and nodeId scoping are deterministic and distinct', () => {
  const hex = secret.toString('hex');
  assert.equal(portForEpoch({ secret: hex, epoch: 7 }),
    portForEpoch({ secret, epoch: 7 }));
  const a = Array.from({ length: 64 }, (_, epoch) =>
    portForEpoch({ secret, epoch, nodeId: 'relay-a' }));
  const b = Array.from({ length: 64 }, (_, epoch) =>
    portForEpoch({ secret, epoch, nodeId: 'relay-b' }));
  assert.notDeepEqual(a, b);
});
