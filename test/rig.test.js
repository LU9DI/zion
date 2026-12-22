// Rig slice (docs/rig-3-hosts.md): operator plan refuses ambiguous
// or eclipse-prone rigs, per-host config is closed and secret-free,
// loadRigNode validates profile+integrity from files without opening
// a public socket, health is loopback JSON, and the local bench
// measures join/latency/throughput/one-node failure.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createNodeIdentity, createDualNodeIdentity } from '../src/peer-security.js';
import { skipWithoutPq } from './helpers/pq-support.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createIntegrityManifestCore } from '../src/integrity-guard.js';
import { planRig } from '../src/rig-plan.js';
import { validateRigConfig, loadRigNode, createHealthServer,
  listenHealthServer }
  from '../src/rig-node.js';
import { runRigBench } from '../src/rig-bench.js';
import { ephemeralMaterial, testnet3Genesis, PUBLIC_HOSTS, NAMES }
  from '../src/testnet3-harness.js';

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' });
  openssl = true; } catch {}

const HOSTS = PUBLIC_HOSTS;
function rigInputs(hosts = HOSTS) {
  const operator = createNodeIdentity();
  const identities = hosts.map(() => createDualNodeIdentity());
  const nodes = identities.map((identity, i) => ({
    name: NAMES[i].replace('-relay', ''), host: hosts[i],
    port: 47471 + i,
    announcement: createPeerAnnouncement({ identity, host: hosts[i],
      port: 47471 + i, ttlMs: 3_600_000 }) }));
  return { operator, identities, nodes, genesis: testnet3Genesis() };
}

test('planRig: 3 distinct public hosts produce secret-free configs', skipWithoutPq, () => {
  const { operator, nodes, genesis } = rigInputs();
  const plan = planRig({ operatorIdentity: operator, genesis, nodes,
    releaseVersion: 'rig-test' });
  assert.equal(plan.length, 3);
  for (const node of plan) {
    assert.equal(node.config.pinnedOperatorNodeId, operator.nodeId);
    assert.equal(node.config.trustMinSequence, 1);
    assert.ok(!JSON.stringify(node).includes('PRIVATE KEY'));
  }
});

test('planRig refuses <3 nodes, shared subnet, private host, mismatch', skipWithoutPq, () => {
  const { operator, nodes, genesis } = rigInputs();
  const plan = ns => planRig({ operatorIdentity: operator, genesis,
    nodes: ns, releaseVersion: 'rig-test' });
  assert.throws(() => plan(nodes.slice(0, 2)), /at least 3/);
  const shared = rigInputs(['45.33.10.11', '45.33.10.12', '185.60.216.11']);
  assert.throws(() => planRig({ operatorIdentity: shared.operator,
    genesis, nodes: shared.nodes, releaseVersion: 'x' }),
    /duplicate subnet/);
  const priv = rigInputs(['127.0.0.1', '91.198.5.11', '185.60.216.11']);
  assert.throws(() => planRig({ operatorIdentity: priv.operator,
    genesis, nodes: priv.nodes, releaseVersion: 'x' }), /public IP/);
  const bad = nodes.map((n, i) => i ? n : { ...n, port: n.port + 1 });
  assert.throws(() => plan(bad), /does not match/);
  // Hostname (DNS rebinding surface) and special-purpose addresses,
  // including IPv4-mapped loopback in hex form, are not public hosts.
  for (const host of ['::ffff:7f00:1', '::ffff:127.0.0.1', '100::1',
    '2001:2::1', '2001:20::1', '64:ff9b::a9fe:a9fe', '5f00::1',
    '192.88.99.1', '169.254.1.1']) {
    const special = rigInputs([host, '91.198.5.11', '185.60.216.11']);
    assert.throws(() => planRig({ operatorIdentity: special.operator,
      genesis, nodes: special.nodes, releaseVersion: 'x' }),
      /public IP/, host);
  }
  const named = rigInputs();
  named.nodes[0] = { ...named.nodes[0], host: 'node-a.example.com' };
  assert.throws(() => planRig({ operatorIdentity: named.operator,
    genesis, nodes: named.nodes, releaseVersion: 'x' }), /public IP/);
  // Announcement expiring before the manifest TTL is refused: seeds
  // must not die inside a still-valid signed bootstrap manifest.
  const short = rigInputs();
  short.nodes[0] = { ...short.nodes[0], announcement:
    createPeerAnnouncement({ identity: short.identities[0],
      host: short.nodes[0].host, port: short.nodes[0].port,
      ttlMs: 60_000 }) };
  assert.throws(() => planRig({ operatorIdentity: short.operator,
    genesis, nodes: short.nodes, releaseVersion: 'x' }),
    /expires before the manifest/);
});

test('validateRigConfig: closed schema, no inline secrets, pins required', skipWithoutPq, () => {
  const { operator, nodes, genesis } = rigInputs();
  const [node] = planRig({ operatorIdentity: operator, genesis, nodes,
    releaseVersion: 'rig-test' });
  assert.throws(() => validateRigConfig(
    { ...node.config, identityKeyPem: 'x' }), /exactly these fields/);
  assert.throws(() => validateRigConfig(
    { ...node.config, healthPort: node.config.port }), /differ/);
  const { trustMinSequence, ...noPin } = node.config;
  assert.throws(() => validateRigConfig(noPin), /exactly these fields/);
});

test('loadRigNode from files validates profile; health serves loopback',
  { skip: !openssl || skipWithoutPq.skip }, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'zion-rig-test-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const { operator, identities, nodes, genesis } = rigInputs();
    const plan = planRig({ operatorIdentity: operator, genesis, nodes,
      releaseVersion: 'rig-test', requiredPaths: ['main.js'] });
    const tls = ephemeralMaterial(dir, identities.map(i => i.nodeId));
    const release = generateKeyPairSync('ed25519');
    const mainBytes = Buffer.from('rig release artifact');
    writeFileSync(join(dir, 'main.js'), mainBytes);
    const core = createIntegrityManifestCore('rig-test',
      [{ path: 'main.js',
        sha256: createHash('sha256').update(mainBytes).digest('hex') }]);
    const canonical = v => Array.isArray(v)
      ? `[${v.map(canonical).join(',')}]`
      : v && typeof v === 'object'
        ? `{${Object.keys(v).sort()
            .map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
        : JSON.stringify(v);
    const write = (name, value, mode) => writeFileSync(join(dir, name),
      typeof value === 'string' ? value : JSON.stringify(value),
      mode ? { mode } : undefined);
    write('identity.key', identities[0].privateKey.export(
      { type: 'pkcs8', format: 'pem' }).toString(), 0o600);
    write('identity-mldsa.key', identities[0].mlDsaPrivateKey.export(
      { type: 'pkcs8', format: 'pem' }).toString(), 0o600);
    write('identity-mlkem.key', identities[0].mlKemPrivateKey.export(
      { type: 'pkcs8', format: 'pem' }).toString(), 0o600);
    write('tls.key', tls[0].key, 0o600);
    write('tls.crt', tls[0].cert);
    write('ca.crt', tls[0].ca);
    write('genesis.json', genesis);
    write('trust-manifest.json', plan[0].trustManifest);
    write('bootstrap-manifest.json', plan[0].bootstrapManifest);
    write('integrity-manifest.json', { ...core,
      signature: sign(null, Buffer.from(canonical(core)),
        release.privateKey).toString('base64') });
    write('integrity.pub', release.publicKey.export(
      { type: 'spki', format: 'pem' }).toString());

    const rig = loadRigNode(plan[0].config, { baseDir: dir, root: dir });
    assert.equal(rig.identity.nodeId, identities[0].nodeId);
    assert.equal(rig.profile.bootstrapSubnetCount, 2);
    assert.equal((await rig.guard.verify()).ok, true);
    const snap = rig.snapshot();
    assert.equal(snap.joinOk, null);
    assert.ok(!JSON.stringify(snap).includes('PRIVATE KEY'));

    const health = createHealthServer({ snapshot: rig.snapshot });
    const bound = await listenHealthServer(health, 0);
    assert.equal(bound.address, '127.0.0.1'); // loopback bind, proven
    t.after(() => health.close());
    const base = `http://127.0.0.1:${health.address().port}`;
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
    const metrics = await (await fetch(`${base}/metrics`)).json();
    assert.equal(metrics.name, 'node-a');
    assert.equal(metrics.trustSequence, 1);
    assert.equal((await fetch(`${base}/nope`)).status, 404);

    if (process.platform !== 'win32') {
      chmodSync(join(dir, 'identity.key'), 0o644);
      assert.throws(() => loadRigNode(plan[0].config,
        { baseDir: dir, root: dir }), /owner-only/);
    }
  });

test('rig bench: join, latency, throughput, one-node failure gates',
  { skip: !openssl || skipWithoutPq.skip, timeout: 90_000 }, async () => {
    const report = await runRigBench({ handshakeRounds: 2,
      directMessages: 10, throughputMessages: 50,
      throughputPayloadBytes: 16_384 });
    assert.equal(report.ok, true, JSON.stringify(report.gates));
    assert.equal(report.join.ok, 3);
    assert.ok(report.join.ms.median > 0);
    assert.equal(report.direct.received, report.direct.sent);
    assert.ok(report.throughput.payloadMiBPerSecond > 0);
    assert.equal(report.oneNodeFailure.deadDialOk, 0);
    assert.equal(report.oneNodeFailure.survivorDirectReceived, 10);
  });
