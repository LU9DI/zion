// Rig security review (GPT #197 acceptance condition): pre-handshake
// subnet cap and rig-node trust-manifest hot-apply / kill-switch.
// Local/loopback evidence only; no external host, CA or deploy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createConnection } from 'node:net';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PeerTransport } from '../src/peer-transport.js';
import { createNodeIdentity, createDualNodeIdentity } from '../src/peer-security.js';
import { skipWithoutPq } from './helpers/pq-support.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createTrustManifest } from '../src/trust-manifest.js';
import { calculateNetworkId } from '../src/protocol-genesis.js';
import { createIntegrityManifestCore } from '../src/integrity-guard.js';
import { planRig } from '../src/rig-plan.js';
import { loadRigNode } from '../src/rig-node.js';
import { ephemeralMaterial, testnet3Genesis, PUBLIC_HOSTS, NAMES }
  from '../src/testnet3-harness.js';

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' });
  openssl = true; } catch {}
const sleep = ms => new Promise(r => setTimeout(r, ms));

test('pre-handshake: one subnet cannot fill maxConnections with ' +
  'stalled unauthenticated sockets', async t => {
  const transport = new PeerTransport({ identity: createNodeIdentity(),
    host: '127.0.0.1', port: 0, maxConnections: 64,
    maxUnauthenticatedPerSubnet: 2 });
  const { port } = await transport.listen();
  t.after(() => transport.close());
  const sockets = Array.from({ length: 6 }, () =>
    createConnection({ host: '127.0.0.1', port }));
  t.after(() => sockets.forEach(s => s.destroy()));
  await sleep(300);
  // Only the per-subnet pre-auth budget is retained; the rest were
  // destroyed before any frame/signature work, so an honest peer from
  // another subnet still has connection capacity.
  assert.equal(transport.connections.size, 2);
  assert.equal(sockets.filter(s => !s.destroyed).length, 2);
  assert.throws(() => new PeerTransport({
    identity: createNodeIdentity(), maxUnauthenticatedPerSubnet: 0 }),
  /maxUnauthenticatedPerSubnet/);
});

function rigFixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'zion-rigsec-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const operator = createNodeIdentity();
  const identities = PUBLIC_HOSTS.map(() => createDualNodeIdentity());
  const nodes = identities.map((identity, i) => ({
    name: NAMES[i].replace('-relay', ''), host: PUBLIC_HOSTS[i],
    port: 47471 + i,
    announcement: createPeerAnnouncement({ identity,
      host: PUBLIC_HOSTS[i], port: 47471 + i, ttlMs: 3_600_000 }) }));
  const genesis = testnet3Genesis();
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
  const networkId = calculateNetworkId(genesis).slice('zion:'.length);
  const manifest = overrides => createTrustManifest({
    operatorIdentity: operator, networkId, sequence: 2,
    trustedPeerIds: identities.slice(1).map(i => i.nodeId),
    relayNodeIds: identities.slice(1).map(i => i.nodeId),
    ...overrides });
  return { rig, operator, identities, manifest };
}

test('rig-node hot-apply: renewal, replay refusal, kill-switch ' +
  'without restart', { skip: !openssl || skipWithoutPq.skip }, async t => {
  const { rig, operator, identities, manifest } = rigFixture(t);
  t.after(() => rig.close());
  const others = identities.slice(1).map(i => i.nodeId);
  assert.equal(rig.trustState().sequence, 1);
  assert.equal(rig.node.book.admits(others[0]), true);

  // Renewal (sequence 2) extends expiry and keeps peers admitted.
  const renewed = rig.applyTrustManifest(manifest({ ttlMs: 3_600_000 }));
  assert.equal(renewed.ok, true, JSON.stringify(renewed));
  assert.equal(rig.snapshot().trustSequence, 2);
  assert.ok(rig.snapshot().trustExpiresAt > Date.now());
  assert.equal(rig.node.book.admits(others[0]), true);

  // Replay of the same sequence and rollback are refused whole.
  assert.equal(rig.applyTrustManifest(manifest({})).ok, false);
  assert.equal(rig.applyTrustManifest(
    manifest({ sequence: 1 })).ok, false);
  assert.equal(rig.trustState().sequence, 2);

  // Kill-switch: trusted=[operator], relay=[], every peer revoked.
  // Sessions/book/relay registration fence immediately, no restart.
  const kill = rig.applyTrustManifest(manifest({ sequence: 3,
    trustedPeerIds: [operator.nodeId], relayNodeIds: [],
    revokedNodeIds: others }));
  assert.equal(kill.ok, true, JSON.stringify(kill));
  assert.deepEqual([...rig.node.transport.trustedPeerIds],
    [operator.nodeId]);
  assert.equal(rig.node.book.admits(others[0]), false);
  assert.equal(rig.node.book.isRevoked(others[1]), true);
  assert.deepEqual(rig.trustState().relayNodeIds, []);
  assert.equal(rig.snapshot().trustSequence, 3);
});
