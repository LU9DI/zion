import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PeerTransport } from '../src/peer-transport.js';
import { createNodeIdentity } from '../src/peer-security.js';
import { assessTlsMaterial, inspectCertificate } from '../src/tls-identity.js';

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); openssl = true; } catch {}

const waitFor = async (fn, ms = 5000) => {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error('waitFor timeout');
    await new Promise(r => setTimeout(r, 10));
  }
};

/** CA + one leaf per {name, nodeId|null, days}; leaf SAN binds nodeId. */
function material(dir, leaves) {
  const run = args => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key',
    '-out', 'ca.crt', '-subj', '/CN=Zion Binding Test CA', '-days', '30',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  const out = {};
  for (const { name, nodeId, days = 30 } of leaves) {
    run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`,
      '-out', `${name}.csr`, '-subj', `/CN=${name}`]);
    const san = ['DNS:localhost', 'IP:127.0.0.1',
      ...(nodeId ? [`URI:zion:node:${nodeId}`] : [])].join(',');
    writeFileSync(join(dir, `${name}.ext`),
      `basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=${san}\n`);
    run(['x509', '-req', '-in', `${name}.csr`, '-CA', 'ca.crt', '-CAkey', 'ca.key',
      '-CAcreateserial', '-out', `${name}.crt`, '-days', String(days),
      '-sha256', '-extfile', `${name}.ext`]);
    const read = f => readFileSync(join(dir, f));
    out[name] = { key: read(`${name}.key`), cert: read(`${name}.crt`), ca: read('ca.crt') };
  }
  return out;
}

test('lifecycle: valid, rotate-soon, expired, key mismatch, binding mismatch', { skip: !openssl }, t => {
  const dir = mkdtempSync(join(tmpdir(), 'zion-tls-life-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const id = createNodeIdentity();
  const m = material(dir, [{ name: 'bound', nodeId: id.nodeId, days: 2 },
    { name: 'other', nodeId: 'a'.repeat(64), days: 30 }]);
  const now = Date.now();
  assert.equal(inspectCertificate(m.bound.cert, { now }).status, 'rotate-soon'); // 2d < 7d window
  assert.equal(inspectCertificate(m.bound.cert, { now, rotateWithinMs: 0 }).status, 'valid');
  assert.equal(inspectCertificate(m.bound.cert, { now: now + 3 * 86400e3 }).status, 'expired');
  assert.equal(inspectCertificate('not a cert', { now }).status, 'unparseable');
  assert.equal(assessTlsMaterial(m.bound, { expectedNodeId: id.nodeId, now }).action, 'rotate-soon');
  const wrong = assessTlsMaterial(m.bound, { expectedNodeId: 'b'.repeat(64), now });
  assert.equal(wrong.action, 'rotate-now');
  assert.ok(wrong.problems.includes('node-binding-mismatch'));
  const swapped = assessTlsMaterial({ ...m.bound, key: m.other.key },
    { expectedNodeId: id.nodeId, now });
  assert.equal(swapped.keyMatches, false);
  assert.ok(swapped.problems.includes('key-mismatch'));
});

test('transport refuses to start with expired or unbound own material when binding is required', { skip: !openssl }, t => {
  const dir = mkdtempSync(join(tmpdir(), 'zion-tls-own-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const id = createNodeIdentity();
  const m = material(dir, [{ name: 'unbound', nodeId: null },
    { name: 'bound', nodeId: id.nodeId }]);
  assert.throws(() => new PeerTransport({ identity: id, tlsOptions: m.unbound,
    requireTlsIdentityBinding: true }), /node-binding-mismatch/);
  assert.throws(() => new PeerTransport({ identity: id,
    requireTlsIdentityBinding: true }), /requires mutual TLS/);
  assert.doesNotThrow(() => new PeerTransport({ identity: id, tlsOptions: m.bound,
    requireTlsIdentityBinding: true }));
});

test('mTLS E2E: bound certificate speaks for its nodeId; CA-valid certificate bound to another nodeId is fenced', { skip: !openssl }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'zion-tls-e2e-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const serverId = createNodeIdentity();
  const clientId = createNodeIdentity();
  const impostorId = createNodeIdentity();
  const m = material(dir, [
    { name: 'server', nodeId: serverId.nodeId },
    { name: 'client', nodeId: clientId.nodeId },
    // Valid CA leaf, but bound to impostorId while frames sign as clientId.
    { name: 'impostor', nodeId: impostorId.nodeId },
  ]);
  const received = [];
  const server = new PeerTransport({ identity: serverId, host: '127.0.0.1',
    tlsOptions: m.server, requireTlsIdentityBinding: true,
    onMessage: async msg => { received.push(msg); } });
  const address = await server.listen();
  t.after(() => server.close());

  const client = new PeerTransport({ identity: clientId, tlsOptions: m.client,
    requireTlsIdentityBinding: true });
  const socket = await client.connect('127.0.0.1', address.port);
  client.send(socket, { type: 'PING', nonce: 'bound-ok' });
  await waitFor(() => received.length === 1);
  assert.equal(received[0].nodeId, clientId.nodeId);
  socket.destroy(); await client.close();

  const impostor = new PeerTransport({ identity: clientId, tlsOptions: m.impostor });
  const bad = await impostor.connect('127.0.0.1', address.port);
  impostor.send(bad, { type: 'PING', nonce: 'bound-mismatch' });
  await waitFor(() => bad.destroyed || server.connections.size === 0);
  assert.equal(received.length, 1, 'mismatched-binding frame must not dispatch');
  bad.destroy(); await impostor.close();
});
