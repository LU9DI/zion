import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PeerTransport } from '../src/peer-transport.js';
import { createNodeIdentity } from '../src/peer-security.js';
import { inspectCertificate, normalizeTlsFingerprint } from '../src/tls-identity.js';

// Pre-registered slice (docs/LAUNCH_CHECKLIST.md): mTLS 3-node flow with
// production-like cert lifecycle. Opt-in only -- binding, revocation
// denylist and rotation are operator choices; defaults are unchanged.
// Loopback evidence only: no public network, no CRL/OCSP distribution.

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); openssl = true; } catch {}

const waitFor = async (fn, ms = 5000) => {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error('waitFor timeout');
    await new Promise(r => setTimeout(r, 10));
  }
};

/** One CA + one bound leaf per {name, nodeId}; mirrors tls-identity.test.js. */
function material(dir, leaves) {
  const run = args => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key',
    '-out', 'ca.crt', '-subj', '/CN=Zion Lifecycle Test CA', '-days', '30',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  const out = {};
  for (const { name, nodeId } of leaves) {
    run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`,
      '-out', `${name}.csr`, '-subj', `/CN=${name}`]);
    writeFileSync(join(dir, `${name}.ext`),
      'basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature,keyEncipherment\n' +
      `extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,URI:zion:node:${nodeId}\n`);
    run(['x509', '-req', '-in', `${name}.csr`, '-CA', 'ca.crt', '-CAkey', 'ca.key',
      '-CAcreateserial', '-out', `${name}.crt`, '-days', '30',
      '-sha256', '-extfile', `${name}.ext`]);
    const read = f => readFileSync(join(dir, f));
    out[name] = { key: read(`${name}.key`), cert: read(`${name}.crt`), ca: read('ca.crt') };
  }
  return out;
}

test('fingerprint normalization: colon/bare/lowercase equal, junk refused', () => {
  const hex = 'AB'.repeat(32);
  const colon = hex.match(/../g).join(':');
  assert.equal(normalizeTlsFingerprint(colon), hex);
  assert.equal(normalizeTlsFingerprint(hex.toLowerCase()), hex);
  assert.equal(normalizeTlsFingerprint('xyz'), null);
  assert.equal(normalizeTlsFingerprint(null), null);
  assert.throws(() => new PeerTransport({ identity: createNodeIdentity(),
    tlsRevokedFingerprints: [hex] }), /requires mutual TLS/);
});

test('mTLS 3-node: mesh, rotation, revocation (opt-in, loopback)', { skip: !openssl }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'zion-mtls3-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ids = { a: createNodeIdentity(), b: createNodeIdentity(), c: createNodeIdentity() };
  const m = material(dir, [
    { name: 'a', nodeId: ids.a.nodeId },
    { name: 'b', nodeId: ids.b.nodeId },
    { name: 'b2', nodeId: ids.b.nodeId }, // rotated cert, same nodeId
    { name: 'c', nodeId: ids.c.nodeId },
  ]);
  const fp = leaf => inspectCertificate(leaf.cert).fingerprint256;
  assert.notEqual(normalizeTlsFingerprint(fp(m.b)), normalizeTlsFingerprint(fp(m.b2)));

  const received = { a: [], b: [], c: [] };
  const node = name => new PeerTransport({ identity: ids[name], host: '127.0.0.1',
    tlsOptions: m[name], requireTlsIdentityBinding: true,
    onMessage: async msg => { received[name].push(msg); } });
  const [a, b, c] = [node('a'), node('b'), node('c')];
  const addr = {};
  for (const [name, n] of [['a', a], ['b', b], ['c', c]]) {
    addr[name] = await n.listen();
    t.after(() => n.close());
  }
  const ping = async (from, to, nonce) => {
    const before = received[to].length;
    const socket = await from.connect('127.0.0.1', addr[to].port);
    from.send(socket, { type: 'PING', nonce });
    await waitFor(() => received[to].length === before + 1);
    assert.equal(received[to].at(-1).payload.nonce, nonce);
    return socket;
  };

  // Mesh: every pair speaks over bound mTLS.
  (await ping(a, 'b', 'a-b')).destroy();
  (await ping(b, 'c', 'b-c')).destroy();
  const ac = await ping(a, 'c', 'a-c');

  // Invalid rotation (cert bound to another nodeId) is refused and the
  // previous material keeps serving new handshakes.
  assert.throws(() => b.rotateTlsMaterial(m.c), /node-binding-mismatch/);
  (await ping(a, 'b', 'a-b-before-rotate')).destroy();

  // Valid rotation: B serves/dials with the new cert, no restart.
  const assessed = b.rotateTlsMaterial(m.b2);
  assert.equal(normalizeTlsFingerprint(assessed.fingerprint256),
    normalizeTlsFingerprint(fp(m.b2)));
  (await ping(a, 'b', 'a-b-after-rotate')).destroy();
  (await ping(b, 'c', 'b-c-after-rotate')).destroy();

  // Revoking B's OLD fingerprint at A does not fence rotated B.
  assert.equal(a.revokeTlsCertificate(fp(m.b)).destroyed, 0);
  (await ping(a, 'b', 'a-b-old-revoked')).destroy();

  // Revoking C at A kills the live A-C session and refuses reconnects,
  // while B-C (no denylist entry there; default behavior) still works.
  const revoked = a.revokeTlsCertificate(fp(m.c));
  assert.equal(revoked.destroyed, 1);
  await waitFor(() => ac.destroyed);
  await assert.rejects(a.connect('127.0.0.1', addr.c.port), /revoked/);
  const cBefore = received.c.length;
  (await ping(b, 'c', 'b-c-after-a-revokes-c')).destroy();
  assert.equal(received.c.length, cBefore + 1);

  // Constructor denylist fences inbound too, and own revoked cert refuses start.
  const aStrict = new PeerTransport({ identity: ids.a, tlsOptions: m.a,
    requireTlsIdentityBinding: true, tlsRevokedFingerprints: [fp(m.c)] });
  t.after(() => aStrict.close());
  const strictAddr = await aStrict.listen();
  const cDial = await c.connect('127.0.0.1', strictAddr.port).catch(() => null);
  if (cDial) {
    c.send(cDial, { type: 'PING', nonce: 'revoked-inbound' });
    await waitFor(() => cDial.destroyed);
    cDial.destroy();
  }
  assert.throws(() => new PeerTransport({ identity: ids.c, tlsOptions: m.c,
    tlsRevokedFingerprints: [fp(m.c)] }), /Own TLS certificate is revoked/);
  assert.throws(() => a.revokeTlsCertificate('nope'), /SHA-256/);
});
