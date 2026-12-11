import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { createNotificationRecoveryAnchorWitnessChallenge } from '../src/notification-recovery-anchor-witness-challenge.js';

const hash = 'b'.repeat(64);

async function startWitness(t, { tokenDocument, extraEnv = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'zion-witness-preauth-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keys = generateKeyPairSync('ed25519');
  const privatePath = join(dir, 'witness.pem');
  const statePath = join(dir, 'sequence.json');
  const tokenPath = join(dir, 'client-token');
  const clientToken = 'preauth-test-token-' + 'x'.repeat(48);
  writeFileSync(tokenPath, tokenDocument ?? (clientToken + '\n'), { mode: 0o600 });
  writeFileSync(privatePath, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const port = 20000 + Math.floor(Math.random() * 30000);
  const child = spawn(process.execPath, ['scripts/serve-remote-witness.js'], {
    cwd: process.cwd(),
    env: {
      ...process.env, ZION_WITNESS_ID: 'preauth-witness', ZION_WITNESS_KEY_ID: 'test-key',
      ZION_WITNESS_PRIVATE_KEY: privatePath, ZION_WITNESS_STATE: statePath,
      ZION_WITNESS_CLIENT_TOKEN_FILE: tokenPath, ZION_WITNESS_HOST: '127.0.0.1',
      ZION_WITNESS_PORT: String(port), ...extraEnv,
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = ''; child.stderr.setEncoding('utf8'); child.stderr.on('data', c => { stderr += c; });
  t.after(() => child.kill('SIGTERM'));
  let ready = false;
  for (let i = 0; i < 80; i += 1) {
    if (child.exitCode !== null) break;
    try { const r = await fetch(`http://127.0.0.1:${port}/health`); if (r.status === 404) { ready = true; break; } } catch {}
    await new Promise(r => setTimeout(r, 25));
  }
  assert.equal(ready, true, `service did not start: ${stderr}`);
  return { endpoint: `http://127.0.0.1:${port}/v1/witness/challenge`, clientToken, tokenPath };
}

function challengeRequest(endpoint, token) {
  return fetch(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(createNotificationRecoveryAnchorWitnessChallenge({ expectedHistoryHeadSha256: hash, ttlMs: 10_000 })),
  });
}

test('pre-auth per-IP rate limit rejects floods before authentication', async t => {
  const { endpoint, clientToken } = await startWitness(t, { extraEnv: { ZION_WITNESS_PREAUTH_RATE_LIMIT_PER_MINUTE: '3' } });
  for (let i = 0; i < 3; i += 1) assert.equal((await challengeRequest(endpoint)).status, 401);
  // Even a valid credential is limited: the check runs before authentication.
  const limited = await challengeRequest(endpoint, clientToken);
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get('retry-after'), '60');
});

test('credential cache still honors rotation/revocation via file change', async t => {
  const { endpoint, clientToken, tokenPath } = await startWitness(t);
  assert.equal((await challengeRequest(endpoint, clientToken)).status, 200);
  // Same token disabled in a rewritten document must stop working without restart.
  writeFileSync(tokenPath, JSON.stringify({ schemaVersion: 1, clients: [{ id: 'client-a', token: clientToken, enabled: false }] }) + '\n', { mode: 0o600 });
  assert.equal((await challengeRequest(endpoint, clientToken)).status, 401);
  // A corrupt credential file fails closed instead of serving the cache.
  writeFileSync(tokenPath, '{not json', { mode: 0o600 });
  assert.equal((await challengeRequest(endpoint, clientToken)).status, 503);
});

test('credential document with too many clients fails closed', async t => {
  const clients = Array.from({ length: 1001 }, (_, i) => ({ id: `client-${i}`, token: `token-${i}-` + 'y'.repeat(40), enabled: true }));
  const { endpoint } = await startWitness(t, { tokenDocument: JSON.stringify({ schemaVersion: 1, clients }) });
  assert.equal((await challengeRequest(endpoint, clients[0].token)).status, 503);
});

test('credential document with unknown fields fails closed', async t => {
  const token = 'unknown-field-token-' + 'z'.repeat(48);
  for (const document of [
    { schemaVersion: 1, clients: [{ id: 'client-a', token, enabled: true }], unexpected: true },
    { schemaVersion: 1, clients: [{ id: 'client-a', token, enabled: true, admin: true }] },
  ]) {
    const { endpoint } = await startWitness(t, { tokenDocument: JSON.stringify(document) });
    assert.equal((await challengeRequest(endpoint, token)).status, 503);
  }
});
