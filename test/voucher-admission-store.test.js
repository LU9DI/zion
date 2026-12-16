import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync,
  utimesSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createNodeIdentity } from '../src/peer-security.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria T1-T6 pre-registered in docs/voucher-admission-store.md.
const NOW = 1_800_000_000_000;
const CHALLENGE = 'ab'.repeat(16);
const WORKER = fileURLToPath(new URL('./fixtures/voucher-redeem-worker.mjs', import.meta.url));

function tmp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-admission-store-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function admission(issuer, storeDir, { now = NOW, ...options } = {}) {
  return new VoucherStoreAdmission({
    enabled: true,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
    now: () => now,
    admissionStoreDir: storeDir,
    ...options,
  });
}
function voucherFor(issuer, subject, fields = {}) {
  return createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes: 1_000_000,
    issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000, ...fields });
}
function redeemArgs(voucher, subject, extra = {}) {
  return {
    voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    ...extra };
}
function jobFor(issuer, subject, storeDir, voucher, extra = {}) {
  return {
    issuer: { nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem },
    storeDir, voucher, subjectPublicKeyPem: subject.publicKeyPem,
    challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    now: NOW, ...extra };
}
function runWorkers(dir, jobs) {
  const goFile = path.join(dir, 'go');
  const runs = jobs.map((job, i) => {
    const jobFile = path.join(dir, `job-${i}.json`);
    writeFileSync(jobFile, JSON.stringify(job));
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [WORKER, jobFile, goFile],
        { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '';
      child.stdout.on('data', d => { out += d; });
      child.stderr.on('data', d => { err += d; });
      child.on('error', reject);
      child.on('close', code => code === 0
        ? resolve(JSON.parse(out.trim()))
        : reject(new Error(`worker ${i} exit ${code}: ${err}`)));
    });
  });
  // Let every worker reach the barrier, then release them together.
  return new Promise(resolve => setTimeout(resolve, 400))
    .then(() => { writeFileSync(goFile, 'go'); return Promise.all(runs); });
}
const readState = storeDir =>
  JSON.parse(readFileSync(path.join(storeDir, 'admission.json'), 'utf8'));

test('T1: 8 processes redeeming one voucher grant exactly one lease', async t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const voucher = voucherFor(issuer, subject);
  const results = await runWorkers(dir,
    Array.from({ length: 8 }, () => jobFor(issuer, subject, storeDir, voucher)));
  assert.equal(results.filter(r => r.ok).length, 1, JSON.stringify(results));
  for (const r of results.filter(r => !r.ok)) {
    assert.ok(['replay', 'already-admitted'].includes(r.reason), r.reason);
  }
  const state = readState(storeDir);
  assert.equal(state.nullifiers.length, 1);
  assert.equal(Object.keys(state.leases).length, 1);
});

test('T2: 8 processes redeeming distinct vouchers all succeed and are visible', async t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subjects = Array.from({ length: 8 }, () => createNodeIdentity());
  const results = await runWorkers(dir, subjects.map((subject, i) =>
    jobFor(issuer, subject, storeDir, voucherFor(issuer, subject),
      { failureDomain: `domain-${i}` })));
  assert.equal(results.filter(r => r.ok).length, 8, JSON.stringify(results));
  const fresh = admission(issuer, storeDir);
  for (const subject of subjects) {
    assert.equal(fresh.isAdmitted(subject.nodeId), true);
    assert.equal(fresh.leaseOf(subject.nodeId).quotaBytes, 1_000_000);
  }
  const state = readState(storeDir);
  assert.equal(state.nullifiers.length, 8);
  assert.equal(Object.keys(state.leases).length, 8);
});

test('T3: restart keeps nullifier burned and lease intact; expiry unblocks subject', t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const voucher = voucherFor(issuer, subject);
  const first = admission(issuer, storeDir, { leaseTtlMs: 60_000 });
  assert.equal(first.redeem(redeemArgs(voucher, subject)).ok, true);

  const restarted = admission(issuer, storeDir, { leaseTtlMs: 60_000 });
  assert.equal(restarted.isAdmitted(subject.nodeId), true);
  assert.equal(restarted.leaseOf(subject.nodeId).quotaBytes, 1_000_000);
  const replay = restarted.redeem(redeemArgs(voucher, subject));
  assert.equal(replay.ok, false);
  assert.ok(['replay', 'already-admitted'].includes(replay.reason));

  // After the lease expires, a fresh voucher redeems; the old nullifier
  // stays burned even then.
  const later = admission(issuer, storeDir, { now: NOW + 61_000, leaseTtlMs: 60_000 });
  assert.equal(later.isAdmitted(subject.nodeId), false);
  const oldReplay = later.redeem(redeemArgs(voucher, subject));
  assert.equal(oldReplay.ok, false);
  assert.equal(oldReplay.reason, 'replay');
  const freshVoucher = voucherFor(issuer, subject);
  assert.equal(later.redeem(redeemArgs(freshVoucher, subject)).ok, true);
  assert.equal(readState(storeDir).nullifiers.length, 2);
});

test('T4: corrupt or symlinked state fails closed and is never overwritten', t => {
  const dir = tmp(t);
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const voucher = voucherFor(issuer, subject);

  const corruptDir = path.join(dir, 'corrupt');
  const corrupt = admission(issuer, corruptDir);
  assert.equal(corrupt.redeem(redeemArgs(voucherFor(issuer, createNodeIdentity()),
    createNodeIdentity())).ok, false); // wrong subject proof: nothing written yet
  mkdirSync(corruptDir, { recursive: true });
  writeFileSync(path.join(corruptDir, 'admission.json'), '{"version":1,"nullifiers":"x"}');
  const before = readFileSync(path.join(corruptDir, 'admission.json'), 'utf8');
  const rejected = corrupt.redeem(redeemArgs(voucher, subject));
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, 'admission-store-unavailable');
  assert.equal(corrupt.isAdmitted(subject.nodeId), false);
  assert.equal(readFileSync(path.join(corruptDir, 'admission.json'), 'utf8'), before);

  const linkDir = path.join(dir, 'linked');
  mkdirSync(linkDir, { recursive: true });
  const target = path.join(dir, 'target.json');
  writeFileSync(target, '{"version":1,"nullifiers":[],"leases":{}}');
  symlinkSync(target, path.join(linkDir, 'admission.json'));
  const linked = admission(issuer, linkDir);
  const linkRejected = linked.redeem(redeemArgs(voucher, subject));
  assert.equal(linkRejected.ok, false);
  assert.equal(linkRejected.reason, 'admission-store-unavailable');
  assert.equal(readFileSync(target, 'utf8'), '{"version":1,"nullifiers":[],"leases":{}}');
});
test('T5: live lock fails closed without burning; dead lock is reclaimed', async t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const voucher = voucherFor(issuer, subject);
  mkdirSync(storeDir, { recursive: true });
  const lockPath = path.join(storeDir, '.admission.lock');

  // Live owner (this process): busy, voucher not burned.
  writeFileSync(lockPath, JSON.stringify({ pid: process.pid, token: 'x', createdAt: Date.now() - 60_000 }));
  const busy = admission(issuer, storeDir, { admissionLockWaitMs: 300 });
  const started = Date.now();
  const rejected = busy.redeem(redeemArgs(voucher, subject));
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, 'admission-store-busy');
  assert.ok(Date.now() - started < 5_000);
  assert.equal(existsSync(path.join(storeDir, 'admission.json')), false);
  rmSync(lockPath);
  assert.equal(busy.redeem(redeemArgs(voucher, subject)).ok, true);

  // Dead owner: reclaimed (grace elapsed via old mtime is not needed; the
  // store default grace is 1s, so age the lock file past it).
  const subject2 = createNodeIdentity();
  const voucher2 = voucherFor(issuer, subject2);
  const dead = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' });
  await new Promise(resolve => dead.on('close', resolve));
  writeFileSync(lockPath, JSON.stringify({ pid: dead.pid, token: 'y', createdAt: Date.now() - 60_000 }));
  const past = new Date(Date.now() - 60_000);
  utimesSync(lockPath, past, past);
  const reclaimer = admission(issuer, storeDir, { admissionLockWaitMs: 5_000 });
  assert.equal(reclaimer.redeem(redeemArgs(voucher2, subject2)).ok, true);
  assert.equal(Object.keys(readState(storeDir).leases).length, 2);
});

test('T6: disabled with a store dir touches nothing; no dir keeps memory model', t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'never-created');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const disabled = new VoucherStoreAdmission({
    enabled: false,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
    now: () => NOW,
    admissionStoreDir: storeDir,
  });
  const rejected = disabled.redeem(redeemArgs(voucherFor(issuer, subject), subject));
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, 'disabled');
  assert.equal(disabled.isAdmitted(subject.nodeId), false);
  assert.equal(existsSync(storeDir), false);

  const memory = admission(issuer, null);
  assert.equal(memory.redeem(redeemArgs(voucherFor(issuer, subject), subject)).ok, true);
  assert.equal(memory.isAdmitted(subject.nodeId), true);

  // Disabled over a populated store: no admission, lease, or coordinator
  // is visible from disk (opt-in means off means off).
  const populatedDir = path.join(dir, 'populated');
  assert.equal(admission(issuer, populatedDir)
    .redeem(redeemArgs(voucherFor(issuer, subject), subject)).ok, true);
  const disabledPopulated = new VoucherStoreAdmission({
    enabled: false,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
    now: () => NOW,
    admissionStoreDir: populatedDir,
  });
  assert.equal(disabledPopulated.isAdmitted(subject.nodeId), false);
  assert.equal(disabledPopulated.leaseOf(subject.nodeId), null);
  assert.equal(disabledPopulated.electCoordinator('cd'.repeat(32), 0), null);
});

test('T7: SIGKILLed lock holder is reclaimed; voucher redeems exactly once', async t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'store');
  const readyFile = path.join(dir, 'ready');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const voucher = voucherFor(issuer, subject);
  const script = [
    "import { writeFileSync } from 'node:fs';",
    'const { VoucherAdmissionStore } = await import(process.argv[1]);',
    'const store = new VoucherAdmissionStore(process.argv[2]);',
    'store.transact(() => {',
    "  writeFileSync(process.argv[3], 'ready');",
    '  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30_000);',
    '  return { commit: false, result: null };',
    '});',
  ].join('\n');
  const storeUrl = new URL('../src/voucher-admission-store.js', import.meta.url).href;
  const child = spawn(process.execPath,
    ['--input-type=module', '-e', script, storeUrl, storeDir, readyFile],
    { stdio: ['ignore', 'ignore', 'pipe'] });
  let err = '';
  child.stderr.on('data', d => { err += d; });
  const closed = new Promise(resolve => child.on('close', (code, signal) => resolve({ code, signal })));
  const deadline = Date.now() + 10_000;
  while (!existsSync(readyFile)) {
    assert.ok(Date.now() < deadline, `lock holder never ready: ${err}`);
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  child.kill('SIGKILL');
  assert.equal((await closed).signal, 'SIGKILL');
  // Nothing was committed by the killed holder; its lock is reclaimed
  // (dead pid past grace) and the voucher redeems exactly once.
  assert.equal(existsSync(path.join(storeDir, 'admission.json')), false);
  const survivor = admission(issuer, storeDir);
  assert.equal(survivor.redeem(redeemArgs(voucher, subject)).ok, true);
  const replay = survivor.redeem(redeemArgs(voucher, subject));
  assert.equal(replay.ok, false);
  assert.ok(['replay', 'already-admitted'].includes(replay.reason));
  const state = readState(storeDir);
  assert.equal(state.nullifiers.length, 1);
  assert.equal(Object.keys(state.leases).length, 1);
});
