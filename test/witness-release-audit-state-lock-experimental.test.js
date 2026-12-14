import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync }
  from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import test from 'node:test';
import { createReleaseAuditStateFileStore,
  acquireReleaseAuditStateFileLock }
  from '../src/witness-release-audit-state-file-experimental.js';

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-lock-'));
const stateOf = (epoch) => ({ v: 1,
  kind: 'zion-release-audit-freshness-guard',
  operators: [{ operator: 'op', epoch, nonces: [] }] });
const LOCK = { timeoutMs: 10000 };

test('controls: held lock -> LOCKED byte-identical, release -> save', () => {
  const p = join(dir(), 'guard.json');
  const store = createReleaseAuditStateFileStore(p, { lock: LOCK });
  store.save(stateOf(1));
  const before = readFileSync(p);
  const release = acquireReleaseAuditStateFileLock(p, LOCK);
  const blocked = createReleaseAuditStateFileStore(p,
    { lock: { timeoutMs: 150 } });
  blocked.load();
  assert.throws(() => blocked.save(stateOf(2)),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  assert.deepEqual(readFileSync(p), before);
  release();
  blocked.save(stateOf(2));
  assert.equal(blocked.load().operators[0].epoch, 2);
  assert.equal(existsSync(`${p}.lock`), false);
});

test('controls: double-release never deletes successor lock', () => {
  const p = join(dir(), 'guard.json');
  const a = acquireReleaseAuditStateFileLock(p, LOCK);
  a();
  const b = acquireReleaseAuditStateFileLock(p, LOCK);
  a(); // stale release: must not unlink b's lock
  assert.throws(() => acquireReleaseAuditStateFileLock(p,
    { timeoutMs: 100 }),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  b(); b();
  acquireReleaseAuditStateFileLock(p, LOCK)();
});

test('controls: 20 processes, one baseline, exactly one winner',
  async () => {
    const d = dir(), p = join(d, 'guard.json');
    createReleaseAuditStateFileStore(p, { lock: LOCK }).save(stateOf(0));
    const mod = pathToFileURL(join(process.cwd(),
      'src/witness-release-audit-state-file-experimental.js')).href;
    const child = `
      import { existsSync, writeFileSync } from 'node:fs';
      import { createReleaseAuditStateFileStore } from ${JSON.stringify(mod)};
      const [p, d, i] = process.argv.slice(1);
      const store = createReleaseAuditStateFileStore(p,
        { lock: { timeoutMs: 10000 } });
      store.load();
      writeFileSync(d + '/ready-' + i, '');
      while (!existsSync(d + '/go'))
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      try {
        store.save({ v: 1, kind: 'zion-release-audit-freshness-guard',
          operators: [{ operator: 'op', epoch: Number(i) + 1,
            nonces: [] }] });
        console.log('ok ' + i);
      } catch (e) { console.log('err ' + i + ' ' + e.code); }`;
    const procs = Array.from({ length: 20 }, (_, i) => {
      const proc = spawn(process.execPath,
        ['--input-type=module', '-e', child, p, d, String(i)],
        { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '';
      proc.stdout.on('data', (c) => { out += c; });
      proc.stderr.on('data', (c) => { err += c; });
      return new Promise((res, rej) => proc.on('close', (code) =>
        code === 0 ? res(out.trim()) : rej(new Error(err))));
    });
    const deadline = Date.now() + 30000;
    while (!Array.from({ length: 20 }, (_, i) => i)
        .every((i) => existsSync(join(d, `ready-${i}`)))) {
      assert.ok(Date.now() < deadline, 'children ready timeout');
      await new Promise((r) => setTimeout(r, 10));
    }
    writeFileSync(join(d, 'go'), '');
    const results = await Promise.all(procs);
    const winners = results.filter((r) => r.startsWith('ok '));
    const losers = results.filter((r) => r.startsWith('err '));
    assert.equal(winners.length, 1, results.join(';'));
    assert.equal(losers.length, 19);
    assert.ok(losers.every((r) =>
      /ZION_WITNESS_STATE_(CONFLICT|LOCKED)$/.test(r)), losers.join(';'));
    const winnerEpoch = Number(winners[0].split(' ')[1]) + 1;
    const final = createReleaseAuditStateFileStore(p).load();
    assert.equal(final.operators[0].epoch, winnerEpoch);
    assert.equal(existsSync(`${p}.lock`), false);
  });

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized locked-save invariant 100 trials', () => {
  let s = 20281423 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const e0 = Math.floor(rand() * 50), e1 = e0 + 1 + Math.floor(rand() * 50);
    const a = createReleaseAuditStateFileStore(p, { lock: LOCK });
    const b = createReleaseAuditStateFileStore(p, { lock: LOCK });
    a.save(stateOf(e0)); b.load();
    a.save(stateOf(e1)); // external advance vs b
    let conflicted = false;
    try { b.save(stateOf(e0)); }
    catch (e) { conflicted = e?.code === 'ZION_WITNESS_STATE_CONFLICT'; }
    const intact = createReleaseAuditStateFileStore(p)
      .load().operators[0].epoch === e1;
    b.load(); b.save(stateOf(e1 + 1)); // reload-then-save succeeds
    const landed = b.load().operators[0].epoch === e1 + 1;
    if (conflicted && intact && landed &&
        !existsSync(`${p}.lock`)) ok++;
  }
  console.log('witness-release-audit-state-lock',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 2: stale lock recovery + plumbing ---
import { spawnSync } from 'node:child_process';
import { utimesSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { WitnessCosigner } from '../src/witness-cosigning.js';
import { openReleaseAuditFreshnessGuardFile,
  openReleaseAuditAttesterFile, refreshReleaseAuditEpochAnchorFile }
  from '../src/witness-release-audit-state-file-experimental.js';

const deadPid = () => spawnSync(process.execPath, ['-e', '']).pid;
const plantLock = (p, holder, ageMs) => {
  writeFileSync(`${p}.lock`, typeof holder === 'string' ? holder
    : JSON.stringify(holder) + '\n');
  const t = new Date(Date.now() - ageMs);
  utimesSync(`${p}.lock`, t, t);
};

test('controls: SIGKILLed holder recovers only with staleMs', async () => {
  const d = dir(), p = join(d, 'guard.json');
  createReleaseAuditStateFileStore(p, { lock: LOCK }).save(stateOf(1));
  const mod = pathToFileURL(join(process.cwd(),
    'src/witness-release-audit-state-file-experimental.js')).href;
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import { writeFileSync } from 'node:fs';
    import { acquireReleaseAuditStateFileLock } from ${JSON.stringify(mod)};
    acquireReleaseAuditStateFileLock(process.argv[1], {});
    writeFileSync(process.argv[2], '');
    setInterval(() => {}, 1000);`, p, join(d, 'ready')],
    { stdio: 'ignore' });
  const deadline = Date.now() + 30000;
  while (!existsSync(join(d, 'ready'))) {
    assert.ok(Date.now() < deadline, 'holder ready timeout');
    await new Promise((r) => setTimeout(r, 10));
  }
  child.kill('SIGKILL');
  await new Promise((r) => child.on('close', r));
  assert.equal(existsSync(`${p}.lock`), true); // orphaned
  const noStale = createReleaseAuditStateFileStore(p,
    { lock: { timeoutMs: 150 } });
  noStale.load();
  assert.throws(() => noStale.save(stateOf(2)),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  const recovering = createReleaseAuditStateFileStore(p,
    { lock: { timeoutMs: 2000, staleMs: 0 } });
  recovering.load();
  recovering.save(stateOf(2));
  assert.equal(recovering.load().operators[0].epoch, 2);
  assert.equal(existsSync(`${p}.lock`), false);
});

test('controls: live holder never stolen; unreadable aged recovers', () => {
  const p = join(dir(), 'guard.json');
  const store = createReleaseAuditStateFileStore(p,
    { lock: { timeoutMs: 150, staleMs: 0 } });
  store.save(stateOf(1));
  plantLock(p, { pid: process.pid, token: 'live', createdAt: 0 }, 3600000);
  assert.throws(() => store.save(stateOf(2)),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  assert.match(readFileSync(`${p}.lock`, 'utf8'), /live/); // intact
  plantLock(p, 'not json{{{', 3600000);
  store.save(stateOf(2)); // unreadable + aged: recovered
  assert.equal(store.load().operators[0].epoch, 2);
});

test('controls: wrappers + anchor refresh forward lock', () => {
  const d = dir(), lock = { timeoutMs: 150 };
  const gp = join(d, 'guard.json');
  const guard = openReleaseAuditFreshnessGuardFile(
    { statePath: gp, lock });
  const gstate = { v: 1, kind: 'zion-release-audit-freshness-guard',
    operators: [{ operator: 'op', epoch: 3,
      nonces: ['0'.repeat(31) + '3'] }] };
  let release = acquireReleaseAuditStateFileLock(gp, LOCK);
  assert.throws(() => guard.importState(gstate),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  release();
  guard.importState(gstate);
  assert.equal(guard.snapshot()[0].epoch, 3);

  const ap = join(d, 'attester.json');
  const attester = openReleaseAuditAttesterFile({ statePath: ap, lock,
    cosigner: new WitnessCosigner(generateKeyPairSync('ed25519')) });
  release = acquireReleaseAuditStateFileLock(ap, LOCK);
  assert.throws(() => attester.persist(),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  release();
  attester.persist();

  const anchorPath = join(d, 'anchor.json');
  const signer = generateKeyPairSync('ed25519');
  release = acquireReleaseAuditStateFileLock(anchorPath, LOCK);
  assert.throws(() => refreshReleaseAuditEpochAnchorFile(
    { anchorPath, signer, subject: 'op', epoch: 5, count: 1, lock }),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  release();
  const r = refreshReleaseAuditEpochAnchorFile(
    { anchorPath, signer, subject: 'op', epoch: 5, count: 1, lock });
  assert.equal(r.updated, true);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized stale-recovery invariant 100 trials', () => {
  const pid = deadPid();
  let s = 20281424 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const staleMs = Math.floor(rand() * 5000);
    const ageMs = staleMs + Math.floor(rand() * 60000);
    const epoch = 1 + Math.floor(rand() * 50);
    plantLock(p, { pid, token: `t${t}`, createdAt: 0 }, ageMs);
    const store = createReleaseAuditStateFileStore(p,
      { lock: { timeoutMs: 2000, staleMs } });
    store.save(stateOf(epoch));
    if (store.load().operators[0].epoch === epoch &&
        !existsSync(`${p}.lock`)) ok++;
  }
  console.log('witness-release-audit-state-lock-stale',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 3: locked-verdict semantics ---
import { leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, createReleaseAuditAttester,
  createReleaseAuditFreshnessGuard,
  createReleaseAuditEpochAnchorCheckpoint }
  from '../src/witness-gossip-protocol-experimental.js';

const c3operator = generateKeyPairSync('ed25519');
const c3keypairs = Array.from({ length: 31 }, () => generateKeyPairSync('ed25519'));
const c3cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const c3mkNodes = (specs) => specs.map((s, i) => new ExperimentalWitnessNode({
  cosigner: new WitnessCosigner(c3keypairs[i]),
  operatorPublicKey: c3operator.publicKey, ...s }));
const c3config = { k: 18, optIn: 1, malicious: 0.25 };
const C3RELEASE = { recoveryEscalateUntilNovelWire: true,
  recoveryAbstainWithoutNovelWire: true,
  recoveryReleaseAbstainersToQuorum: true,
  recoveryReleaseHonestFloorCap: true,
  recoveryReleaseHybridCorroboration: true,
  recoveryReleaseCorroborationSweep: true,
  recoveryReleaseCorroborationSweepEarlyStop: true,
  recoveryReleaseAudit: true, recoveryReleaseAuditChain: true,
  recoveryReleaseAuditQuorumSign: true,
  recoveryReleaseAuditContextBind: true,
  recoveryReleaseAuditVerifiedAttest: true,
  recoveryReleaseAuditBundle: true };
const c3run = (nodes, views, unavailableIndices, extra = {}) => {
  const [a, b] = [c3cp('fork-a'), c3cp('fork-b')];
  return runExperimentalWitnessGossip({ nodes, views, checkpoints: [a, b],
    operatorKeyPair: c3operator, fanout: 0, rounds: 0, seed: 5, config: c3config,
    acknowledgeExperimental: true, unavailableIndices,
    recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
    recoveryRounds: 2, recoveryRequireCorroboration: true,
    recoveryCorroborationMinPeers: 11,
    recoveryEscalateUntilCorroborated: true, ...C3RELEASE, ...extra });
};

const c3roster = () => c3keypairs.map((kp) => kp.publicKey);
const c3distinguishing = (extra = {}) => c3run(
  c3mkNodes(Array.from({ length: 31 }, (_, i) =>
    ({ malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 }))),
  Array.from({ length: 31 }, () => c3cp('fork-a')),
  Array.from({ length: 8 }, (_, i) => i),
  { recoveryEscalateUntilNovelWire: false, ...extra });

const c3nonceFor = (i) => i.toString(16).padStart(32, '0');
const c3epochExtra = (epoch, extra = {}) => ({
  recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: epoch,
  releaseAuditNonce: c3nonceFor(epoch), ...extra });
const c3bundleOf = (r) => JSON.parse(JSON.stringify(r.releaseAuditBundle));
// One attester per honest witness (first 21 c3keypairs), reused across runs.
const c3honestAttesters = () => new Map(
  c3mkNodes(Array.from({ length: 21 }, () => ({})))
    .map((n) => [n.id, createReleaseAuditAttester(n.cosigner)]));

const c3json = (x) => JSON.parse(JSON.stringify(x));
const c3epochBundle = (epoch, nonceIdx = epoch) => c3bundleOf(c3distinguishing(
  { recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: epoch,
    releaseAuditNonce: c3nonceFor(nonceIdx) }));

test('controls: guard verify under held lock -> state-locked, retry fresh', () => {
  const p = join(dir(), 'guard.json');
  const g = openReleaseAuditFreshnessGuardFile(
    { statePath: p, lock: { timeoutMs: 150 } });
  const release = acquireReleaseAuditStateFileLock(p, LOCK);
  const r = g.verify(c3epochBundle(8), c3roster());
  assert.equal(r.fresh, false);
  assert.equal(r.error, 'state-locked');
  assert.deepEqual(g.snapshot(), []);
  release();
  assert.equal(g.verify(c3epochBundle(8), c3roster()).fresh, true);
  assert.equal(g.verify(c3epochBundle(8), c3roster()).error,
    'replay-nonce');
});

test('controls: attester under held lock withholds, signs after release', () => {
  const node = c3mkNodes([{}])[0];
  const p = join(dir(), 'attester.json');
  const a = openReleaseAuditAttesterFile({ statePath: p,
    cosigner: node.cosigner, lock: { timeoutMs: 150 } });
  const r8 = c3distinguishing(c3epochExtra(8));
  const args = { records: r8.releaseAudit, head: r8.releaseAuditHead,
    context: r8.releaseAuditContext };
  const release = acquireReleaseAuditStateFileLock(p, LOCK);
  assert.equal(a.attest(args), null);
  assert.deepEqual(a.snapshot(), { epoch: null, attested: 0 });
  release();
  assert.ok(a.attest(args));
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized locked-import invariant 100 trials', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  let s = 20281425 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const epoch = Math.floor(rand() * 50);
    const ids = [1, 2, 3].filter(() => rand() < 0.7);
    if (!ids.length) ids.push(1);
    const state = { v: 1, kind: 'zion-release-audit-freshness-guard',
      operators: [{ operator: 'op', epoch, nonces: ids.map(nonce) }] };
    const g = openReleaseAuditFreshnessGuardFile(
      { statePath: p, lock: { timeoutMs: 60 } });
    const release = acquireReleaseAuditStateFileLock(p, LOCK);
    let lockedErr = false;
    try { g.importState(state); }
    catch (e) { lockedErr = e?.code === 'ZION_WITNESS_STATE_LOCKED'; }
    const unchanged = g.snapshot().length === 0 && !existsSync(p);
    release();
    const snap = g.importState(state);
    if (lockedErr && unchanged && snap[0].epoch === epoch &&
        snap[0].nonces === ids.length) ok++;
  }
  console.log('witness-release-audit-state-locked-verdict',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 4: locked-holder diagnostics ---
test('controls: guard state-locked verdict carries holder, no token', () => {
  const p = join(dir(), 'guard.json');
  const g = openReleaseAuditFreshnessGuardFile(
    { statePath: p, lock: { timeoutMs: 150 } });
  const release = acquireReleaseAuditStateFileLock(p, LOCK);
  const token = JSON.parse(readFileSync(`${p}.lock`, 'utf8')).token;
  const r = g.verify(c3epochBundle(8), c3roster());
  assert.equal(r.error, 'state-locked');
  assert.equal(r.lockHolderPid, process.pid);
  assert.ok(r.lockHolderAgeMs >= 0);
  assert.equal(r.lockHolderAlive, true);
  assert.ok(!JSON.stringify(r).includes(token));
  release();
  assert.equal(g.verify(c3epochBundle(8), c3roster()).fresh, true);
});

test('controls: unreadable lock -> null pid/alive, age present', () => {
  const p = join(dir(), 'guard.json');
  plantLock(p, 'not json{{{', 60000);
  assert.throws(() => acquireReleaseAuditStateFileLock(p,
    { timeoutMs: 50 }), (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED' &&
      e.holderPid === null && e.holderAlive === null &&
      e.holderAgeMs >= 60000);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized holder-diagnostics invariant 100 trials', () => {
  const dead = deadPid();
  let s = 20281426 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const alive = rand() < 0.5;
    const pid = alive ? process.pid : dead;
    const ageMs = Math.floor(rand() * 3600000);
    const token = `secret-token-${t}-${Math.floor(rand() * 1e9)}`;
    plantLock(p, { pid, token, createdAt: 0 }, ageMs);
    let e = null;
    try { acquireReleaseAuditStateFileLock(p, { timeoutMs: 30 }); }
    catch (err) { e = err; }
    if (e?.code === 'ZION_WITNESS_STATE_LOCKED' &&
        e.holderPid === pid && e.holderAlive === alive &&
        e.holderAgeMs >= ageMs && e.holderAgeMs <= ageMs + 5000 &&
        !e.message.includes(token) &&
        !JSON.stringify({ ...e }).includes(token)) ok++;
  }
  console.log('witness-release-audit-state-lock-diagnostics',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 5: bounded locked-retry helper ---
import { retryReleaseAuditStateLocked }
  from '../src/witness-release-audit-state-file-experimental.js';

test('controls: retry verify fresh after child releases lock', async () => {
  const d = dir(), p = join(d, 'guard.json');
  const g = openReleaseAuditFreshnessGuardFile(
    { statePath: p, lock: { timeoutMs: 50 } });
  const mod = pathToFileURL(join(process.cwd(),
    'src/witness-release-audit-state-file-experimental.js')).href;
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import { writeFileSync } from 'node:fs';
    import { acquireReleaseAuditStateFileLock } from ${JSON.stringify(mod)};
    const release = acquireReleaseAuditStateFileLock(process.argv[1], {});
    writeFileSync(process.argv[2], '');
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300);
    release();`, p, join(d, 'ready')], { stdio: 'ignore' });
  const deadline = Date.now() + 30000;
  while (!existsSync(join(d, 'ready'))) {
    assert.ok(Date.now() < deadline, 'holder ready timeout');
    await new Promise((r) => setTimeout(r, 10));
  }
  const bundle = c3epochBundle(8);
  const r = retryReleaseAuditStateLocked(
    () => g.verify(bundle, c3roster()), { attempts: 20, delayMs: 50 });
  assert.equal(r.fresh, true);
  await new Promise((res) => child.on('close', res));
});

test('controls: conflict/replay/invalid never retried', () => {
  let calls = 0;
  assert.throws(() => retryReleaseAuditStateLocked(() => {
    calls++; throw Object.assign(new Error('c'),
      { code: 'ZION_WITNESS_STATE_CONFLICT' });
  }, { attempts: 5, delayMs: 0 }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  assert.equal(calls, 1);
  calls = 0;
  const verdict = retryReleaseAuditStateLocked(() => {
    calls++; return { fresh: false, error: 'replay-nonce' };
  }, { attempts: 5, delayMs: 0 });
  assert.equal(verdict.error, 'replay-nonce');
  assert.equal(calls, 1);
  for (const bad of [{ attempts: 0 }, { attempts: 21 },
      { attempts: 2.5 }, { delayMs: -1 }, { delayMs: 5001 }]) {
    calls = 0;
    assert.throws(() => retryReleaseAuditStateLocked(
      () => { calls++; }, bad), TypeError);
    assert.equal(calls, 0);
  }
  // Exhaustion returns the last locked verdict.
  calls = 0;
  const last = retryReleaseAuditStateLocked(() => {
    calls++; return { fresh: false, error: 'state-locked', calls };
  }, { attempts: 3, delayMs: 0 });
  assert.equal(last.calls, 3);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized locked-retry invariant 100 trials', () => {
  let s = 20281427 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const attempts = 1 + Math.floor(rand() * 10);
    const never = rand() < 0.5;
    const releaseAt = 1 + Math.floor(rand() * attempts);
    let calls = 0, result = null, threw = null;
    try {
      result = retryReleaseAuditStateLocked(() => {
        calls++;
        if (never || calls < releaseAt)
          throw Object.assign(new Error('locked'),
            { code: 'ZION_WITNESS_STATE_LOCKED' });
        return `ok-${t}`;
      }, { attempts, delayMs: 0 });
    } catch (e) { threw = e; }
    if (never
      ? threw?.code === 'ZION_WITNESS_STATE_LOCKED' && calls === attempts
      : result === `ok-${t}` && calls === releaseAt) ok++;
  }
  console.log('witness-release-audit-state-lock-retry',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 6: orphan temp-file sweep ---
import { symlinkSync } from 'node:fs';
import { sweepReleaseAuditStateTempFiles }
  from '../src/witness-release-audit-state-file-experimental.js';

const plantTmp = (d, base, pid, hex, ageMs) => {
  const name = `.${base}.${pid}.${hex}.tmp`;
  writeFileSync(join(d, name), 'orphan');
  const t = new Date(Date.now() - ageMs);
  utimesSync(join(d, name), t, t);
  return name;
};

test('controls: clean save sweeps nothing; crash tmp swept, state ok', () => {
  const d = dir(), p = join(d, 'guard.json');
  const store = createReleaseAuditStateFileStore(p, { lock: LOCK });
  store.save(stateOf(7));
  assert.deepEqual(sweepReleaseAuditStateTempFiles(p).removed, []);
  const orphan = plantTmp(d, 'guard.json', deadPid(),
    '0123456789abcdef', 7200000);
  assert.deepEqual(sweepReleaseAuditStateTempFiles(p).removed, [orphan]);
  assert.equal(store.load().operators[0].epoch, 7);
  for (const bad of [{ olderThanMs: -1 }, { olderThanMs: 1.5 },
      { olderThanMs: 31 * 24 * 3600000 }])
    assert.throws(() => sweepReleaseAuditStateTempFiles(p, bad),
      TypeError);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized temp-sweep invariant 100 trials', () => {
  const dead = deadPid();
  let s = 20281428 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  const hex = () => Math.floor(rand() * 2 ** 32).toString(16)
    .padStart(8, '0') + Math.floor(rand() * 2 ** 32).toString(16)
    .padStart(8, '0');
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir(), p = join(d, 'guard.json');
    createReleaseAuditStateFileStore(p).save(stateOf(3));
    const before = readFileSync(p);
    const olderThanMs = 60000 + Math.floor(rand() * 3600000);
    const aged = olderThanMs + Math.floor(rand() * 3600000);
    const young = Math.floor(rand() * olderThanMs);
    const gone = plantTmp(d, 'guard.json', dead, hex(), aged);
    const kept = [
      plantTmp(d, 'guard.json', process.pid, hex(), aged), // live
      plantTmp(d, 'guard.json', dead, hex(), young), // young
      plantTmp(d, 'other.json', dead, hex(), aged), // other state
    ];
    writeFileSync(join(d, 'notes.txt'), 'keep');
    const target = join(d, 'target.txt');
    writeFileSync(target, 'keep');
    const link = `.guard.json.${dead}.${hex()}.tmp`;
    symlinkSync(target, join(d, link));
    const r = sweepReleaseAuditStateTempFiles(p, { olderThanMs });
    if (r.removed.length === 1 && r.removed[0] === gone &&
        kept.every((n) => existsSync(join(d, n))) &&
        existsSync(join(d, 'notes.txt')) && existsSync(join(d, link)) &&
        readFileSync(target, 'utf8') === 'keep' &&
        readFileSync(p).equals(before)) ok++;
  }
  console.log('witness-release-audit-state-temp-sweep',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 7: explicit compare-and-swap save ---
test('controls: CAS external advance conflicts, fresh checksum lands', () => {
  const p = join(dir(), 'guard.json');
  const a = createReleaseAuditStateFileStore(p, { lock: LOCK });
  assert.equal(a.checksum(), undefined);
  assert.equal(a.load(), null);
  assert.equal(a.checksum(), null);
  const c1 = a.saveIfChecksum(stateOf(1), null);
  assert.match(c1, /^[0-9a-f]{64}$/);
  assert.equal(a.checksum(), c1);
  const b = createReleaseAuditStateFileStore(p, { lock: LOCK });
  b.load(); b.save(stateOf(2)); // external advance
  const before = readFileSync(p);
  assert.throws(() => a.saveIfChecksum(stateOf(3), c1),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  assert.deepEqual(readFileSync(p), before);
  const fresh = createReleaseAuditStateFileStore(p).load();
  assert.equal(fresh.operators[0].epoch, 2);
  const cNow = b.checksum();
  a.saveIfChecksum(stateOf(3), cNow);
  assert.equal(a.load().operators[0].epoch, 3);
  // Corrupt: fail-closed, no overwrite. Invalid expected: TypeError.
  writeFileSync(p, 'garbage{{{');
  assert.throws(() => a.saveIfChecksum(stateOf(4), a.checksum()),
    (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.equal(readFileSync(p, 'utf8'), 'garbage{{{');
  for (const bad of [undefined, '', 'xyz', 'A'.repeat(64), 42, {}])
    assert.throws(() => a.saveIfChecksum(stateOf(4), bad), TypeError);
  assert.equal(readFileSync(p, 'utf8'), 'garbage{{{');
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized CAS invariant 100 trials', () => {
  let s = 20281429 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const e0 = Math.floor(rand() * 50);
    const store = createReleaseAuditStateFileStore(p, { lock: LOCK });
    // null-expected on absent lands; null-expected on present conflicts.
    const c0 = store.saveIfChecksum(stateOf(e0), null);
    let nullConflict = false;
    try { store.saveIfChecksum(stateOf(e0 + 9), null); }
    catch (e) { nullConflict = e?.code === 'ZION_WITNESS_STATE_CONFLICT'; }
    const before = readFileSync(p);
    // Stale (well-formed but wrong) expected conflicts byte-identical.
    const stale = (c0[0] === '0' ? '1' : '0') + c0.slice(1);
    let staleConflict = false;
    try { store.saveIfChecksum(stateOf(e0 + 9), stale); }
    catch (e) { staleConflict = e?.code === 'ZION_WITNESS_STATE_CONFLICT'; }
    const intact = readFileSync(p).equals(before);
    // Correct expected lands and baseline advances.
    const c1 = store.saveIfChecksum(stateOf(e0 + 1), c0);
    if (nullConflict && staleConflict && intact && c1 !== c0 &&
        store.checksum() === c1 &&
        store.load().operators[0].epoch === e0 + 1 &&
        !existsSync(`${p}.lock`)) ok++;
  }
  console.log('witness-release-audit-state-cas',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 8: wait-for-change follower sync ---
import { waitForReleaseAuditStateFileChange }
  from '../src/witness-release-audit-state-file-experimental.js';

test('controls: child advance wakes wait; corrupt throws, not change',
  async () => {
    const d = dir(), p = join(d, 'guard.json');
    const store = createReleaseAuditStateFileStore(p, { lock: LOCK });
    store.save(stateOf(1));
    const since = store.checksum();
    const mod = pathToFileURL(join(process.cwd(),
      'src/witness-release-audit-state-file-experimental.js')).href;
    const child = spawn(process.execPath, ['--input-type=module', '-e', `
      import { createReleaseAuditStateFileStore }
        from ${JSON.stringify(mod)};
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300);
      const s = createReleaseAuditStateFileStore(process.argv[1],
        { lock: { timeoutMs: 10000 } });
      s.load();
      s.save({ v: 1, kind: 'zion-release-audit-freshness-guard',
        operators: [{ operator: 'op', epoch: 2, nonces: [] }] });`,
      p], { stdio: 'ignore' });
    const r = waitForReleaseAuditStateFileChange(p,
      { sinceChecksum: since, timeoutMs: 10000, intervalMs: 25 });
    assert.equal(r.changed, true);
    assert.equal(r.state.operators[0].epoch, 2);
    assert.notEqual(r.checksum, since);
    await new Promise((res) => child.on('close', res));
    writeFileSync(p, 'garbage{{{');
    assert.throws(() => waitForReleaseAuditStateFileChange(p,
      { sinceChecksum: r.checksum, timeoutMs: 1000, intervalMs: 10 }),
      (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
    for (const bad of [{ timeoutMs: -1 }, { timeoutMs: 600001 },
        { intervalMs: 0 }, { intervalMs: 5001 },
        { sinceChecksum: 'xyz' }])
      assert.throws(() => waitForReleaseAuditStateFileChange(p, bad),
        TypeError);
  });

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized wait-for-change invariant 100 trials', () => {
  let s = 20281430 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const present = rand() < 0.5, match = rand() < 0.5;
    const epoch = Math.floor(rand() * 50);
    let current = null;
    if (present) {
      const store = createReleaseAuditStateFileStore(p);
      store.save(stateOf(epoch));
      current = store.checksum();
    }
    const wrong = current === null ? 'a'.repeat(64)
      : (current[0] === '0' ? '1' : '0') + current.slice(1);
    const since = match ? current : wrong;
    const r = waitForReleaseAuditStateFileChange(p,
      { sinceChecksum: since, timeoutMs: 60, intervalMs: 10 });
    const good = match
      ? r.changed === false && r.checksum === since && r.state === null
      : r.changed === true && r.checksum === current &&
        (present ? r.state.operators[0].epoch === epoch
          : r.state === null);
    if (good && Object.isFrozen(r)) ok++;
  }
  console.log('witness-release-audit-state-wait-change',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 9: coordinated multi-file state commit ---
import { readdirSync } from 'node:fs';
import { commitReleaseAuditStateFiles }
  from '../src/witness-release-audit-state-file-experimental.js';

test('controls: held lock / corrupt / invalid commit changes none', () => {
  const d = dir();
  const paths = ['a.json', 'b.json', 'c.json'].map((n) => join(d, n));
  const stores = paths.map((p) =>
    createReleaseAuditStateFileStore(p, { lock: LOCK }));
  stores.forEach((st, i) => st.save(stateOf(i + 1)));
  const before = paths.map((p) => readFileSync(p));
  const entries = (epoch) => paths.map((p, i) => ({ path: p,
    state: stateOf(epoch + i),
    expectedChecksum: stores[i].checksum() }));
  const release = acquireReleaseAuditStateFileLock(paths[1], LOCK);
  assert.throws(() => commitReleaseAuditStateFiles(entries(10),
    { lock: { timeoutMs: 150 } }),
    (e) => e?.code === 'ZION_WITNESS_STATE_LOCKED');
  release();
  paths.forEach((p, i) => assert.deepEqual(readFileSync(p), before[i]));
  writeFileSync(paths[2], 'garbage{{{');
  assert.throws(() => commitReleaseAuditStateFiles(entries(10),
    { lock: LOCK }), (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.deepEqual(readFileSync(paths[0]), before[0]);
  assert.deepEqual(readFileSync(paths[1]), before[1]);
  for (const bad of [[], Array.from({ length: 9 }, (_, i) =>
        ({ path: join(d, `x${i}.json`), state: stateOf(1) })),
      [{ path: paths[0], state: stateOf(1) },
       { path: paths[0], state: stateOf(2) }],
      [{ path: paths[0], state: stateOf(1), expectedChecksum: 'no' }]])
    assert.throws(() => commitReleaseAuditStateFiles(bad,
      { lock: LOCK }), TypeError);
  assert.deepEqual(readFileSync(paths[0]), before[0]);
  assert.ok(!readdirSync(d).some((n) => n.endsWith('.tmp') ||
    n.endsWith('.lock')));
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized multi-file commit invariant 100 trials', () => {
  let s = 20281431 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir();
    const n = 2 + Math.floor(rand() * 3); // 2..4 files
    const abort = rand() < 0.5;
    const abortIdx = Math.floor(rand() * n);
    const base = Math.floor(rand() * 40);
    const paths = Array.from({ length: n }, (_, i) =>
      join(d, `s${i}.json`));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(stateOf(base + i)));
    const before = paths.map((p) => readFileSync(p));
    // Shuffle entry order: lock order must not depend on it.
    const order = paths.map((_, i) => i)
      .sort(() => rand() - 0.5);
    const entries = order.map((i) => ({ path: paths[i],
      state: stateOf(base + 10 + i),
      expectedChecksum: abort && i === abortIdx ? 'b'.repeat(64)
        : stores[i].checksum() }));
    let result = null, threw = null;
    try {
      result = commitReleaseAuditStateFiles(entries, { lock: LOCK });
    } catch (e) { threw = e; }
    const clean = !readdirSync(d).some((name) =>
      name.endsWith('.tmp') || name.endsWith('.lock'));
    if (abort) {
      if (threw?.code === 'ZION_WITNESS_STATE_CONFLICT' && clean &&
          paths.every((p, i) => readFileSync(p).equals(before[i]))) ok++;
    } else if (result && clean && Object.isFrozen(result) &&
        result.length === n &&
        paths.every((p, i) =>
          createReleaseAuditStateFileStore(p)
            .load().operators[0].epoch === base + 10 + i) &&
        result.every((r) => /^[0-9a-f]{64}$/.test(r.checksum))) ok++;
  }
  console.log('witness-release-audit-state-commit',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 10: journaled multi-file commit + recovery ---
import { prepareReleaseAuditStateJournal,
  recoverReleaseAuditStateJournal,
  commitReleaseAuditStateFilesJournaled }
  from '../src/witness-release-audit-state-file-experimental.js';

test('controls: journaled commit / pending / divergent / corrupt', () => {
  const d = dir(), jp = join(d, 'tx.journal');
  const paths = ['a.json', 'b.json'].map((n) => join(d, n));
  const stores = paths.map((p) =>
    createReleaseAuditStateFileStore(p, { lock: LOCK }));
  stores.forEach((st, i) => st.save(stateOf(i + 1)));
  const entries = (base) => paths.map((p, i) => ({ path: p,
    state: stateOf(base + i),
    expectedChecksum: stores[i].checksum() }));
  // Journaled commit lands all, leaves no journal/tmp/lock.
  const done = commitReleaseAuditStateFilesJournaled(entries(10),
    { journalPath: jp, lock: LOCK });
  assert.equal(done.applied, 2); assert.equal(done.alreadyApplied, 0);
  assert.ok(!existsSync(jp));
  stores.forEach((st) => st.load());
  // Prepare changes no state file; second prepare refused pending.
  const before = paths.map((p) => readFileSync(p));
  const prep = prepareReleaseAuditStateJournal(entries(20),
    { journalPath: jp, lock: LOCK });
  assert.match(prep.txid, /^[0-9a-f]{32}$/);
  paths.forEach((p, i) => assert.deepEqual(readFileSync(p), before[i]));
  assert.throws(() => prepareReleaseAuditStateJournal(entries(30),
    { journalPath: jp, lock: LOCK }),
    (e) => e?.code === 'ZION_WITNESS_STATE_JOURNAL_PENDING');
  // Divergent external advance -> CONFLICT, journal kept, none changed.
  createReleaseAuditStateFileStore(paths[1]).save(stateOf(99));
  const diverged = paths.map((p) => readFileSync(p));
  assert.throws(() => recoverReleaseAuditStateJournal(jp,
    { lock: LOCK }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  assert.ok(existsSync(jp));
  paths.forEach((p, i) => assert.deepEqual(readFileSync(p), diverged[i]));
  // Corrupt journal -> CORRUPT, kept, states untouched.
  writeFileSync(jp, '{"torn"');
  assert.throws(() => recoverReleaseAuditStateJournal(jp,
    { lock: LOCK }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.ok(existsSync(jp));
  paths.forEach((p, i) => assert.deepEqual(readFileSync(p), diverged[i]));
  // Absent journal is a clean no-op; invalid shapes TypeError.
  assert.deepEqual(recoverReleaseAuditStateJournal(join(d, 'nope'),
    { lock: LOCK }),
    { recovered: false, txid: null, applied: 0, alreadyApplied: 0 });
  for (const bad of [[{ path: paths[0], state: stateOf(1) },
        { path: paths[0], state: stateOf(2) }],
      [{ path: jp, state: stateOf(1) }],
      [{ path: paths[0], state: stateOf(1), expectedChecksum: 'no' }]])
    assert.throws(() => prepareReleaseAuditStateJournal(bad,
      { journalPath: jp, lock: LOCK }), TypeError);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized journal crash-prefix invariant 100', () => {
  let s = 20281432 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir(), jp = join(d, 'tx.journal');
    const n = 2 + Math.floor(rand() * 3); // 2..4 files
    const prefix = Math.floor(rand() * (n + 1)); // crash point
    const base = Math.floor(rand() * 40);
    const paths = Array.from({ length: n }, (_, i) =>
      join(d, `s${i}.json`));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(stateOf(base + i)));
    prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
      state: stateOf(base + 10 + i),
      expectedChecksum: stores[i].checksum() })),
      { journalPath: jp, lock: LOCK });
    // Simulated crash: prefix already renamed, rest still old.
    for (let i = 0; i < prefix; i++)
      createReleaseAuditStateFileStore(paths[i])
        .save(stateOf(base + 10 + i));
    const r = recoverReleaseAuditStateJournal(jp, { lock: LOCK });
    const clean = !existsSync(jp) &&
      !readdirSync(d).some((name) =>
        name.endsWith('.tmp') || name.endsWith('.lock'));
    if (r.recovered && r.applied === n - prefix &&
        r.alreadyApplied === prefix && clean &&
        paths.every((p, i) => createReleaseAuditStateFileStore(p)
          .load().operators[0].epoch === base + 10 + i)) ok++;
  }
  console.log('witness-release-audit-state-journal',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 11: follower wait-for-manifest ---
import { waitForReleaseAuditStateFiles }
  from '../src/witness-release-audit-state-file-experimental.js';
const checksumOfState = (state) => {
  const p = join(dir(), 'scratch.json');
  const st = createReleaseAuditStateFileStore(p);
  st.save(state); return st.checksum();
};

test('controls: sequential child advance -> ready only complete', async () => {
  const d = dir();
  const paths = ['a.json', 'b.json', 'c.json'].map((n) => join(d, n));
  paths.forEach((p, i) =>
    createReleaseAuditStateFileStore(p).save(stateOf(i + 1)));
  const manifest = paths.map((p, i) => ({ path: p,
    checksum: checksumOfState(stateOf(10 + i)) }));
  const mod = pathToFileURL(join(process.cwd(),
    'src/witness-release-audit-state-file-experimental.js')).href;
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import { createReleaseAuditStateFileStore }
      from ${JSON.stringify(mod)};
    const paths = process.argv.slice(1);
    paths.forEach((p, i) => {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250);
      createReleaseAuditStateFileStore(p).save({ v: 1,
        kind: 'zion-release-audit-freshness-guard',
        operators: [{ operator: 'op', epoch: 10 + i, nonces: [] }] });
    });`, ...paths], { stdio: 'ignore' });
  const t0 = Date.now();
  const r = waitForReleaseAuditStateFiles(manifest,
    { timeoutMs: 10000, intervalMs: 25 });
  assert.equal(r.ready, true);
  assert.ok(Date.now() - t0 >= 600, 'must not wake on a prefix');
  assert.deepEqual(r.states.map((x) => x.state.operators[0].epoch),
    [10, 11, 12]);
  await new Promise((res) => child.on('close', res));
  writeFileSync(paths[1], 'garbage{{{');
  assert.throws(() => waitForReleaseAuditStateFiles(manifest,
    { timeoutMs: 1000, intervalMs: 10 }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  for (const bad of [[], Array.from({ length: 9 }, (_, i) =>
        ({ path: join(d, `x${i}.json`), checksum: null })),
      [{ path: paths[0], checksum: null },
       { path: paths[0], checksum: null }],
      [{ path: paths[0], checksum: 'no' }]])
    assert.throws(() => waitForReleaseAuditStateFiles(bad), TypeError);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized wait-for-manifest invariant 100', () => {
  let s = 20281433 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0, readyCount = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir();
    const n = 2 + Math.floor(rand() * 3); // 2..4 files
    const full = rand() < 0.5;
    const base = Math.floor(rand() * 40);
    const paths = Array.from({ length: n }, (_, i) =>
      join(d, `s${i}.json`));
    paths.forEach((p, i) =>
      createReleaseAuditStateFileStore(p).save(stateOf(base + i)));
    const manifest = paths.map((p, i) => ({ path: p,
      checksum: checksumOfState(stateOf(base + 10 + i)) }));
    const atTarget = paths.map(() => full || rand() < 0.5);
    if (!full && atTarget.every(Boolean)) atTarget[0] = false;
    atTarget.forEach((yes, i) => { if (yes)
      createReleaseAuditStateFileStore(paths[i])
        .save(stateOf(base + 10 + i)); });
    const r = waitForReleaseAuditStateFiles(manifest,
      { timeoutMs: 40, intervalMs: 5 });
    if (full) {
      readyCount++;
      if (r.ready && Object.isFrozen(r) && r.states.length === n &&
          r.states.every((x, i) =>
            x.checksum === manifest[i].checksum &&
            x.state.operators[0].epoch === base + 10 + i)) ok++;
    } else if (!r.ready && Object.isFrozen(r) &&
        JSON.stringify(r.pending) === JSON.stringify(
          paths.filter((_, i) => !atTarget[i]))) ok++;
  }
  console.log('witness-release-audit-state-manifest-wait',
    JSON.stringify({ invariantOk: ok, trials: T, readyCount }));
  assert.equal(ok, T);
});

// --- Cycle 12: journal recovery on guard/attester open ---
const guardStateOf = (epoch) => ({ v: 1,
  kind: 'zion-release-audit-freshness-guard',
  operators: [{ operator: 'op', epoch,
    nonces: [epoch.toString(16).padStart(32, '0')] }] });

test('controls: recovery-on-open opt-in, divergent/corrupt throw', () => {
  const d = dir(), jp = join(d, 'tx.journal');
  const paths = ['guard.json', 'other.json'].map((n) => join(d, n));
  const stores = paths.map((p) =>
    createReleaseAuditStateFileStore(p, { lock: LOCK }));
  stores.forEach((st, i) => st.save(guardStateOf(i + 1)));
  prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
    state: guardStateOf(10 + i),
    expectedChecksum: stores[i].checksum() })),
    { journalPath: jp, lock: LOCK });
  // Default intact: open without journalPath loads the old epoch.
  const plain = openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], lock: LOCK });
  assert.equal(plain.journalRecovery, null);
  assert.equal(plain.snapshot()[0].epoch, 1);
  assert.ok(existsSync(jp));
  // Opt-in: open recovers first, then loads the target epoch.
  const recovered = openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], lock: LOCK, journalPath: jp });
  assert.equal(recovered.journalRecovery.applied, 2);
  assert.equal(recovered.snapshot()[0].epoch, 10);
  assert.ok(!existsSync(jp));
  // Divergent advance -> open throws CONFLICT, journal kept intact.
  stores.forEach((st) => st.load());
  prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
    state: guardStateOf(20 + i),
    expectedChecksum: stores[i].checksum() })),
    { journalPath: jp, lock: LOCK });
  createReleaseAuditStateFileStore(paths[1]).save(guardStateOf(99));
  const diverged = paths.map((p) => readFileSync(p));
  assert.throws(() => openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], lock: LOCK, journalPath: jp }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  assert.ok(existsSync(jp));
  paths.forEach((p, i) => assert.deepEqual(readFileSync(p), diverged[i]));
  writeFileSync(jp, '{"torn"');
  assert.throws(() => openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], lock: LOCK, journalPath: jp }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.throws(() => openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], journalPath: 42 }), TypeError);
  // Attester: absent journal -> recovered:false, normal snapshot.
  const cosigner = generateKeyPairSync('ed25519');
  const attester = openReleaseAuditAttesterFile(
    { statePath: join(d, 'attester.json'), cosigner, lock: LOCK,
      journalPath: join(d, 'absent.journal') });
  assert.equal(attester.journalRecovery.recovered, false);
  assert.deepEqual(attester.snapshot(), { epoch: null, attested: 0 });
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized journal crash-reopen invariant 100', () => {
  let s = 20281434 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir(), jp = join(d, 'tx.journal');
    const n = 2 + Math.floor(rand() * 2); // guard + 1..2 others
    const prefix = Math.floor(rand() * (n + 1));
    const base = Math.floor(rand() * 40);
    const paths = Array.from({ length: n }, (_, i) =>
      join(d, i === 0 ? 'guard.json' : `s${i}.json`));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(guardStateOf(base + i)));
    prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
      state: guardStateOf(base + 10 + i),
      expectedChecksum: stores[i].checksum() })),
      { journalPath: jp, lock: LOCK });
    for (let i = 0; i < prefix; i++) // simulated crash prefix
      createReleaseAuditStateFileStore(paths[i])
        .save(guardStateOf(base + 10 + i));
    const g = openReleaseAuditFreshnessGuardFile(
      { statePath: paths[0], lock: LOCK, journalPath: jp });
    if (g.snapshot()[0].epoch === base + 10 && !existsSync(jp) &&
        g.journalRecovery.applied === n - prefix &&
        g.journalRecovery.alreadyApplied === prefix &&
        paths.every((p, i) => createReleaseAuditStateFileStore(p)
          .load().operators[0].epoch === base + 10 + i)) ok++;
  }
  console.log('witness-release-audit-state-journal-reopen',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 13: journal recovery on guard/attester resync ---
test('controls: recovery-on-resync opt-in, divergent poisons', () => {
  const d = dir(), jp = join(d, 'tx.journal');
  const paths = ['guard.json', 'other.json'].map((n) => join(d, n));
  const stores = paths.map((p) =>
    createReleaseAuditStateFileStore(p, { lock: LOCK }));
  stores.forEach((st, i) => st.save(guardStateOf(i + 1)));
  const plain = openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], lock: LOCK });
  const configured = openReleaseAuditFreshnessGuardFile(
    { statePath: paths[0], lock: LOCK, journalPath: jp });
  assert.equal(configured.journalRecovery.recovered, false);
  prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
    state: guardStateOf(10 + i),
    expectedChecksum: stores[i].checksum() })),
    { journalPath: jp, lock: LOCK });
  // Crash prefix: only the other file renamed.
  createReleaseAuditStateFileStore(paths[1]).save(guardStateOf(11));
  // Default intact: plain resync loads old epoch, journal kept.
  plain.resync();
  assert.equal(plain.snapshot()[0].epoch, 1);
  assert.ok(existsSync(jp));
  // Opt-in: configured resync recovers first, loads target.
  configured.resync();
  assert.equal(configured.snapshot()[0].epoch, 10);
  assert.equal(configured.journalRecovery.applied, 1);
  assert.equal(configured.journalRecovery.alreadyApplied, 1);
  assert.ok(!existsSync(jp));
  // Divergent advance -> resync CONFLICT, kept, snapshot, poisoned.
  stores.forEach((st) => st.load());
  prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
    state: guardStateOf(20 + i),
    expectedChecksum: stores[i].checksum() })),
    { journalPath: jp, lock: LOCK });
  createReleaseAuditStateFileStore(paths[1]).save(guardStateOf(99));
  assert.throws(() => configured.resync(),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  assert.ok(existsSync(jp));
  assert.equal(configured.snapshot()[0].epoch, 10);
  assert.throws(() => configured.persist(),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  // Attester resync recovers a journal over other files.
  const d2 = dir(), jp2 = join(d2, 'tx.journal');
  const others = ['a.json', 'b.json'].map((n) => join(d2, n));
  const ostores = others.map((p) =>
    createReleaseAuditStateFileStore(p, { lock: LOCK }));
  ostores.forEach((st, i) => st.save(guardStateOf(i + 1)));
  const attester = openReleaseAuditAttesterFile(
    { statePath: join(d2, 'attester.json'),
      cosigner: generateKeyPairSync('ed25519'), lock: LOCK,
      journalPath: jp2 });
  attester.persist();
  prepareReleaseAuditStateJournal(others.map((p, i) => ({ path: p,
    state: guardStateOf(10 + i),
    expectedChecksum: ostores[i].checksum() })),
    { journalPath: jp2, lock: LOCK });
  attester.resync();
  assert.equal(attester.journalRecovery.applied, 2);
  assert.ok(!existsSync(jp2));
  assert.deepEqual(attester.snapshot(), { epoch: null, attested: 0 });
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized journal crash-resync invariant 100', () => {
  let s = 20281435 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir(), jp = join(d, 'tx.journal');
    const n = 2 + Math.floor(rand() * 2); // guard + 1..2 others
    const prefix = Math.floor(rand() * (n + 1));
    const base = Math.floor(rand() * 40);
    const paths = Array.from({ length: n }, (_, i) =>
      join(d, i === 0 ? 'guard.json' : `s${i}.json`));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(guardStateOf(base + i)));
    const g = openReleaseAuditFreshnessGuardFile(
      { statePath: paths[0], lock: LOCK, journalPath: jp });
    prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
      state: guardStateOf(base + 10 + i),
      expectedChecksum: stores[i].checksum() })),
      { journalPath: jp, lock: LOCK });
    for (let i = 0; i < prefix; i++) // simulated crash prefix
      createReleaseAuditStateFileStore(paths[i])
        .save(guardStateOf(base + 10 + i));
    g.resync();
    if (g.snapshot()[0].epoch === base + 10 && !existsSync(jp) &&
        g.journalRecovery.applied === n - prefix &&
        g.journalRecovery.alreadyApplied === prefix &&
        paths.every((p, i) => createReleaseAuditStateFileStore(p)
          .load().operators[0].epoch === base + 10 + i)) ok++;
  }
  console.log('witness-release-audit-state-journal-resync',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 14: journal recovery before epoch-anchor refresh ---
const anchorStateOf = (signer, epoch, count) =>
  createReleaseAuditEpochAnchorCheckpoint(
    { signer, subject: 'op', epoch, count });

test('controls: recovery before anchor refresh opt-in', () => {
  const signer = generateKeyPairSync('ed25519');
  const setup = () => {
    const d = dir(), jp = join(d, 'tx.journal');
    const anchorPath = join(d, 'anchor.json');
    const other = join(d, 'other.json');
    const astore = createReleaseAuditStateFileStore(anchorPath,
      { lock: LOCK });
    const ostore = createReleaseAuditStateFileStore(other,
      { lock: LOCK });
    astore.save(anchorStateOf(signer, 1, 1));
    ostore.save(guardStateOf(1));
    prepareReleaseAuditStateJournal([
      { path: anchorPath, state: anchorStateOf(signer, 10, 2),
        expectedChecksum: astore.checksum() },
      { path: other, state: guardStateOf(10),
        expectedChecksum: ostore.checksum() }],
      { journalPath: jp, lock: LOCK });
    return { d, jp, anchorPath, other };
  };
  // Default intact: refresh without journalPath uses old floor 1.
  let x = setup();
  let r = refreshReleaseAuditEpochAnchorFile({ anchorPath: x.anchorPath,
    signer, subject: 'op', epoch: 5, count: 1, lock: LOCK });
  assert.equal(r.updated, true);
  assert.equal(r.journalRecovery, null);
  assert.ok(existsSync(x.jp));
  // Opt-in: recovery lands floor 10, refresh to 5 is a downgrade.
  x = setup();
  assert.throws(() => refreshReleaseAuditEpochAnchorFile(
    { anchorPath: x.anchorPath, signer, subject: 'op', epoch: 5,
      count: 1, lock: LOCK, journalPath: x.jp }),
    (e) => e?.code === 'ZION_WITNESS_ANCHOR_DOWNGRADE');
  assert.ok(!existsSync(x.jp));
  assert.equal(createReleaseAuditStateFileStore(x.anchorPath)
    .load().epoch, 10);
  // Divergent advance -> CONFLICT, journal kept, anchor identical.
  x = setup();
  createReleaseAuditStateFileStore(x.other).save(guardStateOf(99));
  const before = readFileSync(x.anchorPath);
  assert.throws(() => refreshReleaseAuditEpochAnchorFile(
    { anchorPath: x.anchorPath, signer, subject: 'op', epoch: 12,
      count: 1, lock: LOCK, journalPath: x.jp }),
    (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT');
  assert.ok(existsSync(x.jp));
  assert.deepEqual(readFileSync(x.anchorPath), before);
  assert.throws(() => refreshReleaseAuditEpochAnchorFile(
    { anchorPath: x.anchorPath, signer, subject: 'op', epoch: 12,
      count: 1, journalPath: 42 }), TypeError);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized journal crash-refresh invariant 100', () => {
  const signer = generateKeyPairSync('ed25519');
  let s = 20281436 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir(), jp = join(d, 'tx.journal');
    const n = 2 + Math.floor(rand() * 2); // anchor + 1..2 others
    const prefix = Math.floor(rand() * (n + 1));
    const base = Math.floor(rand() * 40);
    const delta = Math.floor(rand() * 4); // 0..3 above journal floor
    const countDelta = Math.floor(rand() * 3);
    const anchorPath = join(d, 'anchor.json');
    const paths = [anchorPath, ...Array.from({ length: n - 1 },
      (_, i) => join(d, `s${i}.json`))];
    const targets = paths.map((p, i) => i === 0
      ? anchorStateOf(signer, base + 10, 2)
      : guardStateOf(base + 10 + i));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(i === 0
      ? anchorStateOf(signer, base, 1) : guardStateOf(base + i)));
    prepareReleaseAuditStateJournal(paths.map((p, i) => ({ path: p,
      state: targets[i], expectedChecksum: stores[i].checksum() })),
      { journalPath: jp, lock: LOCK });
    for (let i = 0; i < prefix; i++) // simulated crash prefix
      createReleaseAuditStateFileStore(paths[i]).save(targets[i]);
    const r = refreshReleaseAuditEpochAnchorFile({ anchorPath, signer,
      subject: 'op', epoch: base + 10 + delta, count: 2 + countDelta,
      lock: LOCK, journalPath: jp });
    const anchor = createReleaseAuditStateFileStore(anchorPath).load();
    if (!existsSync(jp) &&
        r.journalRecovery.applied === n - prefix &&
        r.journalRecovery.alreadyApplied === prefix &&
        r.updated === !(delta === 0 && countDelta === 0) &&
        anchor.epoch === base + 10 + delta &&
        anchor.count === 2 + countDelta &&
        paths.slice(1).every((p, i) =>
          createReleaseAuditStateFileStore(p)
            .load().operators[0].epoch === base + 11 + i)) ok++;
  }
  console.log('witness-release-audit-state-journal-refresh',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});

// --- Cycle 15: follower wait-for-journal-clear ---
import { waitForReleaseAuditStateJournalClear }
  from '../src/witness-release-audit-state-file-experimental.js';

test('controls: wait-for-journal-clear child recovery, corrupt',
  async () => {
    const d = dir(), jp = join(d, 'tx.journal');
    const paths = ['a.json', 'b.json'].map((n) => join(d, n));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(stateOf(i + 1)));
    const prepared = prepareReleaseAuditStateJournal(
      paths.map((p, i) => ({ path: p, state: stateOf(10 + i),
        expectedChecksum: stores[i].checksum() })),
      { journalPath: jp, lock: LOCK });
    const manifest = prepared.entries.map((e) =>
      ({ path: e.path, checksum: e.checksum }));
    // All at target but journal pending: NOT ready (distinguishing).
    paths.forEach((p, i) =>
      createReleaseAuditStateFileStore(p).save(stateOf(10 + i)));
    let r = waitForReleaseAuditStateJournalClear(jp,
      { manifest, timeoutMs: 60, intervalMs: 5 });
    assert.deepEqual({ ready: r.ready, journalPending: r.journalPending,
      pending: [...r.pending] },
      { ready: false, journalPending: true, pending: [] });
    // Child recovers after ~300ms: ready only once journal clears.
    const mod = pathToFileURL(join(process.cwd(),
      'src/witness-release-audit-state-file-experimental.js')).href;
    const child = spawn(process.execPath, ['--input-type=module', '-e', `
      import { recoverReleaseAuditStateJournal }
        from ${JSON.stringify(mod)};
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300);
      recoverReleaseAuditStateJournal(process.argv[1],
        { lock: { timeoutMs: 10000 } });`, jp], { stdio: 'ignore' });
    const t0 = Date.now();
    r = waitForReleaseAuditStateJournalClear(jp,
      { manifest, timeoutMs: 10000, intervalMs: 25 });
    assert.equal(r.ready, true);
    assert.equal(r.journalPending, false);
    assert.ok(Date.now() - t0 >= 250, 'must not wake while pending');
    assert.deepEqual(r.states.map((x) => x.state.operators[0].epoch),
      [10, 11]);
    await new Promise((res) => child.on('close', res));
    r = waitForReleaseAuditStateJournalClear(jp, { timeoutMs: 60 });
    assert.deepEqual({ ready: r.ready, states: [...r.states] },
      { ready: true, states: [] });
    writeFileSync(jp, '{"torn"');
    assert.throws(() => waitForReleaseAuditStateJournalClear(jp,
      { timeoutMs: 60 }),
      (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
    for (const bad of [{ manifest: [{ path: jp, checksum: null }] },
        { manifest: [{ path: paths[0], checksum: null },
          { path: paths[0], checksum: null }] },
        { manifest: [{ path: paths[0], checksum: 'no' }] },
        { manifest: [] }, { timeoutMs: -1 }])
      assert.throws(() => waitForReleaseAuditStateJournalClear(jp, bad),
        TypeError);
  });

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized wait-for-journal-clear invariant 100', () => {
  let s = 20281437 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const modes = [0, 0, 0]; const T = 100;
  for (let t = 0; t < T; t++) {
    const d = dir(), jp = join(d, 'tx.journal');
    const n = 2 + Math.floor(rand() * 3); // 2..4 files
    const mode = Math.floor(rand() * 3); modes[mode]++;
    const base = Math.floor(rand() * 40);
    const paths = Array.from({ length: n }, (_, i) =>
      join(d, `s${i}.json`));
    const stores = paths.map((p) =>
      createReleaseAuditStateFileStore(p, { lock: LOCK }));
    stores.forEach((st, i) => st.save(stateOf(base + i)));
    const prepared = prepareReleaseAuditStateJournal(
      paths.map((p, i) => ({ path: p, state: stateOf(base + 10 + i),
        expectedChecksum: stores[i].checksum() })),
      { journalPath: jp, lock: LOCK });
    const manifest = prepared.entries.map((e) =>
      ({ path: e.path, checksum: e.checksum }));
    const atTarget = paths.map(() => mode !== 2 || rand() < 0.5);
    if (mode === 2 && atTarget.every(Boolean)) atTarget[0] = false;
    if (mode === 0) recoverReleaseAuditStateJournal(jp, { lock: LOCK });
    else atTarget.forEach((yes, i) => { if (yes)
      createReleaseAuditStateFileStore(paths[i])
        .save(stateOf(base + 10 + i)); });
    const r = waitForReleaseAuditStateJournalClear(jp,
      { manifest, timeoutMs: 40, intervalMs: 5 });
    if (mode === 0) {
      if (r.ready && !r.journalPending && Object.isFrozen(r) &&
          r.states.every((x, i) =>
            x.state.operators[0].epoch === base + 10 + i)) ok++;
    } else if (!r.ready && r.journalPending && Object.isFrozen(r) &&
        JSON.stringify(r.pending) === JSON.stringify(
          paths.filter((_, i) => !atTarget[i]))) ok++;
  }
  console.log('witness-release-audit-state-journal-clear-wait',
    JSON.stringify({ invariantOk: ok, trials: T, modes }));
  assert.equal(ok, T);
});
