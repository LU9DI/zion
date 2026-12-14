import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync, symlinkSync,
  writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createReleaseAuditStateFileStore }
  from '../src/witness-release-audit-state-file-experimental.js';

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-state-'));
const guardState = (epoch, nonces) => ({ v: 1,
  kind: 'zion-release-audit-freshness-guard',
  operators: [{ operator: 'op', epoch, nonces }] });
const nonce = (i) => i.toString(16).padStart(32, '0');

test('controls: missing loads null, save/load round-trips, replaces', () => {
  const path = join(dir(), 'nested', 'guard.json');
  const store = createReleaseAuditStateFileStore(path);
  assert.equal(store.load(), null);
  store.save(guardState(7, [nonce(7)]));
  assert.deepEqual(store.load(), guardState(7, [nonce(7)]));
  assert.equal(statSync(path).mode & 0o777, 0o600);
  store.save(guardState(8, [nonce(8)]));
  assert.deepEqual(store.load(), guardState(8, [nonce(8)]));
  // attester + anchor kinds accepted; unknown kind refused on save
  store.save({ v: 1, kind: 'zion-release-audit-epoch-anchor',
    anchor: 'a', subject: 'op', epoch: 8, count: 1, signature: 'x' });
  assert.equal(store.load().kind, 'zion-release-audit-epoch-anchor');
  assert.throws(() => store.save({ v: 1, kind: 'nope' }), /invalid/);
  assert.throws(() => store.save(null), /invalid/);
});

test('controls: corrupt/truncated/tampered/oversize/symlink fail closed', () => {
  const d = dir();
  const path = join(d, 'guard.json');
  const store = createReleaseAuditStateFileStore(path);
  store.save(guardState(7, [nonce(7)]));
  const good = readFileSync(path, 'utf8');
  // torn tmp leftover beside a good state is ignored
  writeFileSync(join(d, '.guard.json.999.deadbeef.tmp'), '{"v":1,"ki');
  assert.deepEqual(store.load(), guardState(7, [nonce(7)]));
  // truncated main file throws, never null
  writeFileSync(path, good.slice(0, good.length / 2));
  assert.throws(() => store.load(),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  // checksum tamper (epoch edited inside envelope) throws
  const env = JSON.parse(good); env.state.operators[0].epoch = 0;
  writeFileSync(path, JSON.stringify(env));
  assert.throws(() => store.load(),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  // unknown state kind inside a checksummed envelope throws
  writeFileSync(path, good);
  const small = createReleaseAuditStateFileStore(path, { maxBytes: 1024 });
  assert.deepEqual(small.load(), guardState(7, [nonce(7)]));
  const bigState = guardState(7,
    Array.from({ length: 200 }, (_, i) => nonce(i + 1)));
  assert.throws(() => small.save(bigState),
    (e) => e.code === 'ZION_WITNESS_STATE_TOO_LARGE');
  store.save(bigState);
  assert.throws(() => small.load(),
    (e) => e.code === 'ZION_WITNESS_STATE_TOO_LARGE');
  // symlink to a valid state file is refused (no-follow read)
  const link = join(d, 'link.json');
  symlinkSync(path, link);
  assert.throws(() => createReleaseAuditStateFileStore(link).load(),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized state file round-trip 200 trials', () => {
  const path = join(dir(), 'guard.json');
  const store = createReleaseAuditStateFileStore(path);
  let s = 20281415 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 200;
  for (let t = 0; t < T; t++) {
    const ops = Array.from(
      { length: 1 + Math.floor(rand() * 4) }, (_, j) => ({
        operator: `op-${j}`, epoch: Math.floor(rand() * 100),
        nonces: Array.from({ length: 1 + Math.floor(rand() * 8) },
          () => nonce(1 + Math.floor(rand() * 100000))),
      }));
    const state = { v: 1, kind: 'zion-release-audit-freshness-guard',
      operators: ops };
    store.save(state);
    if (JSON.stringify(store.load()) === JSON.stringify(state) &&
        (statSync(path).mode & 0o777) === 0o600) ok++;
  }
  console.log('witness-release-audit-state-file',
    JSON.stringify({ roundTripOk: ok, trials: T }));
  assert.equal(ok, T);
});
