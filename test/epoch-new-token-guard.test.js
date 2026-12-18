
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochNewTokenGuard } from '../src/epoch-new-token-guard.js';

const tok = (s) => Buffer.from(s, 'utf8');
const on = (opts = {}) => new EpochNewTokenGuard({ enabled: true, ...opts });

test('disabled by default: no state, reset throws', () => {
  const g = new EpochNewTokenGuard();
  assert.deepEqual(g.observeNewToken({ token: tok('a') }), { status: 'disabled' });
  assert.deepEqual(g.consume({ token: tok('a') }), { status: 'disabled' });
  assert.deepEqual(g.discard({ token: tok('a') }), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.storedTokens, 0);
  assert.equal(s.accepted, 0);
  assert.equal(s.violations, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochNewTokenGuard(null), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ peerRole: 'relay' }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ maxTokenBytes: 0 }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ maxTokens: 1.5 }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ maxStoredTokenBytes: -1 }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ maxDuplicateTokens: -1 }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ maxRetiredTombstones: -1 }), TypeError);
  assert.throws(() => new EpochNewTokenGuard({ maxViolations: 0 }), TypeError);
});

test('server issues, duplicates tolerated, consume retires', () => {
  const g = on();
  assert.deepEqual(g.observeNewToken({ token: tok('alpha') }),
    { status: 'accepted', duplicate: false });
  assert.deepEqual(g.observeNewToken({ token: tok('alpha') }),
    { status: 'accepted', duplicate: true });
  assert.deepEqual(g.observeNewToken({ token: tok('beta') }),
    { status: 'accepted', duplicate: false });
  let s = g.snapshot();
  assert.equal(s.storedTokens, 2);
  assert.equal(s.storedTokenBytes, 9);
  assert.equal(s.accepted, 2);
  assert.equal(s.duplicates, 1);
  assert.deepEqual(g.consume({ token: tok('alpha') }), { status: 'consumed' });
  s = g.snapshot();
  assert.equal(s.storedTokens, 1);
  assert.equal(s.storedTokenBytes, 4);
  assert.equal(s.retiredTombstones, 1);
  assert.equal(s.consumed, 1);
  // Re-issue of a retired token is a violation, unmutated.
  assert.deepEqual(g.observeNewToken({ token: tok('alpha') }),
    { status: 'denied', reason: 'token-reissued-after-retire' });
  assert.equal(g.snapshot().storedTokens, 1);
  assert.equal(g.snapshot().reissuedAfterRetire, 1);
});

test('client peer may not issue; direction checked first', () => {
  const g = on({ peerRole: 'client' });
  assert.deepEqual(g.observeNewToken({ token: tok('x') }),
    { status: 'denied', reason: 'wrong-direction' });
  // Even an empty/oversized token reports direction first.
  assert.deepEqual(g.observeNewToken({ token: tok('') }),
    { status: 'denied', reason: 'wrong-direction' });
  const s = g.snapshot();
  assert.equal(s.wrongDirection, 2);
  assert.equal(s.emptyToken, 0);
  assert.equal(s.storedTokens, 0);
});

test('empty and oversized tokens are violations, boundary ok', () => {
  const g = on({ maxTokenBytes: 4 });
  assert.deepEqual(g.observeNewToken({ token: tok('') }),
    { status: 'denied', reason: 'empty-token' });
  assert.deepEqual(g.observeNewToken({ token: tok('12345') }),
    { status: 'denied', reason: 'token-too-large' });
  assert.deepEqual(g.observeNewToken({ token: tok('1234') }),
    { status: 'accepted', duplicate: false });
  const s = g.snapshot();
  assert.equal(s.emptyToken, 1);
  assert.equal(s.tokenTooLarge, 1);
  assert.equal(s.storedTokenBytes, 4);
});

test('duplicate flood bound is per token', () => {
  const g = on({ maxDuplicateTokens: 2 });
  g.observeNewToken({ token: tok('a') });
  g.observeNewToken({ token: tok('b') });
  assert.equal(g.observeNewToken({ token: tok('a') }).duplicate, true);
  assert.equal(g.observeNewToken({ token: tok('a') }).duplicate, true);
  assert.deepEqual(g.observeNewToken({ token: tok('a') }),
    { status: 'denied', reason: 'duplicate-token-flood' });
  // Other token still has its own duplicate budget.
  assert.equal(g.observeNewToken({ token: tok('b') }).duplicate, true);
  assert.equal(g.snapshot().duplicateFlood, 1);
  assert.equal(g.snapshot().duplicates, 3);
});

test('capacity and stored-bytes bounds fail closed, never evict', () => {
  const g = on({ maxTokens: 2, maxStoredTokenBytes: 5 });
  g.observeNewToken({ token: tok('aa') });
  g.observeNewToken({ token: tok('bbb') });
  // Capacity is checked before stored bytes.
  assert.deepEqual(g.observeNewToken({ token: tok('c') }),
    { status: 'denied', reason: 'token-capacity-exceeded' });
  assert.equal(g.snapshot().storedTokens, 2);
  // Freeing one slot: a token that fits count but not bytes.
  assert.deepEqual(g.discard({ token: tok('bbb') }), { status: 'discarded' });
  assert.deepEqual(g.observeNewToken({ token: tok('cccc') }),
    { status: 'denied', reason: 'stored-bytes-exceeded' });
  assert.deepEqual(g.observeNewToken({ token: tok('ccc') }),
    { status: 'accepted', duplicate: false });
  const s = g.snapshot();
  assert.equal(s.capacityExceeded, 1);
  assert.equal(s.storedBytesExceeded, 1);
  assert.equal(s.storedTokenBytes, 5);
  assert.equal(s.discarded, 1);
});

test('retire unknown denied not violation; tombstone bound', () => {
  const g = on({ maxRetiredTombstones: 1 });
  assert.deepEqual(g.consume({ token: tok('ghost') }),
    { status: 'denied', reason: 'unknown-token' });
  g.observeNewToken({ token: tok('a') });
  g.observeNewToken({ token: tok('b') });
  assert.deepEqual(g.consume({ token: tok('a') }), { status: 'consumed' });
  assert.deepEqual(g.discard({ token: tok('b') }),
    { status: 'denied', reason: 'tombstone-capacity-exceeded' });
  const s = g.snapshot();
  assert.equal(s.retireDenied, 2);
  assert.equal(s.violations, 0);
  assert.equal(s.storedTokens, 1); // b stays stored
  // Retired again: now unknown (already tombstoned, not stored).
  assert.deepEqual(g.consume({ token: tok('a') }),
    { status: 'denied', reason: 'unknown-token' });
});

test('violation latch and reset', () => {
  const g = on({ maxViolations: 3 });
  g.observeNewToken({ token: tok('keep') });
  g.observeNewToken({ token: tok('') });
  g.observeNewToken({ token: tok('') });
  assert.equal(g.snapshot().failed, false);
  g.observeNewToken({ token: tok('') });
  assert.equal(g.snapshot().failed, true);
  assert.deepEqual(g.observeNewToken({ token: tok('new') }),
    { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.consume({ token: tok('keep') }),
    { status: 'denied', reason: 'guard-failed' });
  assert.equal(g.snapshot().guardFailedDenied, 2);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.failed, false);
  assert.equal(s.storedTokens, 0);
  assert.equal(s.violations, 0);
  assert.deepEqual(g.observeNewToken({ token: tok('keep') }),
    { status: 'accepted', duplicate: false });
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.observeNewToken({ token: tok('a') });
  const before = g.snapshot();
  assert.throws(() => g.observeNewToken(null), TypeError);
  assert.throws(() => g.observeNewToken({}), TypeError);
  assert.throws(() => g.observeNewToken({ token: tok('b'), extra: 1 }), TypeError);
  assert.throws(() => g.observeNewToken({ token: 'b' }), TypeError);
  assert.throws(() => g.observeNewToken({ token: [98] }), TypeError);
  assert.throws(() => g.consume({ token: 7 }), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot carries counts only, no token material', () => {
  const g = on();
  g.observeNewToken({ token: tok('secret-token-value') });
  const s = g.snapshot();
  assert.ok(!JSON.stringify(s).includes('secret'));
  for (const v of Object.values(s)) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean');
  }
});

test('plain Uint8Array accepted; equal bytes dedupe across views', () => {
  const g = on();
  assert.equal(g.observeNewToken({ token: new Uint8Array([1, 2, 3]) }).duplicate, false);
  assert.equal(g.observeNewToken({ token: Buffer.from([1, 2, 3]) }).duplicate, true);
  assert.equal(g.observeNewToken({ token: Buffer.from([1, 2, 4]) }).duplicate, false);
});

// Seeded randomized model: independent reimplementation of the
// documented rules, compared on every result and snapshot.
test('randomized model (40000 steps, both peer roles)', () => {
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed ^= seed << 13; seed >>>= 0;
    seed ^= seed >> 17;
    seed ^= seed << 5; seed >>>= 0;
    return seed / 4294967296;
  };
  const pool = ['', 'a', 'bb', 'ccc', 'dddd', 'eeeee', 'ff', 'ggg', 'hh'];
  for (const peerRole of ['server', 'client']) {
    const opts = {
      enabled: true, peerRole, maxTokenBytes: 4, maxTokens: 3,
      maxStoredTokenBytes: 7, maxDuplicateTokens: 2,
      maxRetiredTombstones: 3, maxViolations: 5,
    };
    const g = new EpochNewTokenGuard(opts);
    // Model state.
    let stored = new Map(); // value -> {bytes, duplicates}
    let storedBytes = 0;
    let retired = new Set();
    let failed = false;
    const c = {
      accepted: 0, duplicates: 0, consumed: 0, discarded: 0,
      retireDenied: 0, violations: 0, guardFailedDenied: 0,
      wrongDirection: 0, emptyToken: 0, tokenTooLarge: 0,
      reissuedAfterRetire: 0, duplicateFlood: 0,
      capacityExceeded: 0, storedBytesExceeded: 0,
    };
    const violate = (reason, key) => {
      c.violations += 1; c[key] += 1;
      if (c.violations >= opts.maxViolations) failed = true;
      return { status: 'denied', reason };
    };
    const modelObserve = (v) => {
      if (failed) { c.guardFailedDenied += 1; return { status: 'denied', reason: 'guard-failed' }; }
      if (peerRole !== 'server') return violate('wrong-direction', 'wrongDirection');
      if (v.length === 0) return violate('empty-token', 'emptyToken');
      if (v.length > opts.maxTokenBytes) return violate('token-too-large', 'tokenTooLarge');
      if (retired.has(v)) return violate('token-reissued-after-retire', 'reissuedAfterRetire');
      const e = stored.get(v);
      if (e) {
        if (e.duplicates >= opts.maxDuplicateTokens) {
          return violate('duplicate-token-flood', 'duplicateFlood');
        }
        e.duplicates += 1; c.duplicates += 1;
        return { status: 'accepted', duplicate: true };
      }
      if (stored.size >= opts.maxTokens) return violate('token-capacity-exceeded', 'capacityExceeded');
      if (storedBytes + v.length > opts.maxStoredTokenBytes) {
        return violate('stored-bytes-exceeded', 'storedBytesExceeded');
      }
      stored.set(v, { bytes: v.length, duplicates: 0 });
      storedBytes += v.length; c.accepted += 1;
      return { status: 'accepted', duplicate: false };
    };
    const modelRetire = (v, isConsume) => {
      if (failed) { c.guardFailedDenied += 1; return { status: 'denied', reason: 'guard-failed' }; }
      const e = stored.get(v);
      if (!e) { c.retireDenied += 1; return { status: 'denied', reason: 'unknown-token' }; }
      if (retired.size >= opts.maxRetiredTombstones) {
        c.retireDenied += 1;
        return { status: 'denied', reason: 'tombstone-capacity-exceeded' };
      }
      stored.delete(v); storedBytes -= e.bytes; retired.add(v);
      if (isConsume) c.consumed += 1; else c.discarded += 1;
      return { status: isConsume ? 'consumed' : 'discarded' };
    };
    for (let i = 0; i < 20000; i += 1) {
      const v = pool[Math.floor(rnd() * pool.length)];
      const op = rnd();
      let got; let want;
      if (op < 0.6) {
        got = g.observeNewToken({ token: tok(v) }); want = modelObserve(v);
      } else if (op < 0.8) {
        got = g.consume({ token: tok(v) }); want = modelRetire(v, true);
      } else if (op < 0.95) {
        got = g.discard({ token: tok(v) }); want = modelRetire(v, false);
      } else {
        g.reset();
        stored = new Map(); storedBytes = 0; retired = new Set(); failed = false;
        for (const k of Object.keys(c)) c[k] = 0;
        got = want = { status: 'reset' };
      }
      assert.deepEqual(got, want, `step ${i} role ${peerRole} op ${op} v ${JSON.stringify(v)}`);
      assert.deepEqual(g.snapshot(), {
        enabled: true, failed,
        storedTokens: stored.size, storedTokenBytes: storedBytes,
        retiredTombstones: retired.size, ...c,
      }, `snapshot step ${i} role ${peerRole}`);
    }
  }
});
