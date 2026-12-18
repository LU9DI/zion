
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochRetryGuard } from '../src/epoch-retry-guard.js';

const tok = (s) => Buffer.from(s, 'utf8');
const enabled = (extra = {}) => new EpochRetryGuard({ enabled: true, ...extra });

test('disabled by default: no state, reset throws, snapshot counts only', () => {
  const g = new EpochRetryGuard();
  assert.deepEqual(g.observeRetry({ token: tok('abc'), integrityTagVerified: true }),
    { status: 'disabled' });
  assert.deepEqual(g.observeServerPacket({ kind: 'initial' }), { status: 'disabled' });
  assert.deepEqual(g.noteOutgoingInitial({ token: null }), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const snap = g.snapshot();
  assert.equal(snap.enabled, false);
  assert.equal(snap.state, 'awaiting');
  assert.equal(snap.retriesAccepted, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochRetryGuard(null), TypeError);
  assert.throws(() => new EpochRetryGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochRetryGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochRetryGuard({ maxTokenBytes: 0 }), TypeError);
  assert.throws(() => new EpochRetryGuard({ maxTokenBytes: 16385 }), TypeError);
  assert.throws(() => new EpochRetryGuard({ maxDiscardedRetries: -1 }), TypeError);
  assert.throws(() => new EpochRetryGuard({ maxViolations: 0 }), TypeError);
  assert.throws(() => new EpochRetryGuard({ maxViolations: 1.5 }), TypeError);
});

test('happy path: tokenless Initial, Retry accepted, exact echo, established', () => {
  const g = enabled();
  assert.deepEqual(g.noteOutgoingInitial({ token: null }),
    { status: 'ok', tokenEchoed: false });
  assert.deepEqual(g.observeRetry({ token: tok('retry-token-1'), integrityTagVerified: true }),
    { status: 'accepted', tokenBytes: 13 });
  assert.deepEqual(g.noteOutgoingInitial({ token: tok('retry-token-1') }),
    { status: 'ok', tokenEchoed: true });
  assert.deepEqual(g.observeServerPacket({ kind: 'initial' }),
    { status: 'ok', state: 'established' });
  // Token may be dropped once established, but not altered.
  assert.deepEqual(g.noteOutgoingInitial({ token: null }),
    { status: 'ok', tokenEchoed: false });
  assert.deepEqual(g.noteOutgoingInitial({ token: tok('retry-token-1') }),
    { status: 'ok', tokenEchoed: true });
  const snap = g.snapshot();
  assert.equal(snap.retryAccepted, true);
  assert.equal(snap.retryTokenBytes, 13);
  assert.equal(snap.tokenEchoes, 2);
  assert.equal(snap.outgoingInitials, 4);
  assert.equal(snap.violations, 0);
});

test('duplicate and late Retry are discarded, not violations', () => {
  const g = enabled();
  g.observeRetry({ token: tok('aaa'), integrityTagVerified: true });
  assert.deepEqual(g.observeRetry({ token: tok('bbb'), integrityTagVerified: true }),
    { status: 'ignored', reason: 'duplicate-retry' });
  // The accepted token is unchanged by the discarded Retry.
  assert.equal(g.noteOutgoingInitial({ token: tok('aaa') }).status, 'ok');
  assert.equal(g.snapshot().violations, 0);
  assert.equal(g.snapshot().retriesDiscarded, 1);

  const h = enabled();
  h.observeServerPacket({ kind: 'initial' });
  assert.deepEqual(h.observeRetry({ token: tok('aaa'), integrityTagVerified: true }),
    { status: 'ignored', reason: 'retry-after-server-packet' });
  assert.equal(h.snapshot().retryAccepted, false);
  assert.equal(h.snapshot().violations, 0);
});

test('discard flood bound: crossing it is a violation, boundary exact', () => {
  const g = enabled({ maxDiscardedRetries: 2, maxViolations: 8 });
  g.observeServerPacket({ kind: 'handshake' });
  assert.equal(g.observeRetry({ token: tok('x'), integrityTagVerified: true }).status, 'ignored');
  assert.equal(g.observeRetry({ token: tok('x'), integrityTagVerified: true }).status, 'ignored');
  assert.deepEqual(g.observeRetry({ token: tok('x'), integrityTagVerified: true }),
    { status: 'denied', reason: 'retry-discard-flood' });
  const snap = g.snapshot();
  assert.equal(snap.retriesDiscarded, 2);
  assert.equal(snap.discardFloods, 1);
  assert.equal(snap.violations, 1);
});

test('unverified integrity / empty / oversized are violations, unmutated', () => {
  const g = enabled({ maxTokenBytes: 4 });
  assert.deepEqual(g.observeRetry({ token: tok('abc'), integrityTagVerified: false }),
    { status: 'denied', reason: 'retry-integrity-unverified' });
  assert.deepEqual(g.observeRetry({ token: tok(''), integrityTagVerified: true }),
    { status: 'denied', reason: 'empty-retry-token' });
  assert.deepEqual(g.observeRetry({ token: tok('abcde'), integrityTagVerified: true }),
    { status: 'denied', reason: 'retry-token-too-large' });
  const snap = g.snapshot();
  assert.equal(snap.state, 'awaiting');
  assert.equal(snap.retryAccepted, false);
  assert.equal(snap.integrityFailures, 1);
  assert.equal(snap.violations, 3);
  // A later well-formed Retry still succeeds (boundary: exactly max).
  assert.deepEqual(g.observeRetry({ token: tok('abcd'), integrityTagVerified: true }),
    { status: 'accepted', tokenBytes: 4 });
});

test('echo discipline: unexpected, missing and mismatched tokens denied', () => {
  const g = enabled();
  assert.deepEqual(g.noteOutgoingInitial({ token: tok('zzz') }),
    { status: 'denied', reason: 'unexpected-initial-token' });
  g.observeRetry({ token: tok('aaa'), integrityTagVerified: true });
  assert.deepEqual(g.noteOutgoingInitial({ token: null }),
    { status: 'denied', reason: 'retry-token-missing' });
  assert.deepEqual(g.noteOutgoingInitial({ token: tok('') }),
    { status: 'denied', reason: 'retry-token-missing' });
  assert.deepEqual(g.noteOutgoingInitial({ token: tok('aab') }),
    { status: 'denied', reason: 'retry-token-mismatch' });
  // Denials do not count as outgoing Initials.
  assert.equal(g.snapshot().outgoingInitials, 0);
  assert.equal(g.snapshot().violations, 4);
  assert.equal(g.noteOutgoingInitial({ token: tok('aaa') }).status, 'ok');
  g.observeServerPacket({ kind: 'application' });
  assert.deepEqual(g.noteOutgoingInitial({ token: tok('aab') }),
    { status: 'denied', reason: 'retry-token-mismatch' });
});

test('invalid shape throws and mutates nothing', () => {
  const g = enabled();
  const before = g.snapshot();
  assert.throws(() => g.observeRetry({ token: tok('a') }), TypeError);
  assert.throws(() => g.observeRetry({ token: 'a', integrityTagVerified: true }), TypeError);
  assert.throws(() => g.observeRetry({ token: null, integrityTagVerified: true }), TypeError);
  assert.throws(() => g.observeRetry(
    { token: tok('a'), integrityTagVerified: 'yes' }), TypeError);
  assert.throws(() => g.observeRetry(
    { token: tok('a'), integrityTagVerified: true, extra: 1 }), TypeError);
  assert.throws(() => g.observeServerPacket({ kind: 'retry' }), TypeError);
  assert.throws(() => g.observeServerPacket({}), TypeError);
  assert.throws(() => g.noteOutgoingInitial({}), TypeError);
  assert.throws(() => g.noteOutgoingInitial({ token: 'aaa' }), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('violation latch and reset to a fresh attempt', () => {
  const g = enabled({ maxViolations: 2 });
  g.observeRetry({ token: tok('a'), integrityTagVerified: false });
  assert.equal(g.snapshot().failed, false);
  g.observeRetry({ token: tok('a'), integrityTagVerified: false });
  assert.equal(g.snapshot().failed, true);
  assert.deepEqual(g.observeRetry({ token: tok('a'), integrityTagVerified: true }),
    { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.observeServerPacket({ kind: 'initial' }),
    { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.noteOutgoingInitial({ token: null }),
    { status: 'denied', reason: 'guard-failed' });
  assert.equal(g.snapshot().guardFailedDenied, 3);
  g.reset();
  const snap = g.snapshot();
  assert.equal(snap.failed, false);
  assert.equal(snap.state, 'awaiting');
  assert.equal(snap.violations, 0);
  assert.equal(g.observeRetry({ token: tok('a'), integrityTagVerified: true }).status,
    'accepted');
});

test('snapshot exposes no token or digest', () => {
  const g = enabled();
  g.observeRetry({ token: tok('super-secret-token'), integrityTagVerified: true });
  const json = JSON.stringify(g.snapshot());
  assert.ok(!json.includes('super-secret-token'));
  assert.ok(!/[0-9a-f]{64}/.test(json));
});

// Seeded randomized model: independent reimplementation of the
// state machine, compared on every result and snapshot counter.
test('seeded randomized model (40000 steps)', () => {
  let seed = 0x5eed66;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const MAX_TOKEN = 8;
  const MAX_DISCARD = 5;
  const MAX_VIOL = 4;
  const g = enabled({
    maxTokenBytes: MAX_TOKEN, maxDiscardedRetries: MAX_DISCARD, maxViolations: MAX_VIOL,
  });
  const tokens = [null, tok(''), tok('aaaa'), tok('bbbb'), tok('123456789')];
  const model = {
    state: 'awaiting', token: null, failed: false,
    accepted: 0, discarded: 0, floods: 0, integrity: 0,
    server: 0, outgoing: 0, echoes: 0, violations: 0, denied: 0,
  };
  const violate = (reason) => {
    model.violations += 1;
    if (reason === 'retry-discard-flood') model.floods += 1;
    if (reason === 'retry-integrity-unverified') model.integrity += 1;
    if (model.violations >= MAX_VIOL) model.failed = true;
    return { status: 'denied', reason };
  };
  const guardFailed = () => {
    model.denied += 1;
    return { status: 'denied', reason: 'guard-failed' };
  };
  const same = (a, b) => a !== null && b !== null && a.equals(b);

  for (let step = 0; step < 40000; step += 1) {
    const op = rand();
    let actual;
    let expected;
    if (op < 0.02) {
      g.reset();
      Object.assign(model, {
        state: 'awaiting', token: null, failed: false, accepted: 0, discarded: 0,
        floods: 0, integrity: 0, server: 0, outgoing: 0, echoes: 0,
        violations: 0, denied: 0,
      });
      continue;
    } else if (op < 0.42) {
      const token = pick(tokens.slice(1));
      const verified = rand() < 0.8;
      actual = g.observeRetry({ token, integrityTagVerified: verified });
      if (model.failed) expected = guardFailed();
      else if (model.state !== 'awaiting') {
        if (model.discarded >= MAX_DISCARD) expected = violate('retry-discard-flood');
        else {
          model.discarded += 1;
          expected = {
            status: 'ignored',
            reason: model.token !== null ? 'duplicate-retry' : 'retry-after-server-packet',
          };
        }
      } else if (!verified) expected = violate('retry-integrity-unverified');
      else if (token.length === 0) expected = violate('empty-retry-token');
      else if (token.length > MAX_TOKEN) expected = violate('retry-token-too-large');
      else {
        model.token = token;
        model.state = 'retry-accepted';
        model.accepted += 1;
        expected = { status: 'accepted', tokenBytes: token.length };
      }
    } else if (op < 0.62) {
      const kind = pick(['initial', 'handshake', 'application']);
      actual = g.observeServerPacket({ kind });
      if (model.failed) expected = guardFailed();
      else {
        model.server += 1;
        if (model.state === 'awaiting') model.state = 'server-seen';
        else if (model.state === 'retry-accepted') model.state = 'established';
        expected = { status: 'ok', state: model.state };
      }
    } else {
      const token = pick(tokens);
      actual = g.noteOutgoingInitial({ token });
      if (model.failed) expected = guardFailed();
      else {
        const present = token !== null && token.length > 0;
        if (model.token === null && present) expected = violate('unexpected-initial-token');
        else if (model.token !== null && !present && model.state === 'retry-accepted') {
          expected = violate('retry-token-missing');
        } else if (model.token !== null && present && !same(token, model.token)) {
          expected = violate('retry-token-mismatch');
        } else {
          if (model.token !== null && present) model.echoes += 1;
          model.outgoing += 1;
          expected = { status: 'ok', tokenEchoed: present && model.token !== null };
        }
      }
    }
    assert.deepEqual(actual, expected, `step ${step}`);
    const snap = g.snapshot();
    assert.equal(snap.state, model.state, `step ${step} state`);
    assert.equal(snap.failed, model.failed, `step ${step} failed`);
    assert.equal(snap.retryAccepted, model.token !== null, `step ${step} retryAccepted`);
    assert.equal(snap.retryTokenBytes, model.token === null ? 0 : model.token.length);
    assert.equal(snap.retriesAccepted, model.accepted);
    assert.equal(snap.retriesDiscarded, model.discarded);
    assert.equal(snap.discardFloods, model.floods);
    assert.equal(snap.integrityFailures, model.integrity);
    assert.equal(snap.serverPackets, model.server);
    assert.equal(snap.outgoingInitials, model.outgoing);
    assert.equal(snap.tokenEchoes, model.echoes);
    assert.equal(snap.violations, model.violations);
    assert.equal(snap.guardFailedDenied, model.denied);
  }
});
