
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochHelloRetryGuard } from '../src/epoch-hello-retry-guard.js';

const BEGIN = { offeredGroups: [29, 23, 24], keyShareGroups: [29], cipherSuites: [4865, 4866] };
const on = (opts = {}) => new EpochHelloRetryGuard({ enabled: true, ...opts });
const begun = (opts) => {
  const g = on(opts);
  assert.equal(g.begin(structuredClone(BEGIN)).admitted, true);
  return g;
};

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochHelloRetryGuard();
  assert.equal(g.begin(structuredClone(BEGIN)).admitted, true);
  assert.equal(g.noteHelloRetry({ selectedGroup: 99, cookieBytes: 60000, cipherSuite: 1 }).admitted, true);
  assert.equal(g.noteSecondClientHello({ offeredGroups: [1], keyShareGroups: [], cookieBytes: 0 }).admitted, true);
  assert.equal(g.noteServerHello({ selectedGroup: 99, cipherSuite: 1 }).admitted, true);
  assert.throws(() => g.reset());
  assert.deepEqual(g.snapshot(), {
    enabled: false, begun: false, retried: false, retryPending: false,
    secondHelloSent: false, completed: false,
    counters: { begun: 0, retries: 0, secondHellos: 0, completed: 0, denials: 0 },
  });
});

test('constructor validation', () => {
  assert.throws(() => new EpochHelloRetryGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochHelloRetryGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochHelloRetryGuard({ maxGroups: 0 }), TypeError);
  assert.throws(() => new EpochHelloRetryGuard({ maxCookieBytes: 65536 }), TypeError);
  assert.throws(() => new EpochHelloRetryGuard(null), TypeError);
});

test('happy path with group+cookie retry', () => {
  const g = begun();
  const r = g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 32, cipherSuite: 4866 });
  assert.deepEqual(r, { admitted: true, mustEchoCookie: true, mustSendKeyShare: true });
  assert.equal(g.snapshot().retryPending, true);
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [24, 29, 23], keyShareGroups: [23], cookieBytes: 32 }).admitted, true);
  assert.deepEqual(g.noteServerHello({ selectedGroup: 23, cipherSuite: 4866 }),
    { admitted: true, retried: true });
  const s = g.snapshot();
  assert.deepEqual([s.begun, s.retried, s.retryPending, s.secondHelloSent, s.completed],
    [true, true, false, true, true]);
  assert.deepEqual(s.counters, { begun: 1, retries: 1, secondHellos: 1, completed: 1, denials: 0 });
});

test('happy path without retry; group must have a key share', () => {
  const g = begun();
  assert.deepEqual(g.noteServerHello({ selectedGroup: 23, cipherSuite: 4865 }),
    { admitted: false, reason: 'group-without-key-share' });
  assert.deepEqual(g.noteServerHello({ selectedGroup: 29, cipherSuite: 4865 }),
    { admitted: true, retried: false });
  assert.equal(g.noteServerHello({ selectedGroup: 29, cipherSuite: 4865 }).reason, 'already-completed');
  assert.equal(g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 0, cipherSuite: 4865 }).reason,
    'hello-retry-after-server-hello');
});

test('cookie-only retry: shares resent unchanged, final group from original shares', () => {
  const g = begun();
  assert.deepEqual(g.noteHelloRetry({ selectedGroup: null, cookieBytes: 16, cipherSuite: 4865 }),
    { admitted: true, mustEchoCookie: true, mustSendKeyShare: false });
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23, 24], keyShareGroups: [], cookieBytes: 16 }).reason, 'key-share-mismatch');
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23, 24], keyShareGroups: [29], cookieBytes: 16 }).admitted, true);
  assert.equal(g.noteServerHello({ selectedGroup: 23, cipherSuite: 4865 }).reason,
    'group-without-key-share');
  assert.equal(g.noteServerHello({ selectedGroup: 29, cipherSuite: 4866 }).reason,
    'cipher-changed-after-retry');
  assert.equal(g.noteServerHello({ selectedGroup: 29, cipherSuite: 4865 }).admitted, true);
});

test('hello-retry denials are unmutated and ordered', () => {
  const g = on();
  assert.equal(g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 0, cipherSuite: 4865 }).reason, 'not-begun');
  g.begin(structuredClone(BEGIN));
  assert.equal(g.begin(structuredClone(BEGIN)).reason, 'already-begun');
  assert.equal(g.noteHelloRetry({ selectedGroup: null, cookieBytes: 0, cipherSuite: 4865 }).reason,
    'empty-hello-retry');
  assert.equal(g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 0, cipherSuite: 9999 }).reason,
    'cipher-not-offered');
  assert.equal(g.noteHelloRetry({ selectedGroup: 99, cookieBytes: 0, cipherSuite: 4865 }).reason,
    'group-not-offered');
  assert.equal(g.noteHelloRetry({ selectedGroup: 29, cookieBytes: 0, cipherSuite: 4865 }).reason,
    'group-already-shared');
  assert.equal(g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 4097, cipherSuite: 4865 }).reason,
    'cookie-too-large');
  const s = g.snapshot();
  assert.deepEqual([s.retried, s.retryPending, s.counters.retries], [false, false, 0]);
  // boundary cookie admitted after all those denials
  assert.equal(g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 4096, cipherSuite: 4865 }).admitted, true);
  assert.equal(g.noteHelloRetry({ selectedGroup: 24, cookieBytes: 0, cipherSuite: 4865 }).reason,
    'second-hello-retry');
});

test('second-hello and server-hello denials', () => {
  const g = begun();
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23, 24], keyShareGroups: [29], cookieBytes: 0 }).reason, 'no-retry-pending');
  g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 8, cipherSuite: 4865 });
  assert.equal(g.noteServerHello({ selectedGroup: 23, cipherSuite: 4865 }).reason,
    'server-hello-before-retry-hello');
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23], keyShareGroups: [23], cookieBytes: 8 }).reason, 'offered-groups-changed');
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23, 24], keyShareGroups: [23, 29], cookieBytes: 8 }).reason, 'key-share-mismatch');
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23, 24], keyShareGroups: [23], cookieBytes: 7 }).reason, 'cookie-mismatch');
  assert.equal(g.snapshot().retryPending, true); // denials unmutated
  assert.equal(g.noteSecondClientHello(
    { offeredGroups: [29, 23, 24], keyShareGroups: [23], cookieBytes: 8 }).admitted, true);
  assert.equal(g.noteServerHello({ selectedGroup: 24, cipherSuite: 4865 }).reason,
    'group-changed-after-retry');
  assert.equal(g.noteServerHello({ selectedGroup: 23, cipherSuite: 4866 }).reason,
    'cipher-changed-after-retry');
  assert.equal(g.noteServerHello({ selectedGroup: 23, cipherSuite: 4865 }).admitted, true);
});

test('invalid shape throws unmutated', () => {
  const g = begun();
  assert.throws(() => g.begin({ offeredGroups: [29], keyShareGroups: [], cipherSuites: [1], x: 1 }), TypeError);
  assert.throws(() => g.noteHelloRetry({ selectedGroup: 0, cookieBytes: 0, cipherSuite: 4865 }), TypeError);
  assert.throws(() => g.noteHelloRetry({ selectedGroup: 23, cookieBytes: -1, cipherSuite: 4865 }), TypeError);
  assert.throws(() => g.noteServerHello({ selectedGroup: 29 }), TypeError);
  const h = on();
  assert.throws(() => h.begin({ offeredGroups: [29, 29], keyShareGroups: [], cipherSuites: [4865] }), TypeError);
  assert.throws(() => h.begin({ offeredGroups: [29], keyShareGroups: [23], cipherSuites: [4865] }), TypeError);
  assert.throws(() => h.begin({ offeredGroups: [], keyShareGroups: [], cipherSuites: [4865] }), TypeError);
  assert.equal(h.snapshot().begun, false);
  assert.equal(g.snapshot().counters.denials, 0);
});

test('custom caps and reset', () => {
  const g = begun({ maxCookieBytes: 0 });
  assert.equal(g.noteHelloRetry({ selectedGroup: null, cookieBytes: 1, cipherSuite: 4865 }).reason,
    'cookie-too-large');
  assert.equal(g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 0, cipherSuite: 4865 }).admitted, true);
  g.reset();
  const s = g.snapshot();
  assert.deepEqual([s.begun, s.retried, s.counters.begun, s.counters.denials], [false, false, 0, 0]);
  assert.equal(g.begin(structuredClone(BEGIN)).admitted, true);
});

test('snapshot exposes counts/flags only', () => {
  const g = begun();
  g.noteHelloRetry({ selectedGroup: 23, cookieBytes: 8, cipherSuite: 4865 });
  const json = JSON.stringify(g.snapshot());
  for (const id of ['29', '23', '4865']) assert.ok(!json.includes(id), `leaked ${id}`);
});

// Independent plain-object model of the same contract.
function makeModel(maxCookieBytes) {
  return {
    offered: null, shares: null, ciphers: null, retry: null,
    pending: false, second: false, done: false,
    counters: { begun: 0, retries: 0, secondHellos: 0, completed: 0, denials: 0 },
    deny(r) { this.counters.denials += 1; return { admitted: false, reason: r }; },
    begin(i) {
      if (this.offered) return this.deny('already-begun');
      this.offered = i.offeredGroups; this.shares = i.keyShareGroups; this.ciphers = i.cipherSuites;
      this.counters.begun += 1; return { admitted: true };
    },
    hrr(i) {
      if (!this.offered) return this.deny('not-begun');
      if (this.done) return this.deny('hello-retry-after-server-hello');
      if (this.retry) return this.deny('second-hello-retry');
      if (i.selectedGroup === null && i.cookieBytes === 0) return this.deny('empty-hello-retry');
      if (!this.ciphers.includes(i.cipherSuite)) return this.deny('cipher-not-offered');
      if (i.selectedGroup !== null && !this.offered.includes(i.selectedGroup)) return this.deny('group-not-offered');
      if (i.selectedGroup !== null && this.shares.includes(i.selectedGroup)) return this.deny('group-already-shared');
      if (i.cookieBytes > maxCookieBytes) return this.deny('cookie-too-large');
      this.retry = i; this.pending = true; this.counters.retries += 1;
      return { admitted: true, mustEchoCookie: i.cookieBytes > 0, mustSendKeyShare: i.selectedGroup !== null };
    },
    secondHello(i) {
      const eq = (a, b) => a.length === b.length && a.every((x) => b.includes(x));
      if (!this.pending) return this.deny('no-retry-pending');
      if (!eq(i.offeredGroups, this.offered)) return this.deny('offered-groups-changed');
      const want = this.retry.selectedGroup === null ? this.shares : [this.retry.selectedGroup];
      if (!eq(i.keyShareGroups, want)) return this.deny('key-share-mismatch');
      if (i.cookieBytes !== this.retry.cookieBytes) return this.deny('cookie-mismatch');
      this.pending = false; this.second = true; this.counters.secondHellos += 1;
      return { admitted: true };
    },
    serverHello(i) {
      if (!this.offered) return this.deny('not-begun');
      if (this.done) return this.deny('already-completed');
      if (this.pending) return this.deny('server-hello-before-retry-hello');
      if (!this.ciphers.includes(i.cipherSuite)) return this.deny('cipher-not-offered');
      if (!this.offered.includes(i.selectedGroup)) return this.deny('group-not-offered');
      if (this.retry) {
        if (i.cipherSuite !== this.retry.cipherSuite) return this.deny('cipher-changed-after-retry');
        if (this.retry.selectedGroup !== null && i.selectedGroup !== this.retry.selectedGroup) {
          return this.deny('group-changed-after-retry');
        }
        if (this.retry.selectedGroup === null && !this.shares.includes(i.selectedGroup)) {
          return this.deny('group-without-key-share');
        }
      } else if (!this.shares.includes(i.selectedGroup)) return this.deny('group-without-key-share');
      this.done = true; this.counters.completed += 1;
      return { admitted: true, retried: this.retry !== null };
    },
    reset() {
      Object.assign(this, {
        offered: null, shares: null, ciphers: null, retry: null,
        pending: false, second: false, done: false,
        counters: { begun: 0, retries: 0, secondHellos: 0, completed: 0, denials: 0 },
      });
    },
    snapshot() {
      return {
        enabled: true, begun: this.offered !== null, retried: this.retry !== null,
        retryPending: this.pending, secondHelloSent: this.second, completed: this.done,
        counters: { ...this.counters },
      };
    },
  };
}

test('seeded randomized model, 30000 steps', () => {
  let seed = 0x75eed;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const g = on({ maxCookieBytes: 64 });
  const m = makeModel(64);
  const groups = [29, 23, 24, 99];
  const ciphers = [4865, 4866, 9999];
  const cookies = [0, 1, 8, 32, 64, 65, 4096];
  const seen = new Set();
  for (let step = 0; step < 30000; step += 1) {
    const op = rnd();
    let got; let want;
    if (op < 0.18) {
      const i = structuredClone(BEGIN);
      got = g.begin(i); want = m.begin(i);
    } else if (op < 0.48) {
      const i = {
        selectedGroup: pick([...groups, null]),
        cookieBytes: pick(cookies),
        cipherSuite: pick(ciphers),
      };
      got = g.noteHelloRetry(i); want = m.hrr(i);
    } else if (op < 0.72) {
      const i = {
        offeredGroups: pick([[29, 23, 24], [24, 23, 29], [29, 23], [29, 23, 24, 99]]),
        keyShareGroups: pick([[29], [23], [24], [], [23, 29]]),
        cookieBytes: pick(cookies),
      };
      got = g.noteSecondClientHello(i); want = m.secondHello(i);
    } else if (op < 0.95) {
      const i = { selectedGroup: pick(groups), cipherSuite: pick(ciphers) };
      got = g.noteServerHello(i); want = m.serverHello(i);
    } else {
      g.reset(); m.reset();
      got = { admitted: true }; want = { admitted: true };
    }
    seen.add(got.admitted ? 'admit' : got.reason);
    assert.deepEqual(got, want, `step ${step}`);
  }
  assert.deepEqual(g.snapshot(), m.snapshot());
  // every denial reason and admissions were exercised
  for (const r of ['admit', 'already-begun', 'not-begun', 'second-hello-retry',
    'empty-hello-retry', 'cipher-not-offered', 'group-not-offered',
    'group-already-shared', 'cookie-too-large', 'no-retry-pending',
    'offered-groups-changed', 'key-share-mismatch', 'cookie-mismatch',
    'server-hello-before-retry-hello', 'cipher-changed-after-retry',
    'group-changed-after-retry', 'group-without-key-share',
    'already-completed', 'hello-retry-after-server-hello']) {
    assert.ok(seen.has(r), `never exercised: ${r}`);
  }
});
