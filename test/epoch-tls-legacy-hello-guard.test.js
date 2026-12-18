
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochTlsLegacyHelloGuard,
} from '../src/epoch-tls-legacy-hello-guard.js';

const SID = 'a1'.repeat(32);
const SID2 = 'b2'.repeat(32);
const ch = (over = {}) => ({
  kind: 'client-hello',
  legacyVersion: 0x0303,
  sessionIdHex: SID,
  compressionMethods: [0],
  compressionMethod: null,
  randomClass: null,
  negotiatedVersion: null,
  ...over,
});
const sh = (over = {}) => ({
  kind: 'server-hello',
  legacyVersion: 0x0303,
  sessionIdHex: SID,
  compressionMethods: null,
  compressionMethod: 0,
  randomClass: 'normal',
  negotiatedVersion: 'tls13',
  ...over,
});
const hrr = (over = {}) =>
  sh({
    kind: 'hello-retry-request',
    randomClass: 'hello-retry-constant',
    ...over,
  });
const on = (over = {}) =>
  new EpochTlsLegacyHelloGuard({ enabled: true, ...over });

test('disabled by default admits everything, records nothing', () => {
  const g = new EpochTlsLegacyHelloGuard();
  assert.deepEqual(g.noteHello(sh()), { admitted: true, reason: null });
  assert.deepEqual(g.noteHello({ nonsense: 1 }), {
    admitted: true,
    reason: null,
  });
  assert.equal(g.snapshot().admissions, 0);
  assert.equal(g.snapshot().enabled, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochTlsLegacyHelloGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochTlsLegacyHelloGuard({ bogus: true }));
  assert.throws(() => new EpochTlsLegacyHelloGuard(null));
});

test('happy paths: direct, HRR retry, empty session id', () => {
  const g = on();
  assert.equal(g.noteHello(ch()).admitted, true);
  assert.equal(g.noteHello(sh()).admitted, true);
  assert.equal(g.snapshot().complete, true);

  const r = on({ requireNonEmptySessionId: true });
  assert.equal(r.noteHello(ch()).admitted, true);
  assert.equal(r.noteHello(hrr()).admitted, true);
  assert.equal(r.noteHello(ch()).admitted, true);
  assert.equal(r.noteHello(sh()).admitted, true);
  assert.equal(r.snapshot().clientHellos, 2);
  assert.equal(r.snapshot().helloRetrySeen, true);

  const e = on();
  assert.equal(e.noteHello(ch({ sessionIdHex: '' })).admitted, true);
  assert.equal(e.noteHello(sh({ sessionIdHex: '' })).admitted, true);
});

test('tls12 fallback only when opted in and sentinel-free', () => {
  const strict = on();
  strict.noteHello(ch());
  assert.equal(
    strict.noteHello(sh({ negotiatedVersion: 'tls12' })).reason,
    'negotiated-version-not-tls13',
  );
  const lax = on({ allowTls12Fallback: true });
  lax.noteHello(ch());
  assert.equal(
    lax.noteHello(
      sh({
        negotiatedVersion: 'tls12',
        randomClass: 'downgrade-sentinel-tls12',
      }),
    ).reason,
    'downgrade-sentinel-present',
  );
  assert.equal(
    lax.noteHello(sh({ negotiatedVersion: 'tls12' })).admitted,
    true,
  );
  assert.equal(lax.snapshot().tls12FallbackSeen, true);
});

test('denial table: every reason, unmutated', () => {
  // [setup events, bad event, reason, options]
  const cases = [
    [[], ch({ kind: 'bogus' }), 'unknown-kind'],
    [[], ch({ randomClass: 'normal' }), 'field-not-applicable'],
    [[ch()], sh({ compressionMethods: [0] }), 'field-not-applicable'],
    [[ch()], sh({ randomClass: 'weird' }), 'unknown-random-class'],
    [[ch()], sh({ negotiatedVersion: 'tls99' }),
      'unknown-negotiated-version'],
    [[ch(), sh()], ch(), 'handshake-already-complete'],
    [[ch()], ch(), 'duplicate-client-hello'],
    [[ch(), hrr(), ch()], ch(), 'duplicate-client-hello'],
    [[], hrr(), 'hello-retry-before-client-hello'],
    [[ch(), hrr()], hrr(), 'duplicate-hello-retry'],
    [[], sh(), 'server-hello-before-client-hello'],
    [[ch(), hrr()], sh(), 'server-hello-before-second-client-hello'],
    [[], ch({ legacyVersion: 0x0301 }), 'legacy-version-invalid'],
    [[ch()], sh({ legacyVersion: 0x0304 }), 'legacy-version-invalid'],
    [[], ch({ sessionIdHex: 'a1'.repeat(33) }), 'session-id-too-long'],
    [[], ch({ sessionIdHex: '' }), 'empty-session-id',
      { requireNonEmptySessionId: true }],
    [[ch(), hrr()], ch({ sessionIdHex: SID2 }), 'session-id-changed'],
    [[ch()], sh({ sessionIdHex: SID2 }), 'session-id-echo-mismatch'],
    [[ch()], hrr({ sessionIdHex: '' }), 'session-id-echo-mismatch'],
    [[], ch({ compressionMethods: [] }), 'compression-methods-empty'],
    [[], ch({ compressionMethods: [0, 1] }),
      'compression-not-null-only'],
    [[], ch({ compressionMethods: [1] }), 'compression-not-null-only'],
    [[ch()], sh({ compressionMethod: 1 }), 'compression-not-null'],
    [[ch()], hrr({ negotiatedVersion: 'tls12' }),
      'hello-retry-not-tls13'],
    [[ch()], hrr({ randomClass: 'normal' }),
      'hello-retry-random-invalid'],
    [[ch()], sh({ randomClass: 'hello-retry-constant' }),
      'server-hello-random-is-hello-retry'],
    [[ch()], sh({ randomClass: 'downgrade-sentinel-tls12' }),
      'downgrade-sentinel-present'],
    [[ch()], sh({
      negotiatedVersion: 'tls11-or-below',
      randomClass: 'downgrade-sentinel-tls11-or-below',
    }), 'downgrade-sentinel-present'],
    [[ch()], sh({ negotiatedVersion: 'tls11-or-below' }),
      'negotiated-version-too-old'],
    [[ch()], sh({ negotiatedVersion: 'tls12' }),
      'negotiated-version-not-tls13'],
  ];
  const seen = new Set();
  for (const [setup, bad, reason, opts] of cases) {
    const g = on(opts);
    for (const e of setup) assert.equal(g.noteHello(e).admitted, true);
    const before = g.snapshot();
    assert.deepEqual(g.noteHello(bad), { admitted: false, reason });
    const after = g.snapshot();
    assert.equal(after.denials, before.denials + 1);
    assert.deepEqual(
      { ...after, denials: before.denials },
      before,
      `denial ${reason} mutated state`,
    );
    seen.add(reason);
  }
  assert.equal(seen.size, 24);
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.noteHello(ch());
  const before = g.snapshot();
  const bads = [
    null,
    { kind: 'client-hello' },
    { ...ch(), extra: 1 },
    ch({ legacyVersion: '771' }),
    ch({ legacyVersion: 70000 }),
    ch({ sessionIdHex: 'ABC' }),
    ch({ sessionIdHex: 'zz' }),
    ch({ compressionMethods: 'null' }),
    ch({ compressionMethods: [256] }),
    sh({ compressionMethod: -1 }),
    sh({ randomClass: 3 }),
    sh({ negotiatedVersion: 13 }),
  ];
  for (const b of bads) assert.throws(() => g.noteHello(b), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores; snapshot leaks no session id or version', () => {
  const g = on();
  g.noteHello(ch());
  g.noteHello(hrr());
  const snap = g.snapshot();
  assert.equal(snap.sessionIdPinned, true);
  assert.ok(!JSON.stringify(snap).includes(SID));
  assert.ok(!JSON.stringify(snap).includes('771'));
  g.reset();
  assert.deepEqual(g.snapshot(), on().snapshot());
  assert.equal(g.noteHello(ch({ sessionIdHex: SID2 })).admitted, true);
});

// Independent plain-object model of the documented semantics.
function modelStep(m, e, opts) {
  const deny = (r) => {
    m.denials += 1;
    return { admitted: false, reason: r };
  };
  const kinds = ['client-hello', 'server-hello', 'hello-retry-request'];
  if (!kinds.includes(e.kind)) return deny('unknown-kind');
  const cli = e.kind === 'client-hello';
  if (cli) {
    if (e.compressionMethods === null || e.compressionMethod !== null ||
        e.randomClass !== null || e.negotiatedVersion !== null) {
      return deny('field-not-applicable');
    }
  } else if (e.compressionMethods !== null ||
      e.compressionMethod === null || e.randomClass === null ||
      e.negotiatedVersion === null) {
    return deny('field-not-applicable');
  }
  const rcs = ['normal', 'hello-retry-constant',
    'downgrade-sentinel-tls12', 'downgrade-sentinel-tls11-or-below'];
  if (!cli && !rcs.includes(e.randomClass)) {
    return deny('unknown-random-class');
  }
  if (!cli && !['tls13', 'tls12', 'tls11-or-below']
    .includes(e.negotiatedVersion)) {
    return deny('unknown-negotiated-version');
  }
  if (m.sh) return deny('handshake-already-complete');
  if (cli) {
    if (m.chs >= 2 || (m.chs === 1 && !m.hrr)) {
      return deny('duplicate-client-hello');
    }
  } else if (e.kind === 'hello-retry-request') {
    if (m.chs === 0) return deny('hello-retry-before-client-hello');
    if (m.hrr) return deny('duplicate-hello-retry');
  } else {
    if (m.chs === 0) return deny('server-hello-before-client-hello');
    if (m.hrr && m.chs < 2) {
      return deny('server-hello-before-second-client-hello');
    }
  }
  if (e.legacyVersion !== 0x0303) return deny('legacy-version-invalid');
  if (e.sessionIdHex.length > 64) return deny('session-id-too-long');
  if (cli) {
    if (opts.requireNonEmptySessionId && e.sessionIdHex === '') {
      return deny('empty-session-id');
    }
    if (m.chs === 1 && e.sessionIdHex !== m.sid) {
      return deny('session-id-changed');
    }
  } else if (e.sessionIdHex !== m.sid) {
    return deny('session-id-echo-mismatch');
  }
  if (cli) {
    if (e.compressionMethods.length === 0) {
      return deny('compression-methods-empty');
    }
    if (e.compressionMethods.length !== 1 ||
        e.compressionMethods[0] !== 0) {
      return deny('compression-not-null-only');
    }
  } else if (e.compressionMethod !== 0) {
    return deny('compression-not-null');
  }
  if (e.kind === 'hello-retry-request') {
    if (e.negotiatedVersion !== 'tls13') {
      return deny('hello-retry-not-tls13');
    }
    if (e.randomClass !== 'hello-retry-constant') {
      return deny('hello-retry-random-invalid');
    }
  } else if (e.kind === 'server-hello') {
    if (e.randomClass === 'hello-retry-constant') {
      return deny('server-hello-random-is-hello-retry');
    }
    if (e.randomClass !== 'normal') {
      return deny('downgrade-sentinel-present');
    }
    if (e.negotiatedVersion === 'tls11-or-below') {
      return deny('negotiated-version-too-old');
    }
    if (e.negotiatedVersion === 'tls12' && !opts.allowTls12Fallback) {
      return deny('negotiated-version-not-tls13');
    }
  }
  m.admissions += 1;
  if (cli) {
    if (m.chs === 0) m.sid = e.sessionIdHex;
    m.chs += 1;
  } else if (e.kind === 'hello-retry-request') m.hrr = true;
  else {
    m.sh = true;
    if (e.negotiatedVersion === 'tls12') m.fb = true;
  }
  return { admitted: true, reason: null };
}

test('seeded randomized model, 30000 steps, two configs', () => {
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const sids = [SID, SID2, '', 'c3'.repeat(16), 'd4'.repeat(33)];
  const reasons = new Set();
  let admissions = 0;
  for (const opts of [
    {},
    { requireNonEmptySessionId: true, allowTls12Fallback: true },
  ]) {
    let g = on(opts);
    let m = null;
    const fresh = () => ({
      admissions: 0, denials: 0, chs: 0, hrr: false, sh: false,
      fb: false, sid: null,
    });
    m = fresh();
    for (let i = 0; i < 15000; i += 1) {
      if (rnd() < 0.02) {
        g.reset();
        m = fresh();
        continue;
      }
      // Bias toward plausible sequences, plus mutation noise.
      let e;
      const roll = rnd();
      if (roll < 0.35) e = ch({ sessionIdHex: pick(sids.slice(0, 4)) });
      else if (roll < 0.55) e = hrr({ sessionIdHex: pick(sids) });
      else if (roll < 0.85) e = sh({ sessionIdHex: pick(sids) });
      else e = pick([ch(), sh(), hrr()]);
      if (rnd() < 0.45) {
        const mut = pick([
          () => { e.legacyVersion = pick([0x0301, 0x0303, 0x0304]); },
          () => { e.sessionIdHex = pick(sids); },
          () => {
            if (e.compressionMethods) {
              e.compressionMethods = pick([[], [0], [1], [0, 1]]);
            } else e.compressionMethod = pick([0, 1]);
          },
          () => {
            if (e.randomClass !== null) {
              e.randomClass = pick(['normal', 'hello-retry-constant',
                'downgrade-sentinel-tls12',
                'downgrade-sentinel-tls11-or-below', 'weird']);
            }
          },
          () => {
            if (e.negotiatedVersion !== null) {
              e.negotiatedVersion = pick(
                ['tls13', 'tls12', 'tls11-or-below', 'tls99']);
            }
          },
          () => { e.kind = pick(['client-hello', 'server-hello',
            'hello-retry-request', 'bogus']); },
          () => {
            e.randomClass = e.randomClass === null ? 'normal' : null;
          },
        ]);
        mut();
      }
      const want = modelStep(m, e, opts);
      const got = g.noteHello(e);
      assert.deepEqual(got, want, `step ${i}: ${JSON.stringify(e)}`);
      if (got.admitted) admissions += 1;
      else reasons.add(got.reason);
    }
    const snap = g.snapshot();
    assert.equal(snap.admissions, m.admissions);
    assert.equal(snap.denials, m.denials);
    assert.equal(snap.clientHellos, m.chs);
    assert.equal(snap.helloRetrySeen, m.hrr);
    assert.equal(snap.serverHelloSeen, m.sh);
    assert.equal(snap.tls12FallbackSeen, m.fb);
    assert.equal(snap.sessionIdPinned, m.sid !== null);
  }
  assert.ok(admissions > 500, `admissions=${admissions}`);
  assert.ok(reasons.size >= 18, `reasons=${[...reasons].join(',')}`);
});
