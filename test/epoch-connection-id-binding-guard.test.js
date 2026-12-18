
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochConnectionIdBindingGuard,
} from '../src/epoch-connection-id-binding-guard.js';

const CD = 'aabbccddeeff0011'; // client-chosen destination, 8 bytes
const CS = '1122334455667788'; // client source
const RS = '99aabbccddeeff00'; // retry / server source
const SS = '0123456789abcdef'; // server source, no retry
const OTHER = 'deadbeefdeadbeef';
const LONG = 'aa'.repeat(21); // 21 bytes

const on = () => new EpochConnectionIdBindingGuard({ enabled: true });
const ok = { admitted: true, reason: null };
const no = (reason) => ({ admitted: false, reason });

function clientInitial(g, over = {}) {
  assert.deepEqual(
    g.noteClientInitial({ destinationCid: CD, sourceCid: CS, ...over }),
    ok,
  );
  return g;
}
function clientParams(g, over = {}) {
  assert.deepEqual(
    g.noteClientTransportParameters({
      initialSourceCid: CS,
      originalDestinationCid: null,
      retrySourceCid: null,
      ...over,
    }),
    ok,
  );
  return g;
}
function serverInitialNoRetry(g) {
  assert.deepEqual(
    g.noteServerInitial({ destinationCid: CS, sourceCid: SS }),
    ok,
  );
  return g;
}
function withRetry(g) {
  assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok);
  assert.deepEqual(
    g.noteClientInitialAfterRetry({ destinationCid: RS, sourceCid: CS }),
    ok,
  );
  assert.deepEqual(
    g.noteServerInitial({ destinationCid: CS, sourceCid: RS }),
    ok,
  );
  return g;
}

test('disabled by default: admits everything, records nothing', () => {
  const g = new EpochConnectionIdBindingGuard();
  for (const m of [
    'noteClientInitial', 'noteRetry', 'noteClientInitialAfterRetry',
    'noteServerInitial', 'noteClientTransportParameters',
    'noteServerTransportParameters',
  ]) {
    assert.deepEqual(g[m]({}), ok);
    assert.deepEqual(g[m](null), ok);
  }
  assert.deepEqual(g.snapshot(), {
    enabled: false, admissions: 0, denials: 0, packets: 0,
    parameterSets: 0, clientInitialSeen: false, retrySeen: false,
    clientInitialAfterRetrySeen: false, serverInitialSeen: false,
    clientParametersSeen: false, serverParametersSeen: false,
    complete: false,
  });
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochConnectionIdBindingGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochConnectionIdBindingGuard({ role: 'client' }), TypeError);
  assert.throws(() => new EpochConnectionIdBindingGuard(null), TypeError);
  assert.equal(on().snapshot().enabled, true);
});

test('happy path without retry, incl. zero-length client source', () => {
  const g = clientParams(clientInitial(on()));
  serverInitialNoRetry(g);
  assert.deepEqual(
    g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: CD, retrySourceCid: null,
    }),
    ok,
  );
  const s = g.snapshot();
  assert.equal(s.complete, true);
  assert.equal(s.packets, 2);
  assert.equal(s.parameterSets, 2);
  assert.equal(s.admissions, 4);

  const z = on(); // zero-length CIDs bind as empty hex
  assert.deepEqual(z.noteClientInitial({ destinationCid: CD, sourceCid: '' }), ok);
  assert.deepEqual(z.noteServerInitial({ destinationCid: '', sourceCid: '' }), ok);
  assert.deepEqual(z.noteClientTransportParameters({
    initialSourceCid: '', originalDestinationCid: null, retrySourceCid: null,
  }), ok);
  assert.deepEqual(z.noteServerTransportParameters({
    initialSourceCid: '', originalDestinationCid: CD, retrySourceCid: null,
  }), ok);
  assert.equal(z.snapshot().complete, true);
});

test('happy path with retry; hex is case-insensitive', () => {
  const g = on();
  assert.deepEqual(
    g.noteClientInitial({ destinationCid: CD.toUpperCase(), sourceCid: CS }),
    ok,
  );
  clientParams(g);
  withRetry(g);
  assert.deepEqual(
    g.noteServerTransportParameters({
      initialSourceCid: RS.toUpperCase(),
      originalDestinationCid: CD,
      retrySourceCid: RS,
    }),
    ok,
  );
  assert.equal(g.snapshot().complete, true);
  assert.equal(g.snapshot().retrySeen, true);
});

// Each case: setup(g) then call must deny with reason, unmutated
// apart from the denials counter.
const DENIALS = [
  ['duplicate-client-initial', (g) => clientInitial(g),
    (g) => g.noteClientInitial({ destinationCid: CD, sourceCid: CS })],
  ['cid-too-long', () => {},
    (g) => g.noteClientInitial({ destinationCid: LONG, sourceCid: CS })],
  ['cid-too-long', (g) => clientInitial(g),
    (g) => g.noteRetry({ destinationCid: CS, sourceCid: LONG })],
  ['client-destination-too-short', () => {},
    (g) => g.noteClientInitial({ destinationCid: 'aabbcc', sourceCid: CS })],
  ['retry-before-client-initial', () => {},
    (g) => g.noteRetry({ destinationCid: CS, sourceCid: RS })],
  ['duplicate-retry', (g) => { clientInitial(g);
      assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok); },
    (g) => g.noteRetry({ destinationCid: CS, sourceCid: RS })],
  ['retry-after-server-initial', (g) => serverInitialNoRetry(clientInitial(g)),
    (g) => g.noteRetry({ destinationCid: CS, sourceCid: RS })],
  ['retry-destination-mismatch', (g) => clientInitial(g),
    (g) => g.noteRetry({ destinationCid: OTHER, sourceCid: RS })],
  ['retry-source-empty', (g) => clientInitial(g),
    (g) => g.noteRetry({ destinationCid: CS, sourceCid: '' })],
  ['retry-source-repeats-client-destination', (g) => clientInitial(g),
    (g) => g.noteRetry({ destinationCid: CS, sourceCid: CD })],
  ['second-initial-without-retry', (g) => clientInitial(g),
    (g) => g.noteClientInitialAfterRetry({ destinationCid: RS, sourceCid: CS })],
  ['duplicate-client-initial-after-retry', (g) => { clientInitial(g);
      assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok);
      assert.deepEqual(g.noteClientInitialAfterRetry(
        { destinationCid: RS, sourceCid: CS }), ok); },
    (g) => g.noteClientInitialAfterRetry({ destinationCid: RS, sourceCid: CS })],
  ['second-initial-destination-mismatch', (g) => { clientInitial(g);
      assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok); },
    (g) => g.noteClientInitialAfterRetry({ destinationCid: OTHER, sourceCid: CS })],
  ['second-initial-source-changed', (g) => { clientInitial(g);
      assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok); },
    (g) => g.noteClientInitialAfterRetry({ destinationCid: RS, sourceCid: OTHER })],
  ['server-initial-before-client-initial', () => {},
    (g) => g.noteServerInitial({ destinationCid: CS, sourceCid: SS })],
  ['duplicate-server-initial', (g) => serverInitialNoRetry(clientInitial(g)),
    (g) => g.noteServerInitial({ destinationCid: CS, sourceCid: SS })],
  ['server-initial-before-second-client-initial', (g) => { clientInitial(g);
      assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok); },
    (g) => g.noteServerInitial({ destinationCid: CS, sourceCid: RS })],
  ['server-initial-destination-mismatch', (g) => clientInitial(g),
    (g) => g.noteServerInitial({ destinationCid: OTHER, sourceCid: SS })],
  ['server-initial-source-mismatch', (g) => { clientInitial(g);
      assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok);
      assert.deepEqual(g.noteClientInitialAfterRetry(
        { destinationCid: RS, sourceCid: CS }), ok); },
    (g) => g.noteServerInitial({ destinationCid: CS, sourceCid: SS })],
  ['client-parameters-before-initial', () => {},
    (g) => g.noteClientTransportParameters({
      initialSourceCid: CS, originalDestinationCid: null, retrySourceCid: null })],
  ['duplicate-client-parameters', (g) => clientParams(clientInitial(g)),
    (g) => g.noteClientTransportParameters({
      initialSourceCid: CS, originalDestinationCid: null, retrySourceCid: null })],
  ['initial-source-missing', (g) => clientInitial(g),
    (g) => g.noteClientTransportParameters({
      initialSourceCid: null, originalDestinationCid: null, retrySourceCid: null })],
  ['server-only-parameter-from-client', (g) => clientInitial(g),
    (g) => g.noteClientTransportParameters({
      initialSourceCid: CS, originalDestinationCid: CD, retrySourceCid: null })],
  ['server-only-parameter-from-client', (g) => clientInitial(g),
    (g) => g.noteClientTransportParameters({
      initialSourceCid: CS, originalDestinationCid: null, retrySourceCid: RS })],
  ['initial-source-mismatch', (g) => clientInitial(g),
    (g) => g.noteClientTransportParameters({
      initialSourceCid: OTHER, originalDestinationCid: null, retrySourceCid: null })],
  ['server-parameters-before-initial', (g) => clientParams(clientInitial(g)),
    (g) => g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: CD, retrySourceCid: null })],
  ['duplicate-server-parameters', (g) => { clientParams(clientInitial(g));
      serverInitialNoRetry(g);
      assert.deepEqual(g.noteServerTransportParameters({
        initialSourceCid: SS, originalDestinationCid: CD,
        retrySourceCid: null }), ok); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: CD, retrySourceCid: null })],
  ['client-parameters-missing', (g) => serverInitialNoRetry(clientInitial(g)),
    (g) => g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: CD, retrySourceCid: null })],
  ['initial-source-missing', (g) => { clientParams(clientInitial(g));
      serverInitialNoRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: null, originalDestinationCid: CD, retrySourceCid: null })],
  ['original-destination-missing', (g) => { clientParams(clientInitial(g));
      serverInitialNoRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: null, retrySourceCid: null })],
  ['original-destination-mismatch', (g) => { clientParams(clientInitial(g));
      serverInitialNoRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: OTHER, retrySourceCid: null })],
  ['initial-source-mismatch', (g) => { clientParams(clientInitial(g));
      serverInitialNoRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: OTHER, originalDestinationCid: CD, retrySourceCid: null })],
  ['retry-source-missing', (g) => { clientParams(clientInitial(g)); withRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: RS, originalDestinationCid: CD, retrySourceCid: null })],
  ['retry-source-without-retry', (g) => { clientParams(clientInitial(g));
      serverInitialNoRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: SS, originalDestinationCid: CD, retrySourceCid: RS })],
  ['retry-source-mismatch', (g) => { clientParams(clientInitial(g)); withRetry(g); },
    (g) => g.noteServerTransportParameters({
      initialSourceCid: RS, originalDestinationCid: CD, retrySourceCid: OTHER })],
];

test('denial table: fail-closed and unmutated', () => {
  const seen = new Set();
  for (const [reason, setup, call] of DENIALS) {
    const g = on();
    setup(g);
    const before = g.snapshot();
    assert.deepEqual(call(g), no(reason), reason);
    const after = g.snapshot();
    assert.equal(after.denials, before.denials + 1, reason);
    assert.deepEqual({ ...after, denials: before.denials }, before, reason);
    seen.add(reason);
  }
  assert.ok(seen.size >= 30, `only ${seen.size} reasons covered`);
});

test('second initial after server initial (retry admitted late is impossible)', () => {
  // A Retry can only be admitted before the server Initial, and
  // the second client Initial is required before it, so the
  // after-server-initial branch guards a caller that reports a
  // second Initial twice around the server Initial: the first
  // duplicate check fires. Assert that observable behavior.
  const g = clientInitial(on());
  assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok);
  assert.deepEqual(
    g.noteClientInitialAfterRetry({ destinationCid: RS, sourceCid: CS }), ok);
  assert.deepEqual(g.noteServerInitial({ destinationCid: CS, sourceCid: RS }), ok);
  assert.deepEqual(
    g.noteClientInitialAfterRetry({ destinationCid: RS, sourceCid: CS }),
    no('duplicate-client-initial-after-retry'),
  );
});

test('denied events do not pin state; boundaries exact', () => {
  const g = on();
  assert.deepEqual(
    g.noteClientInitial({ destinationCid: 'aabbccddeeff00', sourceCid: CS }),
    no('client-destination-too-short'), // 7 bytes
  );
  clientInitial(g); // 8 bytes admitted after the denial
  assert.deepEqual(g.noteRetry({ destinationCid: OTHER, sourceCid: RS }),
    no('retry-destination-mismatch'));
  assert.deepEqual(g.noteRetry({ destinationCid: CS, sourceCid: RS }), ok);
  const h = on();
  assert.deepEqual(
    h.noteClientInitial({ destinationCid: 'ab'.repeat(20), sourceCid: 'cd'.repeat(20) }),
    ok,
  );
});

test('invalid shape throws unmutated', () => {
  const g = clientInitial(on());
  const before = g.snapshot();
  const bad = [
    () => g.noteRetry(null),
    () => g.noteRetry({ destinationCid: CS }),
    () => g.noteRetry({ destinationCid: CS, sourceCid: RS, extra: 1 }),
    () => g.noteRetry({ destinationCid: 42, sourceCid: RS }),
    () => g.noteRetry({ destinationCid: 'abc', sourceCid: RS }), // odd length
    () => g.noteRetry({ destinationCid: 'zz'.repeat(4), sourceCid: RS }),
    () => g.noteClientTransportParameters({
      initialSourceCid: CS, originalDestinationCid: undefined, retrySourceCid: null }),
    () => g.noteServerTransportParameters([]),
  ];
  for (const fn of bad) assert.throws(fn, TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores; snapshot leaks no connection ID', () => {
  const g = clientParams(clientInitial(on()));
  withRetry(g);
  const snap = JSON.stringify(g.snapshot());
  for (const cid of [CD, CS, RS]) assert.ok(!snap.includes(cid));
  g.reset();
  assert.deepEqual(g.snapshot(), on().snapshot());
  clientInitial(g);
  assert.equal(g.snapshot().clientInitialSeen, true);
});

// Independent plain-object model of the spec, for the seeded
// randomized comparison. Returns the expected reason or null.
function modelStep(m, ev) {
  const B = (h) => h.length / 2;
  switch (ev.kind) {
    case 'clientInitial': {
      if (m.ci) return 'duplicate-client-initial';
      if (B(ev.d) > 20 || B(ev.s) > 20) return 'cid-too-long';
      if (B(ev.d) < 8) return 'client-destination-too-short';
      m.ci = { d: ev.d, s: ev.s }; m.packets += 1; return null;
    }
    case 'retry': {
      if (!m.ci) return 'retry-before-client-initial';
      if (m.retry) return 'duplicate-retry';
      if (m.si) return 'retry-after-server-initial';
      if (B(ev.d) > 20 || B(ev.s) > 20) return 'cid-too-long';
      if (ev.d !== m.ci.s) return 'retry-destination-mismatch';
      if (B(ev.s) === 0) return 'retry-source-empty';
      if (ev.s === m.ci.d) return 'retry-source-repeats-client-destination';
      m.retry = { d: ev.d, s: ev.s }; m.packets += 1; return null;
    }
    case 'secondInitial': {
      if (!m.retry) return 'second-initial-without-retry';
      if (m.second) return 'duplicate-client-initial-after-retry';
      if (B(ev.d) > 20 || B(ev.s) > 20) return 'cid-too-long';
      if (ev.d !== m.retry.s) return 'second-initial-destination-mismatch';
      if (ev.s !== m.ci.s) return 'second-initial-source-changed';
      m.second = true; m.packets += 1; return null;
    }
    case 'serverInitial': {
      if (!m.ci) return 'server-initial-before-client-initial';
      if (m.si) return 'duplicate-server-initial';
      if (m.retry && !m.second) return 'server-initial-before-second-client-initial';
      if (B(ev.d) > 20 || B(ev.s) > 20) return 'cid-too-long';
      if (ev.d !== m.ci.s) return 'server-initial-destination-mismatch';
      if (m.retry && ev.s !== m.retry.s) return 'server-initial-source-mismatch';
      m.si = { d: ev.d, s: ev.s }; m.packets += 1; return null;
    }
    case 'clientParams': {
      if (!m.ci) return 'client-parameters-before-initial';
      if (m.cp) return 'duplicate-client-parameters';
      if (ev.i === null) return 'initial-source-missing';
      if (B(ev.i) > 20) return 'cid-too-long';
      if (ev.o !== null || ev.r !== null) return 'server-only-parameter-from-client';
      if (ev.i !== m.ci.s) return 'initial-source-mismatch';
      m.cp = true; m.sets += 1; return null;
    }
    case 'serverParams': {
      if (!m.si) return 'server-parameters-before-initial';
      if (m.sp) return 'duplicate-server-parameters';
      if (!m.cp) return 'client-parameters-missing';
      if (ev.i === null) return 'initial-source-missing';
      if (ev.o === null) return 'original-destination-missing';
      if (B(ev.i) > 20 || B(ev.o) > 20 || (ev.r !== null && B(ev.r) > 20)) {
        return 'cid-too-long';
      }
      if (ev.i !== m.si.s) return 'initial-source-mismatch';
      if (ev.o !== m.ci.d) return 'original-destination-mismatch';
      if (m.retry && ev.r === null) return 'retry-source-missing';
      if (!m.retry && ev.r !== null) return 'retry-source-without-retry';
      if (m.retry && ev.r !== m.retry.s) return 'retry-source-mismatch';
      m.sp = true; m.sets += 1; return null;
    }
    default: throw new Error(ev.kind);
  }
}

test('seeded randomized model comparison', () => {
  let seed = 0x92c1d;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const CIDS = [CD, CS, RS, SS, OTHER, '', 'aabb', LONG];
  const KINDS = ['clientInitial', 'retry', 'secondInitial',
    'serverInitial', 'clientParams', 'serverParams'];
  const METHODS = {
    clientInitial: 'noteClientInitial', retry: 'noteRetry',
    secondInitial: 'noteClientInitialAfterRetry',
    serverInitial: 'noteServerInitial',
    clientParams: 'noteClientTransportParameters',
    serverParams: 'noteServerTransportParameters',
  };
  let admissions = 0;
  const reasons = new Set();
  for (let round = 0; round < 400; round += 1) {
    const g = on();
    const m = { ci: null, retry: null, second: false, si: null,
      cp: false, sp: false, packets: 0, sets: 0 };
    let expAdmit = 0;
    let expDeny = 0;
    for (let step = 0; step < 60; step += 1) {
      // Bias toward the plausible next event so deep states and
      // completions are reached, with mutation noise mixed in.
      let kind = pick(KINDS);
      if (rnd() < 0.55) {
        if (!m.ci) kind = 'clientInitial';
        else if (!m.cp) kind = 'clientParams';
        else if (!m.si && !m.retry && rnd() < 0.5) kind = 'retry';
        else if (m.retry && !m.second) kind = 'secondInitial';
        else if (!m.si) kind = 'serverInitial';
        else if (!m.sp) kind = 'serverParams';
      }
      const good = rnd() < 0.7;
      let ev;
      let input;
      if (kind === 'clientParams' || kind === 'serverParams') {
        ev = {
          kind,
          i: good ? (kind === 'clientParams' ? CS : (m.retry ? RS : SS))
            : pick([...CIDS, null]),
          o: kind === 'clientParams'
            ? (good ? null : pick([null, CD, OTHER]))
            : (good ? CD : pick([null, CD, OTHER, LONG])),
          r: kind === 'clientParams'
            ? (good ? null : pick([null, RS]))
            : (good ? (m.retry ? RS : null) : pick([null, RS, OTHER])),
        };
        input = {
          initialSourceCid: ev.i, originalDestinationCid: ev.o,
          retrySourceCid: ev.r,
        };
      } else {
        const want = {
          clientInitial: [CD, CS], retry: [CS, RS],
          secondInitial: [RS, CS],
          serverInitial: [CS, m.retry ? RS : SS],
        }[kind];
        ev = {
          kind,
          d: good ? want[0] : pick(CIDS),
          s: good ? want[1] : pick(CIDS),
        };
        input = { destinationCid: ev.d, sourceCid: ev.s };
      }
      const expected = modelStep(m, ev);
      const got = g[METHODS[kind]](input);
      assert.deepEqual(got, expected === null ? ok : no(expected),
        `${kind} ${JSON.stringify(input)}`);
      if (expected === null) { expAdmit += 1; admissions += 1; }
      else { expDeny += 1; reasons.add(expected); }
    }
    const s = g.snapshot();
    assert.equal(s.admissions, expAdmit);
    assert.equal(s.denials, expDeny);
    assert.equal(s.packets, m.packets);
    assert.equal(s.parameterSets, m.sets);
    assert.equal(s.complete, m.cp && m.sp);
  }
  assert.ok(admissions > 1500, `admissions=${admissions}`);
  assert.ok(reasons.size >= 18, `reasons=${reasons.size}`);
});
