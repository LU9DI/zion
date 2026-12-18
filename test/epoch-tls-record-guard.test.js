
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochTlsRecordGuard } from '../src/epoch-tls-record-guard.js';

const V12 = 0x0303;
const V10 = 0x0301;

// Default: plaintext handshake record (a hello).
function rec(over = {}) {
  return {
    direction: 'sent',
    contentType: 22,
    innerContentType: null,
    legacyVersion: V12,
    fragmentLength: 200,
    protectionLevel: 'plaintext',
    handshakeComplete: false,
    initialClientHello: false,
    ccsValue: null,
    ...over,
  };
}
const ccs = (over = {}) => rec({
  contentType: 20, fragmentLength: 1, ccsValue: 1, ...over });
const enc = (protectionLevel, innerContentType, over = {}) => rec({
  contentType: 23, innerContentType, protectionLevel, ...over });
const app = (over = {}) =>
  enc('application', 23, { handshakeComplete: true, ...over });

function deniedUnmutated(guard, input, reason) {
  const before = guard.snapshot();
  assert.deepEqual(guard.noteRecord(input),
    { admitted: false, reason });
  const after = guard.snapshot();
  assert.equal(after.denials, before.denials + 1);
  delete before.denials;
  delete after.denials;
  assert.deepEqual(after, before);
}

test('disabled by default: admits everything, records nothing', () => {
  const g = new EpochTlsRecordGuard();
  assert.equal(g.snapshot().enabled, false);
  assert.deepEqual(g.noteRecord(rec({ contentType: 99 })),
    { admitted: true, reason: null });
  assert.deepEqual(g.noteRecord(ccs({ ccsValue: 7 })),
    { admitted: true, reason: null });
  const s = g.snapshot();
  assert.equal(s.admissions, 0);
  assert.equal(s.recordsSent, 0);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochTlsRecordGuard({ bogus: true }),
    TypeError);
  assert.throws(() => new EpochTlsRecordGuard({ enabled: 'yes' }),
    TypeError);
  assert.throws(
    () => new EpochTlsRecordGuard({ allowMiddleboxCcs: 1 }),
    TypeError);
  assert.equal(new EpochTlsRecordGuard({ enabled: true })
    .snapshot().enabled, true);
});

test('happy path: full handshake with CCS, early data, app data', () => {
  const g = new EpochTlsRecordGuard({ enabled: true });
  const ok = (input) => assert.deepEqual(g.noteRecord(input),
    { admitted: true, reason: null });
  // Client: initial ClientHello at legacy 0x0301, early data, CCS.
  ok(rec({ initialClientHello: true, legacyVersion: V10 }));
  ok(enc('early', 23, { fragmentLength: 500 }));
  ok(ccs());
  // Server: ServerHello, CCS, encrypted handshake flight.
  ok(rec({ direction: 'received', fragmentLength: 120 }));
  ok(ccs({ direction: 'received' }));
  ok(enc('handshake', 22, { direction: 'received' }));
  ok(enc('handshake', 21, { direction: 'received' }));
  // Client Finished under handshake keys, then application keys.
  ok(enc('handshake', 22));
  ok(app({ fragmentLength: 1000 }));
  ok(app({ direction: 'received', fragmentLength: 0 })); // cover
  ok(enc('application', 22,
    { direction: 'received', handshakeComplete: true })); // ticket
  const s = g.snapshot();
  assert.equal(s.admissions, 11);
  assert.equal(s.denials, 0);
  assert.equal(s.ccsRecords, 2);
  assert.equal(s.zeroLengthAppData, 1);
  assert.equal(s.initialHelloSent, true);
  assert.equal(s.handshakeCompleteSent, true);
  assert.equal(s.handshakeCompleteReceived, true);
  // Snapshot carries counts/flags only: no type/version values.
  assert.ok(!Object.values(s).includes(V12));
  assert.ok(!Object.values(s).includes(23));
});

test('structural denials are fail-closed and unmutated', () => {
  const g = new EpochTlsRecordGuard({ enabled: true });
  deniedUnmutated(g, rec({ direction: 'sideways' }),
    'unknown-direction');
  deniedUnmutated(g, rec({ contentType: 24 }),
    'unknown-content-type');
  deniedUnmutated(g, rec({ protectionLevel: 'magic' }),
    'unknown-protection-level');
  deniedUnmutated(g, rec({ ccsValue: 1 }),
    'non-ccs-with-ccs-value');
  deniedUnmutated(g, enc('handshake', 22, { contentType: 22 }),
    'outer-not-application-data');
  deniedUnmutated(g, enc('handshake', null), 'missing-inner-type');
  deniedUnmutated(g, enc('handshake', 20),
    'unknown-inner-content-type');
  deniedUnmutated(g, rec({ innerContentType: 22 }),
    'inner-type-on-plaintext');
  deniedUnmutated(g, rec({ contentType: 23 }),
    'plaintext-application-data');
  deniedUnmutated(g, rec({ contentType: 21, initialClientHello: true }),
    'initial-hello-invalid');
  deniedUnmutated(g, rec({ legacyVersion: 0x0302 }),
    'version-invalid');
  deniedUnmutated(g, rec({ legacyVersion: V10 }), 'version-invalid');
  deniedUnmutated(g, rec({ fragmentLength: 16385 }),
    'fragment-too-large');
  deniedUnmutated(g, enc('handshake', 22,
    { fragmentLength: 16641 }), 'fragment-too-large');
  deniedUnmutated(g, rec({ fragmentLength: 0 }),
    'zero-length-fragment');
  deniedUnmutated(g, enc('handshake', 21, { fragmentLength: 0 }),
    'zero-length-fragment');
  // Boundary lengths admitted.
  assert.equal(g.noteRecord(rec({ fragmentLength: 16384 })).admitted,
    true);
  assert.equal(g.noteRecord(enc('handshake', 22,
    { fragmentLength: 16640 })).admitted, true);
});

test('phase and inner/protection binding denials', () => {
  const g = new EpochTlsRecordGuard({ enabled: true });
  deniedUnmutated(g, app({ handshakeComplete: false }),
    'protection-phase-invalid');
  deniedUnmutated(g, rec({ handshakeComplete: true }),
    'protection-phase-invalid');
  deniedUnmutated(g, enc('early', 22), 'inner-protection-mismatch');
  deniedUnmutated(g, enc('early', 21), 'inner-protection-mismatch');
  deniedUnmutated(g, enc('handshake', 23),
    'inner-protection-mismatch');
  assert.equal(g.noteRecord(app()).admitted, true);
  // Completion may not regress in that direction...
  deniedUnmutated(g, enc('handshake', 22), 'phase-regressed');
  deniedUnmutated(g, rec(), 'phase-regressed');
  // ...but the other direction is independent.
  assert.equal(g.noteRecord(rec({ direction: 'received' })).admitted,
    true);
});

test('initial ClientHello discipline', () => {
  const g = new EpochTlsRecordGuard({ enabled: true });
  assert.equal(g.noteRecord(rec({ direction: 'received' })).admitted,
    true);
  deniedUnmutated(g, rec({ direction: 'received',
    initialClientHello: true }), 'initial-hello-not-first');
  const strict = new EpochTlsRecordGuard(
    { enabled: true, allowLegacyInitialVersion: false });
  deniedUnmutated(strict, rec({ initialClientHello: true,
    legacyVersion: V10 }), 'legacy-version-not-allowed');
  assert.equal(strict.noteRecord(rec({ initialClientHello: true }))
    .admitted, true);
});

test('middlebox CCS discipline', () => {
  const g = new EpochTlsRecordGuard({ enabled: true });
  deniedUnmutated(g, ccs(), 'ccs-before-first-hello');
  assert.equal(g.noteRecord(rec()).admitted, true); // first hello
  deniedUnmutated(g, ccs({ protectionLevel: 'handshake',
    innerContentType: 22 }), 'ccs-encrypted');
  deniedUnmutated(g, ccs({ innerContentType: 20 }),
    'inner-type-on-plaintext');
  deniedUnmutated(g, ccs({ initialClientHello: true }),
    'initial-hello-invalid');
  deniedUnmutated(g, ccs({ legacyVersion: V10 }), 'version-invalid');
  deniedUnmutated(g, ccs({ fragmentLength: 2 }),
    'ccs-length-invalid');
  deniedUnmutated(g, ccs({ fragmentLength: 0 }),
    'ccs-length-invalid');
  deniedUnmutated(g, ccs({ ccsValue: 0 }), 'ccs-value-invalid');
  deniedUnmutated(g, ccs({ ccsValue: null }), 'ccs-value-invalid');
  assert.equal(g.noteRecord(ccs()).admitted, true);
  deniedUnmutated(g, ccs(), 'ccs-duplicate');
  // Other direction still owes its own hello first.
  deniedUnmutated(g, ccs({ direction: 'received' }),
    'ccs-before-first-hello');

  const noCcs = new EpochTlsRecordGuard(
    { enabled: true, allowMiddleboxCcs: false });
  noCcs.noteRecord(rec());
  deniedUnmutated(noCcs, ccs(), 'ccs-not-allowed');

  const done = new EpochTlsRecordGuard({ enabled: true });
  done.noteRecord(rec());
  done.noteRecord(app());
  deniedUnmutated(done, ccs({ handshakeComplete: true }),
    'ccs-after-handshake-complete');
});

test('zero-length application data option', () => {
  const g = new EpochTlsRecordGuard(
    { enabled: true, allowZeroLengthAppData: false });
  deniedUnmutated(g, app({ fragmentLength: 0 }),
    'zero-length-app-data-not-allowed');
  deniedUnmutated(g, enc('early', 23, { fragmentLength: 0 }),
    'zero-length-app-data-not-allowed');
  assert.equal(g.noteRecord(app({ fragmentLength: 1 })).admitted,
    true);
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = new EpochTlsRecordGuard({ enabled: true });
  g.noteRecord(rec());
  const before = g.snapshot();
  for (const bad of [
    null, [], {}, { ...rec(), extra: 1 },
    rec({ fragmentLength: -1 }), rec({ fragmentLength: 1.5 }),
    rec({ contentType: '22' }), rec({ innerContentType: 'x' }),
    rec({ handshakeComplete: 1 }), rec({ ccsValue: true }),
  ]) {
    assert.throws(() => g.noteRecord(bad), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.admissions, 0);
  assert.equal(s.recordsSent, 0);
  assert.equal(g.noteRecord(rec({ initialClientHello: true }))
    .admitted, true);
});

// Independent plain-object model of the same discipline,
// re-derived from the documented rules (fixed check order).
function makeModel(opts) {
  const fresh = () => ({ records: 0, ccs: false, hello: false,
    complete: false });
  const m = {
    admissions: 0, denials: 0,
    dir: { sent: fresh(), received: fresh() },
    reset() {
      m.admissions = 0; m.denials = 0;
      m.dir = { sent: fresh(), received: fresh() };
    },
    note(x) {
      const deny = (reason) => {
        m.denials += 1;
        return { admitted: false, reason };
      };
      if (!['sent', 'received'].includes(x.direction)) {
        return deny('unknown-direction');
      }
      if (![20, 21, 22, 23].includes(x.contentType)) {
        return deny('unknown-content-type');
      }
      if (!['plaintext', 'early', 'handshake', 'application']
        .includes(x.protectionLevel)) {
        return deny('unknown-protection-level');
      }
      const st = m.dir[x.direction];
      const encr = x.protectionLevel !== 'plaintext';
      if (x.contentType === 20) {
        if (!opts.allowMiddleboxCcs) return deny('ccs-not-allowed');
        if (encr) return deny('ccs-encrypted');
        if (x.innerContentType !== null) {
          return deny('inner-type-on-plaintext');
        }
        if (x.initialClientHello) return deny('initial-hello-invalid');
        if (x.legacyVersion !== V12) return deny('version-invalid');
        if (x.fragmentLength !== 1) return deny('ccs-length-invalid');
        if (x.ccsValue !== 1) return deny('ccs-value-invalid');
        if (st.complete && !x.handshakeComplete) {
          return deny('phase-regressed');
        }
        if (x.handshakeComplete) {
          return deny('ccs-after-handshake-complete');
        }
        if (st.ccs) return deny('ccs-duplicate');
        if (!st.hello) return deny('ccs-before-first-hello');
        st.records += 1; st.ccs = true; m.admissions += 1;
        return { admitted: true, reason: null };
      }
      if (x.ccsValue !== null) return deny('non-ccs-with-ccs-value');
      if (encr) {
        if (x.contentType !== 23) {
          return deny('outer-not-application-data');
        }
        if (x.innerContentType === null) {
          return deny('missing-inner-type');
        }
        if (![21, 22, 23].includes(x.innerContentType)) {
          return deny('unknown-inner-content-type');
        }
      } else {
        if (x.innerContentType !== null) {
          return deny('inner-type-on-plaintext');
        }
        if (x.contentType === 23) {
          return deny('plaintext-application-data');
        }
      }
      if (x.initialClientHello && (encr || x.contentType !== 22)) {
        return deny('initial-hello-invalid');
      }
      if (x.legacyVersion === V10) {
        if (!x.initialClientHello) return deny('version-invalid');
        if (!opts.allowLegacyInitialVersion) {
          return deny('legacy-version-not-allowed');
        }
      } else if (x.legacyVersion !== V12) {
        return deny('version-invalid');
      }
      if (st.complete && !x.handshakeComplete) {
        return deny('phase-regressed');
      }
      if (x.handshakeComplete
        ? x.protectionLevel !== 'application'
        : x.protectionLevel === 'application') {
        return deny('protection-phase-invalid');
      }
      if ((x.protectionLevel === 'early' &&
           x.innerContentType !== 23) ||
          (x.protectionLevel === 'handshake' &&
           x.innerContentType === 23)) {
        return deny('inner-protection-mismatch');
      }
      if (x.fragmentLength > (encr ? 16640 : 16384)) {
        return deny('fragment-too-large');
      }
      const eff = encr ? x.innerContentType : x.contentType;
      if (x.fragmentLength === 0) {
        if (eff !== 23) return deny('zero-length-fragment');
        if (!opts.allowZeroLengthAppData) {
          return deny('zero-length-app-data-not-allowed');
        }
      }
      if (x.initialClientHello && st.records > 0) {
        return deny('initial-hello-not-first');
      }
      st.records += 1;
      if (x.handshakeComplete) st.complete = true;
      if (!encr && x.contentType === 22) st.hello = true;
      m.admissions += 1;
      return { admitted: true, reason: null };
    },
  };
  return m;
}

test('seeded randomized model, two configs, 30000 steps', () => {
  let seed = 0x5eed87;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x80000000;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const templates = [
    () => rec({ initialClientHello: true, legacyVersion: V10 }),
    () => rec(),
    () => rec({ direction: 'received' }),
    () => ccs(),
    () => ccs({ direction: 'received' }),
    () => enc('early', 23, { fragmentLength: 300 }),
    () => enc('handshake', 22),
    () => enc('handshake', 21, { direction: 'received' }),
    () => app({ fragmentLength: 800 }),
    () => app({ direction: 'received', fragmentLength: 0 }),
    () => enc('application', 22, { handshakeComplete: true }),
  ];
  const noise = () => rec({
    direction: pick(['sent', 'sent', 'received', 'received', 'x']),
    contentType: pick([20, 21, 22, 23, 23, 99]),
    innerContentType: pick([null, null, 21, 22, 23, 20]),
    legacyVersion: pick([V12, V12, V12, V10, 0x0302]),
    fragmentLength: pick([0, 1, 100, 16384, 16385, 16640, 16641]),
    protectionLevel: pick(
      ['plaintext', 'early', 'handshake', 'application', 'x']),
    handshakeComplete: rnd() < 0.4,
    initialClientHello: rnd() < 0.15,
    ccsValue: pick([null, null, 1, 0]),
  });

  const configs = [
    { allowMiddleboxCcs: true, allowLegacyInitialVersion: true,
      allowZeroLengthAppData: true },
    { allowMiddleboxCcs: false, allowLegacyInitialVersion: false,
      allowZeroLengthAppData: false },
  ];
  const reasons = new Set();
  let totalAdmissions = 0;
  for (const opts of configs) {
    const guard = new EpochTlsRecordGuard({ enabled: true, ...opts });
    const model = makeModel(opts);
    for (let i = 0; i < 15000; i += 1) {
      if (rnd() < 0.02) { guard.reset(); model.reset(); continue; }
      const input = rnd() < 0.55 ? pick(templates)() : noise();
      const got = guard.noteRecord(input);
      const want = model.note(input);
      assert.deepEqual(got, want, `step ${i}: ${JSON.stringify(input)}`);
      if (got.admitted) totalAdmissions += 1;
      else reasons.add(got.reason);
    }
    const s = guard.snapshot();
    assert.equal(s.admissions, model.admissions);
    assert.equal(s.denials, model.denials);
    assert.equal(s.recordsSent, model.dir.sent.records);
    assert.equal(s.recordsReceived, model.dir.received.records);
  }
  assert.ok(totalAdmissions > 1000,
    `admissions ${totalAdmissions}`);
  assert.ok(reasons.size >= 18,
    `only ${reasons.size} denial reasons exercised`);
});
