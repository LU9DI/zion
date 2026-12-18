
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochStreamResetGuard, MAX_VARINT } from '../src/epoch-stream-reset-guard.js';

const on = (opts = {}) => new EpochStreamResetGuard({ enabled: true, ...opts });

test('disabled by default: no state, reset throws', () => {
  const g = new EpochStreamResetGuard();
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 0 }), { status: 'disabled' });
  assert.deepEqual(g.observeStopSending({ streamId: 0, errorCode: 0 }), { status: 'disabled' });
  assert.deepEqual(g.observeFin({ streamId: 1 }), { status: 'disabled' });
  assert.deepEqual(g.forget({ streamId: 1 }), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.trackedStreams, 0);
  assert.equal(s.violations, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochStreamResetGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochStreamResetGuard({ peerRole: 'relay' }), TypeError);
  assert.throws(() => new EpochStreamResetGuard({ maxDuplicateSignals: -1 }), TypeError);
  assert.throws(() => new EpochStreamResetGuard({ maxTrackedStreams: 0 }), TypeError);
  assert.throws(() => new EpochStreamResetGuard({ maxViolations: 0 }), TypeError);
  assert.throws(() => new EpochStreamResetGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochStreamResetGuard(null), TypeError);
});

test('direction matrix, peer=server (peer-initiated ids odd)', () => {
  const g = on();
  // peer uni id 3: peer sends -> reset/fin legal, stop illegal
  assert.equal(g.observeReset({ streamId: 3, errorCode: 7 }).status, 'accepted');
  assert.deepEqual(g.observeStopSending({ streamId: 7, errorCode: 7 }),
    { status: 'denied', reason: 'wrong-direction' });
  // local uni id 2: peer receives -> stop legal, reset/fin illegal
  assert.equal(g.observeStopSending({ streamId: 2, errorCode: 7 }).status, 'accepted');
  assert.deepEqual(g.observeReset({ streamId: 6, errorCode: 7 }),
    { status: 'denied', reason: 'wrong-direction' });
  assert.deepEqual(g.observeFin({ streamId: 10 }),
    { status: 'denied', reason: 'wrong-direction' });
  // bidi either initiator: both sides legal
  assert.equal(g.observeReset({ streamId: 0, errorCode: 1 }).status, 'accepted');
  assert.equal(g.observeStopSending({ streamId: 0, errorCode: 1 }).status, 'accepted');
  assert.equal(g.observeFin({ streamId: 1 }).status, 'accepted');
  assert.equal(g.observeStopSending({ streamId: 1, errorCode: 1 }).status, 'accepted');
  assert.equal(g.snapshot().wrongDirection, 3);
});

test('direction matrix flips with peer=client', () => {
  const g = on({ peerRole: 'client' });
  assert.equal(g.observeReset({ streamId: 2, errorCode: 0 }).status, 'accepted'); // peer uni
  assert.deepEqual(g.observeReset({ streamId: 3, errorCode: 0 }),
    { status: 'denied', reason: 'wrong-direction' }); // local uni
  assert.equal(g.observeStopSending({ streamId: 3, errorCode: 0 }).status, 'accepted');
  assert.deepEqual(g.observeStopSending({ streamId: 6, errorCode: 0 }),
    { status: 'denied', reason: 'wrong-direction' });
});

test('duplicate same code tolerated, changed code violation, original kept', () => {
  const g = on();
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 5 }),
    { status: 'accepted', signal: 'reset', duplicate: false });
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 5 }),
    { status: 'accepted', signal: 'reset', duplicate: true });
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 6 }),
    { status: 'denied', reason: 'reset-code-changed' });
  // original code still the recorded one
  assert.equal(g.observeReset({ streamId: 1, errorCode: 5 }).duplicate, true);
  assert.deepEqual(g.observeStopSending({ streamId: 1, errorCode: 9 }),
    { status: 'accepted', signal: 'stop-sending', duplicate: false });
  assert.deepEqual(g.observeStopSending({ streamId: 1, errorCode: 8 }),
    { status: 'denied', reason: 'stop-code-changed' });
  const s = g.snapshot();
  assert.equal(s.duplicateReset, 2);
  assert.equal(s.resetCodeChanged, 1);
  assert.equal(s.stopCodeChanged, 1);
});

test('fin and reset exclude each other; stop side independent', () => {
  const g = on();
  assert.equal(g.observeFin({ streamId: 1 }).status, 'accepted');
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 0 }),
    { status: 'denied', reason: 'reset-after-fin' });
  assert.equal(g.observeFin({ streamId: 1 }).duplicate, true);
  // stop-sending still legal after fin (other half)
  assert.equal(g.observeStopSending({ streamId: 1, errorCode: 0 }).status, 'accepted');

  const h = on();
  assert.equal(h.observeReset({ streamId: 1, errorCode: 0 }).status, 'accepted');
  assert.deepEqual(h.observeFin({ streamId: 1 }),
    { status: 'denied', reason: 'fin-after-reset' });
  assert.equal(h.observeStopSending({ streamId: 1, errorCode: 0 }).status, 'accepted');
});

test('duplicate flood bound is per stream, shared across signals', () => {
  const g = on({ maxDuplicateSignals: 2 });
  g.observeReset({ streamId: 1, errorCode: 0 });
  g.observeStopSending({ streamId: 1, errorCode: 0 });
  assert.equal(g.observeReset({ streamId: 1, errorCode: 0 }).duplicate, true); // 1
  assert.equal(g.observeStopSending({ streamId: 1, errorCode: 0 }).duplicate, true); // 2
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 0 }),
    { status: 'denied', reason: 'duplicate-signal-flood' });
  // another stream has its own budget
  g.observeReset({ streamId: 5, errorCode: 0 });
  assert.equal(g.observeReset({ streamId: 5, errorCode: 0 }).duplicate, true);
  assert.equal(g.snapshot().duplicateSignalFlood, 1);
});

test('capacity fail-closed, forget only terminal', () => {
  const g = on({ maxTrackedStreams: 2 });
  g.observeStopSending({ streamId: 1, errorCode: 0 }); // not terminal
  g.observeReset({ streamId: 5, errorCode: 0 }); // terminal
  assert.deepEqual(g.observeReset({ streamId: 9, errorCode: 0 }),
    { status: 'denied', reason: 'tracked-capacity-exceeded' });
  // existing stream still signalled at capacity
  assert.equal(g.observeReset({ streamId: 5, errorCode: 0 }).duplicate, true);
  assert.deepEqual(g.forget({ streamId: 1 }), { status: 'denied', reason: 'not-terminal' });
  assert.deepEqual(g.forget({ streamId: 13 }), { status: 'denied', reason: 'unknown-stream' });
  assert.deepEqual(g.forget({ streamId: 5 }), { status: 'forgotten' });
  assert.equal(g.observeReset({ streamId: 9, errorCode: 0 }).status, 'accepted');
  const s = g.snapshot();
  assert.equal(s.forgotten, 1);
  assert.equal(s.forgetDenied, 2);
  assert.equal(s.capacityExceeded, 1);
});

test('varint range boundaries via BigInt', () => {
  const g = on();
  const maxOdd = MAX_VARINT; // 2^62-1, peer bidi when peer=server
  assert.equal(g.observeReset({ streamId: maxOdd, errorCode: MAX_VARINT }).status, 'accepted');
  assert.deepEqual(g.observeReset({ streamId: MAX_VARINT + 1n, errorCode: 0 }),
    { status: 'denied', reason: 'stream-id-out-of-range' });
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: MAX_VARINT + 1n }),
    { status: 'denied', reason: 'error-code-out-of-range' });
  // id range checked before code range
  assert.deepEqual(g.observeReset({ streamId: MAX_VARINT + 2n, errorCode: MAX_VARINT + 1n }),
    { status: 'denied', reason: 'stream-id-out-of-range' });
});

test('violation latch and reset', () => {
  const g = on({ maxViolations: 2 });
  g.observeReset({ streamId: 2, errorCode: 0 }); // wrong-direction (local uni)
  g.observeReset({ streamId: 6, errorCode: 0 }); // latches
  assert.equal(g.snapshot().failed, true);
  assert.deepEqual(g.observeReset({ streamId: 1, errorCode: 0 }),
    { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.forget({ streamId: 1 }), { status: 'denied', reason: 'guard-failed' });
  g.reset();
  assert.equal(g.snapshot().failed, false);
  assert.equal(g.snapshot().violations, 0);
  assert.equal(g.observeReset({ streamId: 1, errorCode: 0 }).status, 'accepted');
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.observeReset({ streamId: 1, errorCode: 0 });
  const before = g.snapshot();
  assert.throws(() => g.observeReset({ streamId: 1 }), TypeError);
  assert.throws(() => g.observeReset({ streamId: 1, errorCode: 0, extra: 1 }), TypeError);
  assert.throws(() => g.observeReset({ streamId: -1, errorCode: 0 }), TypeError);
  assert.throws(() => g.observeReset({ streamId: 1.5, errorCode: 0 }), TypeError);
  assert.throws(() => g.observeFin({ streamId: '1' }), TypeError);
  assert.throws(() => g.forget(null), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot counts/flags only, no ids or codes', () => {
  const g = on();
  g.observeReset({ streamId: 12345, errorCode: 999 });
  const s = g.snapshot();
  assert.equal(s.trackedStreams, 1);
  assert.equal(s.resetStreams, 1);
  assert.equal(s.terminalStreams, 1);
  assert.ok(!JSON.stringify(s).includes('12345'));
  assert.ok(!JSON.stringify(s).includes('999'));
});

// Independent model: same contract, separate implementation.
function makeModel(opts) {
  const peerBit = opts.peerRole === 'server' ? 1n : 0n;
  const streams = new Map();
  let failed = false;
  const c = {
    acceptedReset: 0, acceptedStop: 0, acceptedFin: 0,
    duplicateReset: 0, duplicateStop: 0, duplicateFin: 0,
    forgotten: 0, forgetDenied: 0, violations: 0, guardFailedDenied: 0,
    streamIdOutOfRange: 0, errorCodeOutOfRange: 0, wrongDirection: 0,
    resetAfterFin: 0, finAfterReset: 0, resetCodeChanged: 0,
    stopCodeChanged: 0, duplicateSignalFlood: 0, capacityExceeded: 0,
  };
  const violate = (reason, key) => {
    c.violations += 1; c[key] += 1;
    if (c.violations >= opts.maxViolations) failed = true;
    return { status: 'denied', reason };
  };
  function signal(kind, streamId, errorCode) {
    if (failed) { c.guardFailedDenied += 1; return { status: 'denied', reason: 'guard-failed' }; }
    if (streamId > MAX_VARINT) return violate('stream-id-out-of-range', 'streamIdOutOfRange');
    if (errorCode !== null && errorCode > MAX_VARINT) {
      return violate('error-code-out-of-range', 'errorCodeOutOfRange');
    }
    const peerInit = (streamId & 1n) === peerBit;
    const uni = (streamId & 2n) !== 0n;
    const sends = peerInit || !uni;
    const receives = !peerInit || !uni;
    if ((kind === 'stop' && !receives) || (kind !== 'stop' && !sends)) {
      return violate('wrong-direction', 'wrongDirection');
    }
    let e = streams.get(streamId);
    if (!e) {
      if (streams.size >= opts.maxTrackedStreams) {
        return violate('tracked-capacity-exceeded', 'capacityExceeded');
      }
      e = { reset: null, stop: null, fin: false, dups: 0 };
      streams.set(streamId, e);
    }
    const dup = (name, counter) => {
      if (e.dups >= opts.maxDuplicateSignals) {
        return violate('duplicate-signal-flood', 'duplicateSignalFlood');
      }
      e.dups += 1; c[counter] += 1;
      return { status: 'accepted', signal: name, duplicate: true };
    };
    if (kind === 'reset') {
      if (e.fin) return violate('reset-after-fin', 'resetAfterFin');
      if (e.reset !== null) {
        if (e.reset !== errorCode) return violate('reset-code-changed', 'resetCodeChanged');
        return dup('reset', 'duplicateReset');
      }
      e.reset = errorCode; c.acceptedReset += 1;
      return { status: 'accepted', signal: 'reset', duplicate: false };
    }
    if (kind === 'stop') {
      if (e.stop !== null) {
        if (e.stop !== errorCode) return violate('stop-code-changed', 'stopCodeChanged');
        return dup('stop-sending', 'duplicateStop');
      }
      e.stop = errorCode; c.acceptedStop += 1;
      return { status: 'accepted', signal: 'stop-sending', duplicate: false };
    }
    if (e.reset !== null) return violate('fin-after-reset', 'finAfterReset');
    if (e.fin) return dup('fin', 'duplicateFin');
    e.fin = true; c.acceptedFin += 1;
    return { status: 'accepted', signal: 'fin', duplicate: false };
  }
  return {
    signal,
    forget(streamId) {
      if (failed) { c.guardFailedDenied += 1; return { status: 'denied', reason: 'guard-failed' }; }
      if (streamId > MAX_VARINT) return violate('stream-id-out-of-range', 'streamIdOutOfRange');
      const e = streams.get(streamId);
      if (!e || (e.reset === null && !e.fin)) {
        c.forgetDenied += 1;
        return { status: 'denied', reason: e ? 'not-terminal' : 'unknown-stream' };
      }
      streams.delete(streamId); c.forgotten += 1;
      return { status: 'forgotten' };
    },
    snapshot() {
      let resetStreams = 0; let stopStreams = 0; let finStreams = 0; let terminalStreams = 0;
      for (const e of streams.values()) {
        if (e.reset !== null) resetStreams += 1;
        if (e.stop !== null) stopStreams += 1;
        if (e.fin) finStreams += 1;
        if (e.reset !== null || e.fin) terminalStreams += 1;
      }
      return {
        enabled: true, failed, trackedStreams: streams.size,
        resetStreams, stopStreams, finStreams, terminalStreams, ...c,
      };
    },
  };
}

test('seeded randomized model, both peer roles', () => {
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5;
    return (seed >>> 0) / 4294967296;
  };
  let steps = 0;
  for (const peerRole of ['server', 'client']) {
    const opts = {
      enabled: true, peerRole,
      maxDuplicateSignals: 3, maxTrackedStreams: 24, maxViolations: 40,
    };
    const g = new EpochStreamResetGuard(opts);
    const m = makeModel(opts);
    for (let i = 0; i < 20000; i += 1) {
      steps += 1;
      const roll = rnd();
      // small id pool (all 4 types) + occasional out-of-range
      const streamId = rnd() < 0.02
        ? MAX_VARINT + BigInt(1 + Math.floor(rnd() * 4))
        : BigInt(Math.floor(rnd() * 40));
      const errorCode = rnd() < 0.02
        ? MAX_VARINT + 1n
        : BigInt(Math.floor(rnd() * 3));
      let got; let want;
      if (roll < 0.35) {
        got = g.observeReset({ streamId, errorCode });
        want = m.signal('reset', streamId, errorCode);
      } else if (roll < 0.65) {
        got = g.observeStopSending({ streamId, errorCode });
        want = m.signal('stop', streamId, errorCode);
      } else if (roll < 0.85) {
        got = g.observeFin({ streamId });
        want = m.signal('fin', streamId, null);
      } else {
        got = g.forget({ streamId });
        want = m.forget(streamId);
      }
      assert.deepEqual(got, want, `step ${i} peer=${peerRole}`);
      if (i % 997 === 0) assert.deepEqual(g.snapshot(), m.snapshot());
    }
    assert.deepEqual(g.snapshot(), m.snapshot());
  }
  assert.equal(steps, 40000);
});
