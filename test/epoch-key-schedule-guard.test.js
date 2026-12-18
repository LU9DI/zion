
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochKeyScheduleGuard } from '../src/epoch-key-schedule-guard.js';

const KINDS = [
  'binder', 'client-early-traffic', 'early-exporter',
  'client-handshake-traffic', 'server-handshake-traffic',
  'client-application-traffic', 'server-application-traffic',
  'exporter', 'resumption',
];

function enabled(opts = {}) {
  return new EpochKeyScheduleGuard({ enabled: true, ...opts });
}
// Drive a guard to master-secret stage (PSK, SHA-256).
function toMaster(g) {
  assert.equal(g.noteEarlySecret({ hashBytes: 32, psk: true, secretBytes: 32 }).admitted, true);
  assert.equal(g.noteDerive({ kind: 'binder', secretBytes: 32 }).admitted, true);
  assert.equal(g.noteHandshakeSecret({ secretBytes: 32 }).admitted, true);
  assert.equal(g.noteDerive({ kind: 'client-handshake-traffic', secretBytes: 32 }).admitted, true);
  assert.equal(g.noteDerive({ kind: 'server-handshake-traffic', secretBytes: 32 }).admitted, true);
  assert.equal(g.noteFinished({ side: 'server' }).admitted, true);
  assert.equal(g.noteMasterSecret({ secretBytes: 32 }).admitted, true);
}

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochKeyScheduleGuard();
  assert.deepEqual(g.noteEarlySecret({}), { admitted: true, disabled: true });
  assert.deepEqual(g.noteDerive({ kind: 'nope' }), { admitted: true, disabled: true });
  assert.deepEqual(g.noteFinished({ side: 'x' }), { admitted: true, disabled: true });
  assert.deepEqual(g.noteDiscard({ stage: 'x' }), { admitted: true, disabled: true });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.hashBytes, 0);
  assert.equal(s.counters.derivations, 0);
  assert.equal(s.counters.denials, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochKeyScheduleGuard(null), TypeError);
  assert.throws(() => new EpochKeyScheduleGuard({ enabled: 1 }), TypeError);
  assert.throws(() => new EpochKeyScheduleGuard({ bogus: 1 }), TypeError);
  assert.throws(() => new EpochKeyScheduleGuard({ maxBinders: 0 }), TypeError);
  assert.throws(() => new EpochKeyScheduleGuard({ maxBinders: 17 }), TypeError);
  assert.throws(() => new EpochKeyScheduleGuard({ maxBinders: 1.5 }), TypeError);
  assert.equal(enabled({ maxBinders: 16 }).snapshot().maxBinders, 16);
  assert.equal(enabled().snapshot().maxBinders, 4);
});

test('happy path PSK: full schedule to complete + discards', () => {
  const g = enabled();
  toMaster(g);
  for (const kind of ['client-application-traffic', 'server-application-traffic', 'exporter']) {
    assert.equal(g.noteDerive({ kind, secretBytes: 32 }).admitted, true, kind);
  }
  // Resumption waits for client Finished.
  assert.deepEqual(g.noteDerive({ kind: 'resumption', secretBytes: 32 }),
    { admitted: false, reason: 'client-finished-pending' });
  assert.equal(g.noteFinished({ side: 'client' }).admitted, true);
  assert.equal(g.noteDerive({ kind: 'resumption', secretBytes: 32 }).admitted, true);
  assert.equal(g.snapshot().complete, true);
  for (const stage of ['early', 'handshake', 'master']) {
    assert.equal(g.noteDiscard({ stage }).admitted, true, stage);
  }
  const s = g.snapshot();
  assert.equal(s.derivedCount, 6);
  assert.equal(s.binderCount, 1);
  assert.deepEqual(s.counters, {
    earlySecrets: 1, handshakeSecrets: 1, masterSecrets: 1,
    derivations: 7, binders: 1, finished: 2, discards: 3, denials: 1,
  });
});

test('no-PSK: early derivations denied psk-required, rest proceeds', () => {
  const g = enabled();
  assert.equal(g.noteEarlySecret({ hashBytes: 48, psk: false, secretBytes: 48 }).admitted, true);
  for (const kind of ['binder', 'client-early-traffic', 'early-exporter']) {
    assert.deepEqual(g.noteDerive({ kind, secretBytes: 48 }),
      { admitted: false, reason: 'psk-required' }, kind);
  }
  assert.equal(g.noteHandshakeSecret({ secretBytes: 48 }).admitted, true);
  assert.equal(g.snapshot().psk, false);
});

test('early secret: hash length pinning and length mismatch, unmutated', () => {
  const g = enabled();
  assert.deepEqual(g.noteEarlySecret({ hashBytes: 20, psk: true, secretBytes: 20 }),
    { admitted: false, reason: 'unsupported-hash-length' });
  assert.deepEqual(g.noteEarlySecret({ hashBytes: 32, psk: true, secretBytes: 31 }),
    { admitted: false, reason: 'secret-length-mismatch' });
  assert.equal(g.snapshot().earlySecret, false);
  assert.equal(g.noteEarlySecret({ hashBytes: 64, psk: true, secretBytes: 64 }).admitted, true);
  assert.deepEqual(g.noteEarlySecret({ hashBytes: 32, psk: false, secretBytes: 32 }),
    { admitted: false, reason: 'already-early-secret' });
  assert.equal(g.snapshot().hashBytes, 64);
  assert.equal(g.snapshot().counters.denials, 3);
});

test('stage order denials', () => {
  const g = enabled();
  assert.deepEqual(g.noteHandshakeSecret({ secretBytes: 32 }),
    { admitted: false, reason: 'early-secret-pending' });
  assert.deepEqual(g.noteMasterSecret({ secretBytes: 32 }),
    { admitted: false, reason: 'handshake-secret-pending' });
  assert.deepEqual(g.noteDerive({ kind: 'exporter', secretBytes: 32 }),
    { admitted: false, reason: 'stage-not-reached' });
  assert.deepEqual(g.noteFinished({ side: 'server' }),
    { admitted: false, reason: 'handshake-traffic-pending' });
  assert.deepEqual(g.noteFinished({ side: 'client' }),
    { admitted: false, reason: 'server-finished-pending' });
  g.noteEarlySecret({ hashBytes: 32, psk: true, secretBytes: 32 });
  assert.deepEqual(g.noteDerive({ kind: 'client-handshake-traffic', secretBytes: 32 }),
    { admitted: false, reason: 'stage-not-reached' });
  g.noteHandshakeSecret({ secretBytes: 32 });
  assert.deepEqual(g.noteHandshakeSecret({ secretBytes: 32 }),
    { admitted: false, reason: 'already-handshake-secret' });
  // Early stage closed once handshake secret exists.
  assert.deepEqual(g.noteDerive({ kind: 'binder', secretBytes: 32 }),
    { admitted: false, reason: 'early-stage-closed' });
  // Master needs both handshake traffic secrets, then server Finished.
  assert.deepEqual(g.noteMasterSecret({ secretBytes: 32 }),
    { admitted: false, reason: 'handshake-traffic-pending' });
  g.noteDerive({ kind: 'client-handshake-traffic', secretBytes: 32 });
  g.noteDerive({ kind: 'server-handshake-traffic', secretBytes: 32 });
  assert.deepEqual(g.noteMasterSecret({ secretBytes: 32 }),
    { admitted: false, reason: 'server-finished-pending' });
  g.noteFinished({ side: 'server' });
  assert.deepEqual(g.noteFinished({ side: 'server' }),
    { admitted: false, reason: 'already-finished' });
  assert.equal(g.noteMasterSecret({ secretBytes: 32 }).admitted, true);
  assert.deepEqual(g.noteMasterSecret({ secretBytes: 32 }),
    { admitted: false, reason: 'already-master-secret' });
});

test('duplicate derivation, binder limit, length mismatch on derive', () => {
  const g = enabled({ maxBinders: 2 });
  g.noteEarlySecret({ hashBytes: 32, psk: true, secretBytes: 32 });
  assert.equal(g.noteDerive({ kind: 'binder', secretBytes: 32 }).admitted, true);
  assert.equal(g.noteDerive({ kind: 'binder', secretBytes: 32 }).admitted, true);
  assert.deepEqual(g.noteDerive({ kind: 'binder', secretBytes: 32 }),
    { admitted: false, reason: 'binder-limit' });
  assert.equal(g.noteDerive({ kind: 'early-exporter', secretBytes: 32 }).admitted, true);
  assert.deepEqual(g.noteDerive({ kind: 'early-exporter', secretBytes: 32 }),
    { admitted: false, reason: 'already-derived' });
  assert.deepEqual(g.noteDerive({ kind: 'client-early-traffic', secretBytes: 48 }),
    { admitted: false, reason: 'secret-length-mismatch' });
  assert.equal(g.snapshot().binderCount, 2);
  assert.equal(g.snapshot().derivedCount, 1);
});

test('discard discipline', () => {
  const g = enabled();
  assert.deepEqual(g.noteDiscard({ stage: 'early' }),
    { admitted: false, reason: 'stage-not-reached' });
  g.noteEarlySecret({ hashBytes: 32, psk: true, secretBytes: 32 });
  assert.deepEqual(g.noteDiscard({ stage: 'early' }),
    { admitted: false, reason: 'discard-too-early' });
  g.noteHandshakeSecret({ secretBytes: 32 });
  assert.deepEqual(g.noteDiscard({ stage: 'handshake' }),
    { admitted: false, reason: 'discard-too-early' });
  assert.equal(g.noteDiscard({ stage: 'early' }).admitted, true);
  assert.deepEqual(g.noteDiscard({ stage: 'early' }),
    { admitted: false, reason: 'already-discarded' });
  assert.deepEqual(g.noteDerive({ kind: 'binder', secretBytes: 32 }),
    { admitted: false, reason: 'secret-discarded' });

  const h = enabled();
  toMaster(h);
  assert.deepEqual(h.noteDiscard({ stage: 'master' }),
    { admitted: false, reason: 'discard-too-early' });
  h.noteDerive({ kind: 'client-application-traffic', secretBytes: 32 });
  h.noteDerive({ kind: 'server-application-traffic', secretBytes: 32 });
  assert.deepEqual(h.noteDiscard({ stage: 'master' }),
    { admitted: false, reason: 'discard-too-early' });
  h.noteDerive({ kind: 'exporter', secretBytes: 32 });
  assert.equal(h.noteDiscard({ stage: 'master' }).admitted, true);
  // Resumption after master discard: denied even after client Finished.
  h.noteFinished({ side: 'client' });
  assert.deepEqual(h.noteDerive({ kind: 'resumption', secretBytes: 32 }),
    { admitted: false, reason: 'secret-discarded' });
  // Handshake traffic after master: stage closed (not yet discarded).
  assert.deepEqual(h.noteDerive({ kind: 'client-handshake-traffic', secretBytes: 32 }),
    { admitted: false, reason: 'handshake-stage-closed' });
});

test('invalid shape throws unmutated', () => {
  const g = enabled();
  const before = g.snapshot();
  assert.throws(() => g.noteEarlySecret(null), TypeError);
  assert.throws(() => g.noteEarlySecret({ hashBytes: 32, psk: true }), TypeError);
  assert.throws(() => g.noteEarlySecret({ hashBytes: 32, psk: 1, secretBytes: 32 }), TypeError);
  assert.throws(() => g.noteDerive({ kind: 'nope', secretBytes: 32 }), TypeError);
  assert.throws(() => g.noteDerive({ kind: 'binder', secretBytes: 0 }), TypeError);
  assert.throws(() => g.noteDerive({ kind: 'binder', secretBytes: 32, x: 1 }), TypeError);
  assert.throws(() => g.noteFinished({ side: 'peer' }), TypeError);
  assert.throws(() => g.noteDiscard({ stage: 'application' }), TypeError);
  assert.throws(() => g.noteHandshakeSecret({}), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores initial state', () => {
  const g = enabled();
  toMaster(g);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.hashBytes, 0);
  assert.equal(s.earlySecret, false);
  assert.equal(s.derivedCount, 0);
  assert.equal(s.counters.derivations, 0);
  assert.equal(g.noteEarlySecret({ hashBytes: 32, psk: false, secretBytes: 32 }).admitted, true);
});

test('snapshot counts/flags only', () => {
  const g = enabled();
  toMaster(g);
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'binderCount', 'clientFinished', 'complete', 'counters', 'derivedCount',
    'earlyDiscarded', 'earlySecret', 'enabled', 'handshakeDiscarded',
    'handshakeSecret', 'hashBytes', 'masterDiscarded', 'masterSecret',
    'maxBinders', 'psk', 'serverFinished',
  ]);
});

// Independent plain-object model of the documented semantics.
function makeModel(maxBinders) {
  const stageOf = {
    binder: 'early', 'client-early-traffic': 'early', 'early-exporter': 'early',
    'client-handshake-traffic': 'handshake', 'server-handshake-traffic': 'handshake',
    'client-application-traffic': 'master', 'server-application-traffic': 'master',
    exporter: 'master', resumption: 'master',
  };
  const m = {
    hashBytes: 0, psk: false, binders: 0,
    stage: { early: false, handshake: false, master: false },
    discarded: { early: false, handshake: false, master: false },
    derived: new Set(), finished: { server: false, client: false },
    counters: {
      earlySecrets: 0, handshakeSecrets: 0, masterSecrets: 0,
      derivations: 0, binders: 0, finished: 0, discards: 0, denials: 0,
    },
  };
  const deny = (reason) => { m.counters.denials += 1; return { admitted: false, reason }; };
  return {
    early({ hashBytes, psk, secretBytes }) {
      if (m.stage.early) return deny('already-early-secret');
      if (![32, 48, 64].includes(hashBytes)) return deny('unsupported-hash-length');
      if (secretBytes !== hashBytes) return deny('secret-length-mismatch');
      m.hashBytes = hashBytes; m.psk = psk; m.stage.early = true;
      m.counters.earlySecrets += 1;
      return { admitted: true, hashBytes, psk };
    },
    handshake({ secretBytes }) {
      if (!m.stage.early) return deny('early-secret-pending');
      if (m.stage.handshake) return deny('already-handshake-secret');
      if (m.discarded.early) return deny('secret-discarded');
      if (secretBytes !== m.hashBytes) return deny('secret-length-mismatch');
      m.stage.handshake = true; m.counters.handshakeSecrets += 1;
      return { admitted: true };
    },
    master({ secretBytes }) {
      if (!m.stage.handshake) return deny('handshake-secret-pending');
      if (m.stage.master) return deny('already-master-secret');
      if (m.discarded.handshake) return deny('secret-discarded');
      if (!m.derived.has('client-handshake-traffic')
          || !m.derived.has('server-handshake-traffic')) {
        return deny('handshake-traffic-pending');
      }
      if (!m.finished.server) return deny('server-finished-pending');
      if (secretBytes !== m.hashBytes) return deny('secret-length-mismatch');
      m.stage.master = true; m.counters.masterSecrets += 1;
      return { admitted: true };
    },
    derive({ kind, secretBytes }) {
      const stage = stageOf[kind];
      if (!m.stage[stage]) return deny('stage-not-reached');
      if (m.discarded[stage]) return deny('secret-discarded');
      if (stage === 'early' && m.stage.handshake) return deny('early-stage-closed');
      if (stage === 'handshake' && m.stage.master) return deny('handshake-stage-closed');
      if (stage === 'early' && !m.psk) return deny('psk-required');
      if (kind === 'binder') {
        if (m.binders >= maxBinders) return deny('binder-limit');
      } else if (m.derived.has(kind)) return deny('already-derived');
      if (kind === 'resumption' && !m.finished.client) {
        return deny('client-finished-pending');
      }
      if (secretBytes !== m.hashBytes) return deny('secret-length-mismatch');
      if (kind === 'binder') { m.binders += 1; m.counters.binders += 1; }
      else m.derived.add(kind);
      m.counters.derivations += 1;
      return { admitted: true, kind, derivations: m.counters.derivations };
    },
    finished({ side }) {
      if (m.finished[side]) return deny('already-finished');
      if (side === 'server') {
        if (!m.derived.has('client-handshake-traffic')
            || !m.derived.has('server-handshake-traffic')) {
          return deny('handshake-traffic-pending');
        }
      } else if (!m.finished.server) return deny('server-finished-pending');
      m.finished[side] = true; m.counters.finished += 1;
      return { admitted: true, side };
    },
    discard({ stage }) {
      if (!m.stage[stage]) return deny('stage-not-reached');
      if (m.discarded[stage]) return deny('already-discarded');
      if (stage === 'early' && !m.stage.handshake) return deny('discard-too-early');
      if (stage === 'handshake' && !m.stage.master) return deny('discard-too-early');
      if (stage === 'master'
          && (!m.derived.has('client-application-traffic')
            || !m.derived.has('server-application-traffic')
            || !m.derived.has('exporter'))) return deny('discard-too-early');
      m.discarded[stage] = true; m.counters.discards += 1;
      return { admitted: true, stage };
    },
    snapshot() {
      return {
        enabled: true, maxBinders, hashBytes: m.hashBytes, psk: m.psk,
        earlySecret: m.stage.early, handshakeSecret: m.stage.handshake,
        masterSecret: m.stage.master,
        earlyDiscarded: m.discarded.early,
        handshakeDiscarded: m.discarded.handshake,
        masterDiscarded: m.discarded.master,
        derivedCount: m.derived.size, binderCount: m.binders,
        serverFinished: m.finished.server, clientFinished: m.finished.client,
        complete: m.stage.master
          && m.derived.has('client-application-traffic')
          && m.derived.has('server-application-traffic')
          && m.derived.has('exporter') && m.finished.client,
        counters: { ...m.counters },
      };
    },
  };
}

test('seeded randomized model vs independent implementation', () => {
  let seed = 0x5eed79;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const reasons = new Set();
  let admissions = 0;
  for (const maxBinders of [1, 4]) {
    for (let trial = 0; trial < 60; trial += 1) {
      const g = enabled({ maxBinders });
      const m = makeModel(maxBinders);
      for (let step = 0; step < 250; step += 1) {
        const op = Math.floor(rnd() * 8);
        const secretBytes = pick([16, 32, 32, 32, 48, 64]);
        let got; let want;
        if (op === 0) {
          const input = {
            hashBytes: pick([20, 32, 32, 48, 64]),
            psk: rnd() < 0.6, secretBytes,
          };
          got = g.noteEarlySecret(input); want = m.early(input);
        } else if (op === 1) {
          got = g.noteHandshakeSecret({ secretBytes });
          want = m.handshake({ secretBytes });
        } else if (op === 2) {
          got = g.noteMasterSecret({ secretBytes });
          want = m.master({ secretBytes });
        } else if (op <= 4) {
          const input = { kind: pick(KINDS), secretBytes };
          got = g.noteDerive(input); want = m.derive(input);
        } else if (op === 5) {
          const input = { side: pick(['server', 'client']) };
          got = g.noteFinished(input); want = m.finished(input);
        } else if (op === 6) {
          const input = { stage: pick(['early', 'handshake', 'master']) };
          got = g.noteDiscard(input); want = m.discard(input);
        } else {
          g.reset();
          // Rebuild model state by replaying nothing: fresh model.
          Object.assign(m, makeModel(maxBinders));
          continue;
        }
        assert.deepEqual(got, want, `op=${op} step=${step}`);
        if (got.admitted) admissions += 1; else reasons.add(got.reason);
      }
      assert.deepEqual(g.snapshot(), m.snapshot());
    }
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 14, `reasons=${[...reasons].join(',')}`);
});
