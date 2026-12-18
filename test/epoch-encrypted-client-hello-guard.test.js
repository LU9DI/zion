
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochEncryptedClientHelloGuard,
} from '../src/epoch-encrypted-client-hello-guard.js';

const hello = (offerKind, configId, payloadBytes, outerNameIsPublicName) => ({
  offerKind,
  configId,
  payloadBytes,
  outerNameIsPublicName,
});
const real = (id = 7, bytes = 512) => hello('real', id, bytes, true);
const grease = (id = 200, bytes = 512) => hello('grease', id, bytes, false);
const absent = () => hello('absent', null, 0, false);
const sh = (accepted, signalValid) => ({ accepted, signalValid });
const ee = (retryConfigCount, outerCertificateVerified) => ({
  retryConfigCount,
  outerCertificateVerified,
});
const ok = { admitted: true, reason: null };
const no = (reason) => ({ admitted: false, reason });
const on = (extra = {}) =>
  new EpochEncryptedClientHelloGuard({ enabled: true, ...extra });

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochEncryptedClientHelloGuard();
  assert.deepEqual(g.noteEncryptedExtensions(ee(99, false)), ok);
  assert.deepEqual(g.noteClientHello(real()), ok);
  assert.deepEqual(g.noteClientHello(grease()), ok);
  assert.deepEqual(g.noteServerHello(sh(true, false)), ok);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.admitted + s.denied + s.retryConfigCount + s.payloadBytesTotal, 0);
  assert.equal(s.clientHelloSeen, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  for (const bad of [
    { enabled: 'yes' },
    { maxPayloadBytes: 0 },
    { maxPayloadBytes: 16 * 1024 * 1024 + 1 },
    { maxPayloadBytes: 1.5 },
    { maxRetryConfigs: -1 },
    { maxRetryConfigs: 65 },
    { requireEchAcceptance: 'yes' },
    { unknown: true },
    null,
    [],
  ]) {
    assert.throws(() => new EpochEncryptedClientHelloGuard(bad), TypeError);
  }
  assert.equal(on().snapshot().enabled, true);
});

test('happy paths: accepted, rejected+retry, grease+retry, absent, retry hello', () => {
  const g = on();
  assert.deepEqual(g.noteClientHello(real(7, 512)), ok);
  assert.deepEqual(g.noteSecondClientHello(real(7, 640)), ok); // payload may change
  assert.deepEqual(g.noteServerHello(sh(true, true)), ok);
  assert.deepEqual(g.noteEncryptedExtensions(ee(0, false)), ok);
  let s = g.snapshot();
  assert.equal(s.echOffered, true);
  assert.equal(s.echAccepted, true);
  assert.equal(s.payloadBytesTotal, 1152);

  // Real offer not accepted; retry configs after outer cert verified.
  const a = on();
  a.noteClientHello(real());
  assert.deepEqual(a.noteServerHello(sh(false, false)), ok);
  assert.deepEqual(a.noteEncryptedExtensions(ee(3, true)), ok);
  assert.equal(a.snapshot().retryConfigCount, 3);
  assert.equal(a.snapshot().echAccepted, false);

  // GREASE elicits retry configs the same way.
  const b = on();
  b.noteClientHello(grease());
  b.noteServerHello(sh(false, false));
  assert.deepEqual(b.noteEncryptedExtensions(ee(1, true)), ok);
  assert.equal(b.snapshot().greaseOffered, true);

  // No offer at all: plain handshake.
  const c = on();
  c.noteClientHello(absent());
  c.noteServerHello(sh(false, false));
  assert.deepEqual(c.noteEncryptedExtensions(ee(0, false)), ok);
});

test('denial table: every reason, unmutated', () => {
  const cases = [
    // [setup events, event, reason]
    [[real()], real(), 'duplicate-client-hello'],
    [[], hello('absent', 1, 0, false), 'ech-absent-contradiction'],
    [[], hello('absent', null, 5, false), 'ech-absent-contradiction'],
    [[], hello('absent', null, 0, true), 'ech-absent-contradiction'],
    [[], hello('real', null, 512, true), 'ech-offer-without-config-id'],
    [[], hello('grease', null, 512, false), 'ech-offer-without-config-id'],
    [[], real(7, 0), 'ech-payload-empty'],
    [[], real(7, 16385), 'ech-payload-too-large'],
    [[], hello('real', 7, 512, false), 'outer-name-not-public-name'],
    [[], hello('grease', 7, 512, true), 'grease-claims-public-name'],
  ];
  for (const [setup, event, reason] of cases) {
    const g = on();
    for (const e of setup) g.noteClientHello(e);
    const before = g.snapshot();
    assert.deepEqual(g.noteClientHello(event), no(reason), reason);
    const after = g.snapshot();
    assert.equal(after.denied, before.denied + 1);
    assert.deepEqual({ ...after, denied: before.denied }, before, reason);
  }

  // Second ClientHello denials.
  {
    const g = on();
    assert.deepEqual(g.noteSecondClientHello(real()), no('second-client-hello-before-client-hello'));
    g.noteClientHello(real(7));
    assert.deepEqual(g.noteSecondClientHello(real(8)), no('ech-offer-changed-on-retry'));
    assert.deepEqual(g.noteSecondClientHello(grease(7)), no('ech-offer-changed-on-retry'));
    assert.deepEqual(g.noteSecondClientHello(real(7)), ok); // denial did not pin state
    assert.deepEqual(g.noteSecondClientHello(real(7)), no('duplicate-second-client-hello'));
  }
  {
    const g = on();
    g.noteClientHello(real());
    g.noteServerHello(sh(true, true));
    assert.deepEqual(g.noteSecondClientHello(real()), no('second-client-hello-after-server-hello'));
  }

  // ServerHello denials.
  {
    const g = on();
    assert.deepEqual(g.noteServerHello(sh(false, false)), no('server-hello-before-client-hello'));
    g.noteClientHello(absent());
    assert.deepEqual(g.noteServerHello(sh(true, true)), no('acceptance-without-offer'));
    assert.deepEqual(g.noteServerHello(sh(false, true)), no('acceptance-signal-without-acceptance'));
    assert.deepEqual(g.noteServerHello(sh(false, false)), ok);
    assert.deepEqual(g.noteServerHello(sh(false, false)), no('duplicate-server-hello'));
  }
  {
    const g = on();
    g.noteClientHello(grease());
    assert.deepEqual(g.noteServerHello(sh(true, true)), no('grease-accepted'));
    assert.deepEqual(g.noteServerHello(sh(false, false)), ok);
  }
  {
    const g = on();
    g.noteClientHello(real());
    assert.deepEqual(g.noteServerHello(sh(true, false)), no('acceptance-signal-invalid'));
    assert.deepEqual(g.noteServerHello(sh(true, true)), ok);
  }

  // EncryptedExtensions denials.
  {
    const g = on();
    g.noteClientHello(real());
    assert.deepEqual(g.noteEncryptedExtensions(ee(0, false)), no('encrypted-extensions-before-server-hello'));
    g.noteServerHello(sh(true, true));
    assert.deepEqual(g.noteEncryptedExtensions(ee(1, true)), no('retry-configs-after-acceptance'));
    assert.deepEqual(g.noteEncryptedExtensions(ee(0, false)), ok);
    assert.deepEqual(g.noteEncryptedExtensions(ee(0, false)), no('duplicate-encrypted-extensions'));
  }
  {
    const g = on();
    g.noteClientHello(absent());
    g.noteServerHello(sh(false, false));
    assert.deepEqual(g.noteEncryptedExtensions(ee(1, true)), no('retry-configs-without-offer'));
  }
  {
    const g = on();
    g.noteClientHello(real());
    g.noteServerHello(sh(false, false));
    assert.deepEqual(g.noteEncryptedExtensions(ee(9, true)), no('too-many-retry-configs'));
    assert.deepEqual(g.noteEncryptedExtensions(ee(2, false)), no('retry-configs-before-outer-cert-verification'));
    assert.deepEqual(g.noteEncryptedExtensions(ee(2, true)), ok);
  }
});

test('requireEchAcceptance policy: real only, off by default', () => {
  const g = on({ requireEchAcceptance: true });
  g.noteClientHello(real());
  assert.deepEqual(g.noteServerHello(sh(false, false)), no('ech-required-but-not-accepted'));
  assert.deepEqual(g.noteServerHello(sh(true, true)), ok); // unmutated

  const a = on({ requireEchAcceptance: true });
  a.noteClientHello(grease());
  assert.deepEqual(a.noteServerHello(sh(false, false)), ok); // grease exempt

  const b = on({ requireEchAcceptance: true, maxRetryConfigs: 0 });
  b.noteClientHello(grease());
  b.noteServerHello(sh(false, false));
  assert.deepEqual(b.noteEncryptedExtensions(ee(1, true)), no('too-many-retry-configs'));
});

test('invalid shape throws unmutated, even when disabled', () => {
  for (const g of [on(), new EpochEncryptedClientHelloGuard()]) {
    const before = g.snapshot();
    for (const bad of [
      () => g.noteClientHello(null),
      () => g.noteClientHello({ offerKind: 'real' }),
      () => g.noteClientHello(hello('bogus', 1, 1, true)),
      () => g.noteClientHello(hello('real', 256, 1, true)),
      () => g.noteClientHello(hello('real', -1, 1, true)),
      () => g.noteClientHello(hello('real', 1.5, 1, true)),
      () => g.noteClientHello(hello('real', 1, -1, true)),
      () => g.noteClientHello(hello('real', 1, 1, 'yes')),
      () => g.noteClientHello({ ...real(), extra: 1 }),
      () => g.noteSecondClientHello(hello('real', 1, 1)),
      () => g.noteServerHello({ accepted: 'yes', signalValid: true }),
      () => g.noteServerHello({ accepted: true }),
      () => g.noteEncryptedExtensions(ee(-1, true)),
      () => g.noteEncryptedExtensions(ee(1.5, true)),
      () => g.noteEncryptedExtensions(ee(1025, true)),
      () => g.noteEncryptedExtensions(ee(1, 'yes')),
    ]) {
      assert.throws(bad, TypeError);
    }
    assert.deepEqual(g.snapshot(), before);
  }
});

test('reset restores initial state; snapshot has counts/flags only', () => {
  const g = on();
  g.noteClientHello(real(42, 100));
  g.noteServerHello(sh(true, true));
  g.noteEncryptedExtensions(ee(0, false));
  const s = g.snapshot();
  assert.ok(!JSON.stringify(s).includes('42'), 'no config id in snapshot');
  g.reset();
  assert.deepEqual(g.snapshot(), on().snapshot());
  assert.deepEqual(g.noteClientHello(grease()), ok);
});

// Independent model of the same spec, for the randomized run.
function makeModel(cfg) {
  const st = {
    offer: null, second: false, shSeen: false, accepted: false,
    eeSeen: false, retry: 0, admitted: 0, denied: 0, payload: 0,
  };
  const deny = (reason) => { st.denied += 1; return { admitted: false, reason }; };
  const admit = () => { st.admitted += 1; return { admitted: true, reason: null }; };
  const problem = (h) => {
    if (h.offerKind === 'absent') {
      return h.configId !== null || h.payloadBytes !== 0 || h.outerNameIsPublicName
        ? 'ech-absent-contradiction' : null;
    }
    if (h.configId === null) return 'ech-offer-without-config-id';
    if (h.payloadBytes === 0) return 'ech-payload-empty';
    if (h.payloadBytes > cfg.maxPayloadBytes) return 'ech-payload-too-large';
    if (h.offerKind === 'real' && !h.outerNameIsPublicName) return 'outer-name-not-public-name';
    if (h.offerKind === 'grease' && h.outerNameIsPublicName) return 'grease-claims-public-name';
    return null;
  };
  return {
    hello(h) {
      if (st.offer) return deny('duplicate-client-hello');
      const p = problem(h); if (p) return deny(p);
      st.offer = { offerKind: h.offerKind, configId: h.configId };
      st.payload += h.payloadBytes;
      return admit();
    },
    second(h) {
      if (!st.offer) return deny('second-client-hello-before-client-hello');
      if (st.second) return deny('duplicate-second-client-hello');
      if (st.shSeen) return deny('second-client-hello-after-server-hello');
      const p = problem(h); if (p) return deny(p);
      if (h.offerKind !== st.offer.offerKind || h.configId !== st.offer.configId) {
        return deny('ech-offer-changed-on-retry');
      }
      st.second = true; st.payload += h.payloadBytes;
      return admit();
    },
    serverHello(e) {
      if (!st.offer) return deny('server-hello-before-client-hello');
      if (st.shSeen) return deny('duplicate-server-hello');
      if (e.accepted && st.offer.offerKind === 'absent') return deny('acceptance-without-offer');
      if (e.accepted && st.offer.offerKind === 'grease') return deny('grease-accepted');
      if (e.accepted && !e.signalValid) return deny('acceptance-signal-invalid');
      if (!e.accepted && e.signalValid) return deny('acceptance-signal-without-acceptance');
      if (!e.accepted && cfg.requireEchAcceptance && st.offer.offerKind === 'real') {
        return deny('ech-required-but-not-accepted');
      }
      st.shSeen = true; st.accepted = e.accepted;
      return admit();
    },
    extensions(e) {
      if (!st.shSeen) return deny('encrypted-extensions-before-server-hello');
      if (st.eeSeen) return deny('duplicate-encrypted-extensions');
      if (e.retryConfigCount > 0) {
        if (st.offer.offerKind === 'absent') return deny('retry-configs-without-offer');
        if (st.accepted) return deny('retry-configs-after-acceptance');
        if (e.retryConfigCount > cfg.maxRetryConfigs) return deny('too-many-retry-configs');
        if (!e.outerCertificateVerified) return deny('retry-configs-before-outer-cert-verification');
      }
      st.eeSeen = true; st.retry = e.retryConfigCount;
      return admit();
    },
    snapshot() {
      return {
        enabled: true,
        admitted: st.admitted,
        denied: st.denied,
        clientHelloSeen: st.offer !== null,
        echOffered: st.offer !== null && st.offer.offerKind === 'real',
        greaseOffered: st.offer !== null && st.offer.offerKind === 'grease',
        secondClientHelloSeen: st.second,
        serverHelloSeen: st.shSeen,
        echAccepted: st.shSeen && st.accepted,
        encryptedExtensionsSeen: st.eeSeen,
        retryConfigCount: st.retry,
        payloadBytesTotal: st.payload,
      };
    },
  };
}

test('seeded randomized model: 400 rounds x 60 steps = 24000 steps', () => {
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5;
    seed >>>= 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const configs = [
    { maxPayloadBytes: 16384, maxRetryConfigs: 8, requireEchAcceptance: false },
    { maxPayloadBytes: 512, maxRetryConfigs: 2, requireEchAcceptance: true },
    { maxPayloadBytes: 64, maxRetryConfigs: 0, requireEchAcceptance: false },
  ];
  const hellos = [
    real(7, 512), real(7, 64), real(8, 512), real(7, 0), real(7, 20000),
    grease(200, 512), grease(7, 512), absent(),
    hello('real', null, 512, true), hello('real', 7, 512, false),
    hello('grease', 7, 512, true), hello('absent', 3, 0, false),
  ];
  for (let round = 0; round < 400; round += 1) {
    const cfg = configs[round % configs.length];
    const g = on(cfg);
    const m = makeModel(cfg);
    for (let step = 0; step < 60; step += 1) {
      const kind = Math.floor(rnd() * 4);
      let got; let want;
      if (kind === 0) {
        const h = pick(hellos); got = g.noteClientHello(h); want = m.hello(h);
      } else if (kind === 1) {
        const h = pick(hellos); got = g.noteSecondClientHello(h); want = m.second(h);
      } else if (kind === 2) {
        const e = sh(rnd() < 0.5, rnd() < 0.5);
        got = g.noteServerHello(e); want = m.serverHello(e);
      } else {
        const e = ee(pick([0, 1, 2, 3, 8, 9]), rnd() < 0.5);
        got = g.noteEncryptedExtensions(e); want = m.extensions(e);
      }
      assert.deepEqual(got, want, `round ${round} step ${step}`);
      assert.deepEqual(g.snapshot(), m.snapshot(), `round ${round} step ${step} snapshot`);
    }
  }
});
