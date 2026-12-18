
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochApplicationSettingsGuard,
} from '../src/epoch-application-settings-guard.js';

const hello = (variant, offeredProtocols) => ({ variant, offeredProtocols });
const sel = (selectedProtocol) => ({ selectedProtocol });
const ee = (settingsVariant, settingsProtocol, settingsBytes) => ({
  settingsVariant,
  settingsProtocol,
  settingsBytes,
});
const ok = { admitted: true, reason: null };
const no = (reason) => ({ admitted: false, reason });
const on = (extra = {}) => new EpochApplicationSettingsGuard({ enabled: true, ...extra });

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochApplicationSettingsGuard();
  assert.deepEqual(g.noteEncryptedExtensions(ee('current', 'h2', 999999)), ok);
  assert.deepEqual(g.noteClientHello(hello('absent', ['h2'])), ok);
  assert.deepEqual(g.noteClientHello(hello('current', ['h2'])), ok);
  assert.deepEqual(g.noteAlpnSelection(sel(null)), ok);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.admitted + s.denied + s.offeredProtocolCount + s.settingsBytesTotal, 0);
  assert.equal(s.clientHelloSeen, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  for (const bad of [
    { enabled: 'yes' },
    { maxOfferedProtocols: 0 },
    { maxOfferedProtocols: 65 },
    { maxOfferedProtocols: 1.5 },
    { maxSettingsBytes: -1 },
    { maxSettingsBytes: 16 * 1024 * 1024 + 1 },
    { requireSettingsWhenOffered: 'yes' },
    { unknown: true },
    null,
    [],
  ]) {
    assert.throws(() => new EpochApplicationSettingsGuard(bad), TypeError);
  }
  assert.equal(on().snapshot().enabled, true);
});

test('happy paths: settings bound to selected+offered, absent, legacy, retry', () => {
  const g = on();
  assert.deepEqual(g.noteClientHello(hello('current', ['h2', 'h3'])), ok);
  assert.deepEqual(g.noteSecondClientHello(hello('current', ['h2', 'h3'])), ok);
  assert.deepEqual(g.noteAlpnSelection(sel('h3')), ok);
  assert.deepEqual(g.noteEncryptedExtensions(ee('current', 'h3', 128)), ok);
  let s = g.snapshot();
  assert.equal(s.serverSettingsPresent, true);
  assert.equal(s.settingsBytesTotal, 128);
  assert.equal(s.selectedProtocolOfferedForSettings, true);
  assert.equal(s.offeredProtocolCount, 2);

  // Server omits settings: admissible by default.
  const a = on();
  a.noteClientHello(hello('legacy', ['h2']));
  a.noteAlpnSelection(sel('h2'));
  assert.deepEqual(a.noteEncryptedExtensions(ee('absent', null, 0)), ok);
  assert.equal(a.snapshot().serverSettingsPresent, false);

  // No offer, no selection, no settings.
  const b = on();
  b.noteClientHello(hello('absent', []));
  b.noteAlpnSelection(sel(null));
  assert.deepEqual(b.noteEncryptedExtensions(ee('absent', null, 0)), ok);

  // Empty settings payload is admissible (length only is judged).
  const c = on();
  c.noteClientHello(hello('current', ['h2']));
  c.noteAlpnSelection(sel('h2'));
  assert.deepEqual(c.noteEncryptedExtensions(ee('current', 'h2', 0)), ok);
});

test('denials are fail-closed and unmutated', () => {
  const offered = (g) => g.noteClientHello(hello('current', ['h2', 'h3']));
  const selected = (g) => {
    offered(g);
    g.noteAlpnSelection(sel('h2'));
  };
  const cases = [
    [[offered], (g) => g.noteClientHello(hello('current', ['h2'])), 'duplicate-client-hello'],
    [[], (g) => g.noteClientHello(hello('absent', ['h2'])), 'settings-offer-without-extension'],
    [[], (g) => g.noteClientHello(hello('current', [])), 'empty-settings-offer'],
    [[], (g) => g.noteClientHello(hello('current', ['h2', 'h2'])), 'duplicate-offered-protocol'],
    [[], (g) => g.noteSecondClientHello(hello('current', ['h2'])), 'second-client-hello-before-client-hello'],
    [
      [offered, (g) => g.noteSecondClientHello(hello('current', ['h2', 'h3']))],
      (g) => g.noteSecondClientHello(hello('current', ['h2', 'h3'])),
      'duplicate-second-client-hello',
    ],
    [
      [selected],
      (g) => g.noteSecondClientHello(hello('current', ['h2', 'h3'])),
      'second-client-hello-after-selection',
    ],
    [
      [offered],
      (g) => g.noteSecondClientHello(hello('legacy', ['h2', 'h3'])),
      'settings-offer-changed-on-retry',
    ],
    [
      [offered],
      (g) => g.noteSecondClientHello(hello('current', ['h3', 'h2'])),
      'settings-offer-changed-on-retry',
    ],
    [[], (g) => g.noteAlpnSelection(sel('h2')), 'selection-before-client-hello'],
    [[selected], (g) => g.noteAlpnSelection(sel('h3')), 'duplicate-alpn-selection'],
    [[offered], (g) => g.noteEncryptedExtensions(ee('current', 'h2', 1)), 'settings-before-alpn-selection'],
    [
      [selected, (g) => g.noteEncryptedExtensions(ee('absent', null, 0))],
      (g) => g.noteEncryptedExtensions(ee('current', 'h2', 1)),
      'duplicate-server-settings',
    ],
    [
      [(g) => { g.noteClientHello(hello('absent', [])); g.noteAlpnSelection(sel('h2')); }],
      (g) => g.noteEncryptedExtensions(ee('current', 'h2', 1)),
      'settings-without-client-offer',
    ],
    [[selected], (g) => g.noteEncryptedExtensions(ee('legacy', 'h2', 1)), 'settings-variant-mismatch'],
    [
      [(g) => { offered(g); g.noteAlpnSelection(sel(null)); }],
      (g) => g.noteEncryptedExtensions(ee('current', 'h2', 1)),
      'settings-without-alpn-selection',
    ],
    [[selected], (g) => g.noteEncryptedExtensions(ee('current', 'h3', 1)), 'settings-for-unselected-protocol'],
    [
      [(g) => { g.noteClientHello(hello('current', ['h3'])); g.noteAlpnSelection(sel('h2')); }],
      (g) => g.noteEncryptedExtensions(ee('current', 'h2', 1)),
      'settings-for-unoffered-protocol',
    ],
    [[selected], (g) => g.noteEncryptedExtensions(ee('current', 'h2', 16385)), 'settings-too-large'],
    [[selected], (g) => g.noteEncryptedExtensions(ee('absent', 'h2', 0)), 'settings-absent-contradiction'],
    [[selected], (g) => g.noteEncryptedExtensions(ee('absent', null, 5)), 'settings-absent-contradiction'],
  ];
  for (const [setup, act, reason] of cases) {
    const g = on();
    for (const step of setup) step(g);
    const before = g.snapshot();
    assert.deepEqual(act(g), no(reason), reason);
    const after = g.snapshot();
    assert.equal(after.denied, before.denied + 1, reason);
    assert.deepEqual({ ...after, denied: before.denied }, before, `${reason} mutated state`);
  }
  // too-many needs a small cap
  const g = on({ maxOfferedProtocols: 2 });
  assert.deepEqual(g.noteClientHello(hello('current', ['a', 'b', 'c'])), no('too-many-offered-protocols'));
  // A denied offer does not pin state: a corrected offer is admitted.
  assert.deepEqual(g.noteClientHello(hello('current', ['a', 'b'])), ok);
});

test('requireSettingsWhenOffered is opt-in local policy', () => {
  const g = on({ requireSettingsWhenOffered: true });
  g.noteClientHello(hello('current', ['h2']));
  g.noteAlpnSelection(sel('h2'));
  assert.deepEqual(g.noteEncryptedExtensions(ee('absent', null, 0)), no('settings-required-but-absent'));
  // Denial unmutated: sending the settings afterwards works.
  assert.deepEqual(g.noteEncryptedExtensions(ee('current', 'h2', 4)), ok);
  // Selected protocol not offered for settings: absence is fine.
  const h = on({ requireSettingsWhenOffered: true });
  h.noteClientHello(hello('current', ['h3']));
  h.noteAlpnSelection(sel('h2'));
  assert.deepEqual(h.noteEncryptedExtensions(ee('absent', null, 0)), ok);
});

test('invalid shape throws unmutated, even when disabled', () => {
  for (const g of [on(), new EpochApplicationSettingsGuard()]) {
    const before = g.snapshot();
    for (const act of [
      () => g.noteClientHello(hello('bogus', ['h2'])),
      () => g.noteClientHello(hello('current', [''])),
      () => g.noteClientHello(hello('current', ['has space'])),
      () => g.noteClientHello({ variant: 'current' }),
      () => g.noteClientHello(null),
      () => g.noteAlpnSelection(sel('')),
      () => g.noteAlpnSelection({ selectedProtocol: 7 }),
      () => g.noteEncryptedExtensions(ee('current', 'h2', -1)),
      () => g.noteEncryptedExtensions(ee('current', 'h2', 1.5)),
      () => g.noteEncryptedExtensions({ settingsVariant: 'current', settingsProtocol: 'h2' }),
    ]) {
      assert.throws(act, TypeError);
    }
    assert.deepEqual(g.snapshot(), before);
  }
});

test('reset restores initial state; snapshot carries no names', () => {
  const g = on();
  g.noteClientHello(hello('current', ['secret-proto']));
  g.noteAlpnSelection(sel('secret-proto'));
  g.noteEncryptedExtensions(ee('current', 'secret-proto', 9));
  assert.ok(!JSON.stringify(g.snapshot()).includes('secret-proto'));
  g.reset();
  const s = g.snapshot();
  assert.equal(s.admitted + s.denied + s.settingsBytesTotal, 0);
  assert.equal(s.clientHelloSeen, false);
  assert.deepEqual(g.noteClientHello(hello('absent', [])), ok);
});

// Independent model of the same spec, for the randomized run.
function makeModel(cfg) {
  const m = {
    offer: null, second: false, selSeen: false, selected: null,
    eeSeen: false, eePresent: false, admitted: 0, denied: 0, bytes: 0,
  };
  const admit = () => { m.admitted += 1; return ok; };
  const deny = (r) => { m.denied += 1; return no(r); };
  const offerProblem = ({ variant, offeredProtocols }) => {
    if (variant === 'absent' && offeredProtocols.length) return 'settings-offer-without-extension';
    if (variant !== 'absent' && !offeredProtocols.length) return 'empty-settings-offer';
    if (offeredProtocols.length > cfg.maxOfferedProtocols) return 'too-many-offered-protocols';
    if (new Set(offeredProtocols).size !== offeredProtocols.length) return 'duplicate-offered-protocol';
    return null;
  };
  return {
    snapshot: () => ({
      enabled: true,
      admitted: m.admitted,
      denied: m.denied,
      clientHelloSeen: m.offer !== null,
      settingsOffered: m.offer !== null && m.offer.variant !== 'absent',
      offeredProtocolCount: m.offer === null ? 0 : m.offer.protocols.length,
      secondClientHelloSeen: m.second,
      alpnSelectionSeen: m.selSeen,
      alpnSelected: m.selSeen && m.selected !== null,
      selectedProtocolOfferedForSettings:
        m.offer !== null && m.selected !== null && m.offer.protocols.includes(m.selected),
      serverSettingsSeen: m.eeSeen,
      serverSettingsPresent: m.eePresent,
      settingsBytesTotal: m.bytes,
    }),
    hello(input) {
      if (m.offer) return deny('duplicate-client-hello');
      const p = offerProblem(input);
      if (p) return deny(p);
      m.offer = { variant: input.variant, protocols: [...input.offeredProtocols] };
      return admit();
    },
    second(input) {
      if (!m.offer) return deny('second-client-hello-before-client-hello');
      if (m.second) return deny('duplicate-second-client-hello');
      if (m.selSeen) return deny('second-client-hello-after-selection');
      const p = offerProblem(input);
      if (p) return deny(p);
      const same = input.variant === m.offer.variant &&
        JSON.stringify(input.offeredProtocols) === JSON.stringify(m.offer.protocols);
      if (!same) return deny('settings-offer-changed-on-retry');
      m.second = true;
      return admit();
    },
    select(input) {
      if (!m.offer) return deny('selection-before-client-hello');
      if (m.selSeen) return deny('duplicate-alpn-selection');
      m.selSeen = true;
      m.selected = input.selectedProtocol;
      return admit();
    },
    extensions(input) {
      if (!m.selSeen) return deny('settings-before-alpn-selection');
      if (m.eeSeen) return deny('duplicate-server-settings');
      if (input.settingsVariant === 'absent') {
        if (input.settingsProtocol !== null || input.settingsBytes !== 0) {
          return deny('settings-absent-contradiction');
        }
        if (cfg.requireSettingsWhenOffered && m.offer.variant !== 'absent' &&
            m.selected !== null && m.offer.protocols.includes(m.selected)) {
          return deny('settings-required-but-absent');
        }
        m.eeSeen = true;
        return admit();
      }
      if (m.offer.variant === 'absent') return deny('settings-without-client-offer');
      if (input.settingsVariant !== m.offer.variant) return deny('settings-variant-mismatch');
      if (m.selected === null) return deny('settings-without-alpn-selection');
      if (input.settingsProtocol !== m.selected) return deny('settings-for-unselected-protocol');
      if (!m.offer.protocols.includes(m.selected)) return deny('settings-for-unoffered-protocol');
      if (input.settingsBytes > cfg.maxSettingsBytes) return deny('settings-too-large');
      m.eeSeen = true;
      m.eePresent = true;
      m.bytes += input.settingsBytes;
      return admit();
    },
  };
}

test('seeded randomized model: 400 rounds x 60 steps = 24000 steps', () => {
  let state = 0x95a195;
  const rnd = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const protos = ['h2', 'h3', 'http/1.1', 'x-epoch'];
  const variants = ['current', 'legacy', 'absent'];
  const cfgs = [
    { maxOfferedProtocols: 16, maxSettingsBytes: 16384, requireSettingsWhenOffered: false },
    { maxOfferedProtocols: 2, maxSettingsBytes: 64, requireSettingsWhenOffered: true },
    { maxOfferedProtocols: 1, maxSettingsBytes: 0, requireSettingsWhenOffered: false },
  ];
  let steps = 0;
  for (let round = 0; round < 400; round += 1) {
    const cfg = cfgs[round % cfgs.length];
    const g = new EpochApplicationSettingsGuard({ enabled: true, ...cfg });
    const m = makeModel(cfg);
    for (let step = 0; step < 60; step += 1) {
      steps += 1;
      const kind = Math.floor(rnd() * 4);
      let got;
      let want;
      if (kind === 0 || kind === 1) {
        const list = Array.from({ length: Math.floor(rnd() * 5) }, () => pick(protos));
        const input = hello(pick(variants), list);
        if (kind === 0) { got = g.noteClientHello(input); want = m.hello(input); }
        else { got = g.noteSecondClientHello(input); want = m.second(input); }
      } else if (kind === 2) {
        const input = sel(rnd() < 0.25 ? null : pick(protos));
        got = g.noteAlpnSelection(input);
        want = m.select(input);
      } else {
        const input = ee(
          pick(variants),
          rnd() < 0.25 ? null : pick(protos),
          pick([0, 1, 32, 64, 65, 16384, 16385]),
        );
        got = g.noteEncryptedExtensions(input);
        want = m.extensions(input);
      }
      assert.deepEqual(got, want, `round ${round} step ${step}`);
      assert.deepEqual(g.snapshot(), m.snapshot(), `snapshot round ${round} step ${step}`);
    }
  }
  assert.equal(steps, 24000);
});
