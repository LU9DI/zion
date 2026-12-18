
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochVersionInformationGuard } from '../src/epoch-version-information-guard.js';

const RESERVED = 0x0a0a0a0a;
const CFG = { enabled: true, supportedVersions: [1, 2, 3], compatibleVersions: { 1: [2], 3: [2] } };
const fresh = () => new EpochVersionInformationGuard(CFG);
const ok = (r) => assert.deepEqual(r, { admitted: true, reason: null });
const no = (r, reason) => assert.deepEqual(r, { admitted: false, reason });

function toClientVI(g, { initial = 1, available = [2, 1] } = {}) {
  ok(g.noteClientInitial({ version: initial }));
  ok(g.noteClientVersionInformation({ chosenVersion: initial, availableVersions: available }));
}

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochVersionInformationGuard();
  ok(g.noteClientInitial({ version: 0 }));
  ok(g.noteVersionNegotiation({ versions: [] }));
  ok(g.noteClientInitialAfterVersionNegotiation({ version: RESERVED }));
  ok(g.noteClientVersionInformation({ chosenVersion: 9, availableVersions: [] }));
  ok(g.noteServerInitial({ version: 9 }));
  ok(g.noteServerVersionInformation({ chosenVersion: 9, availableVersions: [] }));
  assert.deepEqual(g.snapshot(), {
    enabled: false, admitted: 0, denied: 0, clientInitialSeen: false,
    versionNegotiationSeen: false, secondClientInitialSeen: false,
    clientVersionInformationSeen: false, serverInitialSeen: false,
    serverVersionInformationSeen: false, complete: false,
  });
  assert.throws(() => g.reset());
});

test('constructor validation and defensive copies', () => {
  assert.throws(() => new EpochVersionInformationGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochVersionInformationGuard({ bogus: 1 }));
  assert.throws(() => new EpochVersionInformationGuard({ supportedVersions: [] }));
  assert.throws(() => new EpochVersionInformationGuard({ supportedVersions: [1, 1] }));
  assert.throws(() => new EpochVersionInformationGuard({ supportedVersions: [0] }));
  assert.throws(() => new EpochVersionInformationGuard({ supportedVersions: [RESERVED] }));
  assert.throws(() => new EpochVersionInformationGuard({ supportedVersions: [1.5] }));
  assert.throws(() => new EpochVersionInformationGuard({ compatibleVersions: { 1: [1] } }));
  assert.throws(() => new EpochVersionInformationGuard({ compatibleVersions: { 0: [1] } }));
  assert.throws(() => new EpochVersionInformationGuard({ compatibleVersions: { 1: [] } }));
  assert.throws(() => new EpochVersionInformationGuard({ compatibleVersions: [] }));
  const supported = [1];
  const compat = { 1: [2] };
  const g = new EpochVersionInformationGuard({ enabled: true, supportedVersions: supported, compatibleVersions: compat });
  supported.push(2); compat[1].push(3);
  no(g.noteClientInitial({ version: 2 }), 'unsupported-client-version');
  ok(g.noteClientInitial({ version: 1 }));
  ok(g.noteClientVersionInformation({ chosenVersion: 1, availableVersions: [1, 3] }));
  no(g.noteServerInitial({ version: 3 }), 'incompatible-version-switch');
});

test('happy path: no switch, and compatible switch to preferred version', () => {
  const a = fresh(); toClientVI(a);
  ok(a.noteServerInitial({ version: 1 }));
  // client prefers 2 but server does not offer it: no downgrade claim
  ok(a.noteServerVersionInformation({ chosenVersion: 1, availableVersions: [1, 4] }));
  assert.equal(a.snapshot().complete, true);

  const b = fresh(); toClientVI(b);
  ok(b.noteServerInitial({ version: 2 }));
  ok(b.noteServerVersionInformation({ chosenVersion: 2, availableVersions: [2, 1] }));
  assert.equal(b.snapshot().admitted, 4);
});

test('happy path: Version Negotiation then second Initial', () => {
  const g = fresh();
  ok(g.noteClientInitial({ version: 3 }));
  ok(g.noteVersionNegotiation({ versions: [RESERVED, 1, 9] })); // reserved greasing allowed
  ok(g.noteClientInitialAfterVersionNegotiation({ version: 1 }));
  ok(g.noteClientVersionInformation({ chosenVersion: 1, availableVersions: [1] }));
  ok(g.noteServerInitial({ version: 1 }));
  ok(g.noteServerVersionInformation({ chosenVersion: 1, availableVersions: [1] }));
  const s = g.snapshot();
  assert.equal(s.versionNegotiationSeen, true);
  assert.equal(s.secondClientInitialSeen, true);
  assert.equal(s.complete, true);
});

test('denial table: ordering, VN abuse, stripping, silent downgrade (unmutated)', () => {
  const cases = [
    [(g) => g.noteVersionNegotiation({ versions: [1] }), 'version-negotiation-before-client-initial'],
    [(g) => g.noteClientInitialAfterVersionNegotiation({ version: 1 }), 'second-initial-without-version-negotiation'],
    [(g) => g.noteClientVersionInformation({ chosenVersion: 1, availableVersions: [1] }), 'client-version-information-before-initial'],
    [(g) => g.noteServerInitial({ version: 1 }), 'server-initial-before-client-version-information'],
    [(g) => g.noteServerVersionInformation({ chosenVersion: 1, availableVersions: [1] }), 'server-version-information-before-server-initial'],
    [(g) => g.noteClientInitial({ version: 0 }), 'zero-version'],
    [(g) => g.noteClientInitial({ version: RESERVED }), 'reserved-version'],
    [(g) => g.noteClientInitial({ version: 0x1a2a3a4a }), 'reserved-version'],
    [(g) => g.noteClientInitial({ version: 9 }), 'unsupported-client-version'],
  ];
  for (const [fn, reason] of cases) { const g = fresh(); no(fn(g), reason); assert.equal(g.snapshot().admitted, 0); }

  const g = fresh();
  ok(g.noteClientInitial({ version: 1 }));
  no(g.noteClientInitial({ version: 1 }), 'duplicate-client-initial');
  no(g.noteVersionNegotiation({ versions: [] }), 'empty-version-negotiation');
  no(g.noteVersionNegotiation({ versions: [2, 2] }), 'duplicate-version-in-list');
  no(g.noteVersionNegotiation({ versions: [0] }), 'zero-version');
  no(g.noteVersionNegotiation({ versions: [2, 1] }), 'version-negotiation-lists-client-version');
  // denials did not pin VN state: a valid VN still admitted
  ok(g.noteVersionNegotiation({ versions: [2, 9] }));
  no(g.noteVersionNegotiation({ versions: [3] }), 'duplicate-version-negotiation');
  no(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [2] }),
    'client-version-information-before-second-initial');
  no(g.noteClientInitialAfterVersionNegotiation({ version: 1 }), 'second-initial-repeats-version');
  no(g.noteClientInitialAfterVersionNegotiation({ version: 3 }), 'second-initial-version-not-offered');
  no(g.noteClientInitialAfterVersionNegotiation({ version: 9 }), 'unsupported-client-version'); // offered, not supported
  ok(g.noteClientInitialAfterVersionNegotiation({ version: 2 }));
  no(g.noteClientInitialAfterVersionNegotiation({ version: 2 }),
    'duplicate-client-initial-after-version-negotiation');
  no(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [] }), 'empty-available-versions');
  no(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [2, 2] }), 'duplicate-version-in-list');
  no(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [2, RESERVED] }), 'reserved-version');
  no(g.noteClientVersionInformation({ chosenVersion: 1, availableVersions: [1, 2] }),
    'client-chosen-differs-from-wire-version');
  no(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [1] }), 'client-chosen-not-in-available');
  ok(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [2, 1] }));
  no(g.noteClientVersionInformation({ chosenVersion: 2, availableVersions: [2] }),
    'duplicate-client-version-information');
  no(g.noteVersionNegotiation({ versions: [3] }), 'duplicate-version-negotiation');
  no(g.noteServerInitial({ version: 3 }), 'server-version-not-offered-by-client');
  no(g.noteServerInitial({ version: 0 }), 'zero-version');
  ok(g.noteServerInitial({ version: 2 }));
  no(g.noteServerInitial({ version: 2 }), 'duplicate-server-initial');
  no(g.noteServerVersionInformation({ chosenVersion: 1, availableVersions: [1, 2] }),
    'server-chosen-differs-from-wire-version');
  no(g.noteServerVersionInformation({ chosenVersion: 2, availableVersions: [1] }), 'server-chosen-not-in-available');
  ok(g.noteServerVersionInformation({ chosenVersion: 2, availableVersions: [2] }));
  no(g.noteServerVersionInformation({ chosenVersion: 2, availableVersions: [2] }),
    'duplicate-server-version-information');

  // stripping: server available omits client's chosen version
  const s = fresh(); toClientVI(s, { initial: 1, available: [1] });
  ok(s.noteServerInitial({ version: 1 }));
  no(s.noteServerVersionInformation({ chosenVersion: 1, availableVersions: [1].filter(() => false).concat(4) }),
    'server-chosen-not-in-available');
  const s2 = fresh(); toClientVI(s2); // client chosen 1, prefers 2
  ok(s2.noteServerInitial({ version: 2 }));
  no(s2.noteServerVersionInformation({ chosenVersion: 2, availableVersions: [2, 4] }),
    'client-chosen-omitted-by-server');
  // silent downgrade: preferred common version skipped
  const d = fresh(); toClientVI(d);
  ok(d.noteServerInitial({ version: 1 }));
  no(d.noteServerVersionInformation({ chosenVersion: 1, availableVersions: [1, 2] }),
    'preferred-common-version-skipped');
  // incompatible switch (3 -> 1 not declared; 1 not preferred-skipped issue)
  const i = fresh(); toClientVI(i, { initial: 3, available: [3, 1] });
  no(i.noteServerInitial({ version: 1 }), 'incompatible-version-switch');
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = fresh();
  assert.throws(() => g.noteClientInitial({}));
  assert.throws(() => g.noteClientInitial({ version: 1, extra: 1 }));
  assert.throws(() => g.noteClientInitial({ version: -1 }));
  assert.throws(() => g.noteClientInitial({ version: 2 ** 32 }));
  assert.throws(() => g.noteVersionNegotiation({ versions: 'x' }));
  assert.throws(() => g.noteClientVersionInformation({ chosenVersion: 1, availableVersions: [1.5] }));
  assert.equal(g.snapshot().admitted + g.snapshot().denied, 0);
  toClientVI(g);
  g.reset();
  assert.equal(g.snapshot().admitted, 0);
  assert.equal(g.snapshot().clientInitialSeen, false);
  toClientVI(g);
});

test('snapshot exposes no version numbers', () => {
  const g = fresh(); toClientVI(g);
  ok(g.noteServerInitial({ version: 2 }));
  const s = g.snapshot();
  for (const v of Object.values(s)) assert.ok(typeof v === 'boolean' || v <= 4);
});

// Independent plain-object model of the same semantics.
function makeModel() {
  const supported = new Set([1, 2, 3]);
  const compat = { 1: [2], 3: [2] };
  const reserved = (v) => (v & 0x0f0f0f0f) === 0x0a0a0a0a;
  const m = { ci: null, vn: null, final: null, chosen: null, avail: null, si: null, svi: false, admitted: 0, denied: 0 };
  const deny = (r) => { m.denied += 1; return { admitted: false, reason: r }; };
  const admit = () => { m.admitted += 1; return { admitted: true, reason: null }; };
  const listProblem = (list) => {
    if (list.length === 0) return 'empty-available-versions';
    if (list.length > 32) return 'too-many-available-versions';
    const seen = new Set();
    for (const v of list) {
      if (v === 0) return 'zero-version';
      if (reserved(v)) return 'reserved-version';
      if (seen.has(v)) return 'duplicate-version-in-list';
      seen.add(v);
    }
    return null;
  };
  m.apply = (ev) => {
    const [kind, a, b] = ev;
    if (kind === 0) { // client initial
      if (m.ci !== null) return deny('duplicate-client-initial');
      if (a === 0) return deny('zero-version');
      if (reserved(a)) return deny('reserved-version');
      if (!supported.has(a)) return deny('unsupported-client-version');
      m.ci = a; m.final = a; return admit();
    }
    if (kind === 1) { // VN
      if (m.ci === null) return deny('version-negotiation-before-client-initial');
      if (m.vn !== null) return deny('duplicate-version-negotiation');
      if (m.chosen !== null) return deny('version-negotiation-after-client-version-information');
      if (a.length === 0) return deny('empty-version-negotiation');
      if (a.length > 32) return deny('too-many-available-versions');
      const seen = new Set();
      for (const v of a) {
        if (v === 0) return deny('zero-version');
        if (seen.has(v)) return deny('duplicate-version-in-list');
        seen.add(v);
      }
      if (seen.has(m.ci)) return deny('version-negotiation-lists-client-version');
      m.vn = seen; m.final = null; return admit();
    }
    if (kind === 2) { // second initial
      if (m.vn === null) return deny('second-initial-without-version-negotiation');
      if (m.final !== null) return deny('duplicate-client-initial-after-version-negotiation');
      if (a === 0) return deny('zero-version');
      if (reserved(a)) return deny('reserved-version');
      if (a === m.ci) return deny('second-initial-repeats-version');
      if (!m.vn.has(a)) return deny('second-initial-version-not-offered');
      if (!supported.has(a)) return deny('unsupported-client-version');
      m.final = a; return admit();
    }
    if (kind === 3) { // client VI
      if (m.ci === null) return deny('client-version-information-before-initial');
      if (m.final === null) return deny('client-version-information-before-second-initial');
      if (m.chosen !== null) return deny('duplicate-client-version-information');
      const p = listProblem(b); if (p) return deny(p);
      if (a !== m.final) return deny('client-chosen-differs-from-wire-version');
      if (!b.includes(a)) return deny('client-chosen-not-in-available');
      m.chosen = a; m.avail = [...b]; return admit();
    }
    if (kind === 4) { // server initial
      if (m.chosen === null) return deny('server-initial-before-client-version-information');
      if (m.si !== null) return deny('duplicate-server-initial');
      if (a === 0) return deny('zero-version');
      if (reserved(a)) return deny('reserved-version');
      if (!m.avail.includes(a)) return deny('server-version-not-offered-by-client');
      if (a !== m.final && !(compat[m.final] || []).includes(a)) return deny('incompatible-version-switch');
      m.si = a; return admit();
    }
    // server VI
    if (m.si === null) return deny('server-version-information-before-server-initial');
    if (m.svi) return deny('duplicate-server-version-information');
    const p = listProblem(b); if (p) return deny(p);
    if (a !== m.si) return deny('server-chosen-differs-from-wire-version');
    if (!b.includes(a)) return deny('server-chosen-not-in-available');
    if (!b.includes(m.chosen)) return deny('client-chosen-omitted-by-server');
    const idx = m.avail.indexOf(a);
    for (let i = 0; i < idx; i += 1) if (b.includes(m.avail[i])) return deny('preferred-common-version-skipped');
    m.svi = true; return admit();
  };
  return m;
}

test('seeded randomized model: 400 rounds x 60 steps vs independent model', () => {
  let seed = 0x93689369;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const pool = [0, 1, 2, 3, 4, 9, RESERVED, 0x1a2a3a4a];
  const list = () => Array.from({ length: Math.floor(rnd() * 4) }, () => pick(pool));
  let admissions = 0;
  const reasons = new Set();
  for (let round = 0; round < 400; round += 1) {
    const g = fresh();
    const m = makeModel();
    for (let step = 0; step < 60; step += 1) {
      // plausible-next-event bias from model state, plus noise
      let kind;
      const r = rnd();
      if (r < 0.55) {
        if (m.ci === null) kind = 0;
        else if (m.vn !== null && m.final === null) kind = 2;
        else if (m.chosen === null) kind = rnd() < 0.3 ? 1 : 3;
        else if (m.si === null) kind = 4;
        else kind = 5;
      } else kind = Math.floor(rnd() * 6);
      let ev; let got;
      if (kind === 0) { const v = pick([1, 1, 2, 3, ...pool]); ev = [0, v]; got = g.noteClientInitial({ version: v }); }
      else if (kind === 1) { const l = rnd() < 0.5 ? [pick([1, 2, 3]), RESERVED] : list(); ev = [1, l]; got = g.noteVersionNegotiation({ versions: l }); }
      else if (kind === 2) { const v = pick([1, 2, 3, ...pool]); ev = [2, v]; got = g.noteClientInitialAfterVersionNegotiation({ version: v }); }
      else if (kind === 3) {
        const chosen = m.final !== null && rnd() < 0.7 ? m.final : pick(pool);
        const avail = rnd() < 0.6 ? [...new Set([pick([1, 2, 3]), chosen])] : list();
        ev = [3, chosen, avail];
        got = g.noteClientVersionInformation({ chosenVersion: chosen, availableVersions: avail });
      } else if (kind === 4) { const v = pick([1, 2, 3, ...pool]); ev = [4, v]; got = g.noteServerInitial({ version: v }); }
      else {
        const chosen = m.si !== null && rnd() < 0.7 ? m.si : pick(pool);
        const avail = rnd() < 0.6 ? [...new Set([chosen, m.chosen ?? 1, pick([1, 2, 3, 4])])] : list();
        ev = [5, chosen, avail];
        got = g.noteServerVersionInformation({ chosenVersion: chosen, availableVersions: avail });
      }
      const want = m.apply(ev);
      assert.deepEqual(got, want, `round ${round} step ${step} ev ${JSON.stringify(ev)}`);
      if (got.admitted) admissions += 1; else reasons.add(got.reason);
    }
    const s = g.snapshot();
    assert.equal(s.admitted, m.admitted);
    assert.equal(s.denied, m.denied);
    assert.equal(s.complete, m.svi);
  }
  assert.ok(admissions > 1500, `admissions=${admissions}`);
  assert.ok(reasons.size >= 18, `reasons=${[...reasons].join(',')}`);
});
