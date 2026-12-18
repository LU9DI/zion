
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochServerNameGuard } from '../src/epoch-server-name-guard.js';

function enabled(opts = {}) {
  return new EpochServerNameGuard({ enabled: true, ...opts });
}
const offer = (value) => ({ entries: [{ type: 'host_name', value }] });
const NO_SNI = { entries: [] };

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochServerNameGuard();
  assert.deepEqual(g.noteOffer({}), { admitted: true, disabled: true });
  assert.deepEqual(g.noteOffer(offer('999.999.999.999')),
    { admitted: true, disabled: true });
  assert.deepEqual(g.noteServerAck({ present: true }),
    { admitted: true, disabled: true });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.counters.offers, 0);
  assert.equal(s.counters.denials, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochServerNameGuard(null), TypeError);
  assert.throws(() => new EpochServerNameGuard({ enabled: 1 }), TypeError);
  assert.throws(() => enabled({ bogus: 1 }), TypeError);
  assert.throws(() => enabled({ requireOffer: 'yes' }), TypeError);
  assert.throws(() => enabled({ maxEntries: 0 }), TypeError);
  assert.throws(() => enabled({ maxEntries: 17 }), TypeError);
  assert.throws(() => enabled({ maxNameLength: 254 }), TypeError);
  assert.throws(() => enabled({ maxLabels: 1.5 }), TypeError);
  assert.throws(() => enabled({ allowedSuffixes: 'example.com' }), TypeError);
  assert.throws(() => enabled({ allowedSuffixes: ['bad_name.com'] }), TypeError);
  assert.throws(() => enabled({ allowedSuffixes: ['a.com', 'A.COM'] }), TypeError);
  const s = enabled({ allowedSuffixes: ['Example.COM'] }).snapshot();
  assert.equal(s.allowedSuffixCount, 1);
  assert.equal(s.maxEntries, 4);
  assert.equal(s.maxNameLength, 253);
  assert.equal(JSON.stringify(s).includes('example'), false);
});

test('happy path: offer, ack, served (case-insensitive binding)', () => {
  const g = enabled();
  assert.deepEqual(g.noteOffer(offer('API.Example.COM')),
    { admitted: true, present: true, secondHello: false });
  assert.deepEqual(g.noteServerAck({ present: true }),
    { admitted: true, present: true });
  assert.deepEqual(g.noteServedName({ hostName: 'api.example.com' }),
    { admitted: true, present: true });
  const s = g.snapshot();
  assert.equal(s.phase, 'served');
  assert.equal(s.namePresent, true);
  assert.equal(s.counters.normalizedCase, 1);
  assert.equal(JSON.stringify(s).toLowerCase().includes('api.example'), false);
});

test('happy path: no SNI, no ack, default host', () => {
  const g = enabled();
  assert.equal(g.noteOffer(NO_SNI).admitted, true);
  assert.equal(g.noteServerAck({ present: false }).admitted, true);
  assert.deepEqual(g.noteServedName({ hostName: null }),
    { admitted: true, present: false });
});

test('hello-retry: second offer must repeat the identical name', () => {
  const g = enabled();
  g.noteOffer(offer('api.example.com'));
  assert.equal(g.noteOffer(offer('api.example.com')).reason, 'offer-out-of-order');
  assert.equal(g.noteHelloRetryRequest().admitted, true);
  assert.equal(g.noteOffer(offer('other.example.com')).reason,
    'second-hello-name-changed');
  // Denial unmutated: the correct second offer still lands.
  assert.deepEqual(g.noteOffer(offer('API.example.com')),
    { admitted: true, present: true, secondHello: true });
  assert.equal(g.noteHelloRetryRequest().reason, 'hello-retry-out-of-order');
  assert.equal(g.noteServedName({ hostName: 'api.example.com' }).admitted, true);
});

test('name discipline denials, all unmutated', () => {
  const cases = [
    ['', 'empty-name'],
    ['a'.repeat(250) + '.com', 'name-too-long'],
    ['api.example.com.', 'trailing-dot'],
    ['192.0.2.1', 'ip-literal'],
    ['[2001:db8::1]', 'ip-literal'],
    ['123.456', 'ip-literal'],
    ['a..example.com', 'empty-label'],
    ['.example.com', 'empty-label'],
    [`${'a'.repeat(64)}.example.com`, 'label-too-long'],
    ['api_v2.example.com', 'invalid-character'],
    ['*.example.com', 'invalid-character'],
    ['api example.com', 'invalid-character'],
    ['exämple.com', 'invalid-character'],
    ['-api.example.com', 'label-leading-hyphen'],
    ['api-.example.com', 'label-trailing-hyphen'],
    ['localhost', 'single-label'],
  ];
  for (const [name, reason] of cases) {
    const g = enabled();
    assert.equal(g.noteOffer(offer(name)).reason, reason, name);
    assert.equal(g.snapshot().phase, 'start');
    assert.equal(g.snapshot().counters.denials, 1);
    assert.equal(g.noteOffer(offer('api.example.com')).admitted, true, name);
  }
  const g = enabled({ maxLabels: 3 });
  assert.equal(g.noteOffer(offer('a.b.c.example.com')).reason, 'too-many-labels');
  assert.equal(enabled({ allowSingleLabel: true })
    .noteOffer(offer('localhost')).admitted, true);
  // A-labels are plain LDH and pass.
  assert.equal(enabled().noteOffer(offer('xn--exmple-cua.com')).admitted, true);
});

test('entry-list discipline', () => {
  let g = enabled({ maxEntries: 2 });
  assert.equal(g.noteOffer({ entries: [
    { type: 'host_name', value: 'a.example.com' },
    { type: 'x', value: 'b' }, { type: 'y', value: 'c' },
  ] }).reason, 'too-many-entries');
  g = enabled();
  assert.equal(g.noteOffer({ entries: [
    { type: 'host_name', value: 'a.example.com' },
    { type: 'host_name', value: 'A.EXAMPLE.COM' },
  ] }).reason, 'duplicate-entry');
  assert.equal(g.noteOffer({ entries: [
    { type: 'other_name', value: 'a.example.com' },
  ] }).reason, 'unknown-name-type');
  assert.equal(g.noteOffer({ entries: [
    { type: 'host_name', value: 'a.example.com' },
    { type: 'host_name', value: 'b.example.com' },
  ] }).reason, 'multiple-host-names');
  assert.equal(g.snapshot().phase, 'start');
});

test('requireOffer / requireAck / allowlist', () => {
  let g = enabled({ requireOffer: true });
  assert.equal(g.noteOffer(NO_SNI).reason, 'server-name-required');
  g = enabled({ requireAck: true });
  g.noteOffer(offer('api.example.com'));
  assert.equal(g.noteServerAck({ present: false }).reason, 'ack-required');
  assert.equal(g.noteServerAck({ present: true }).admitted, true);
  g = enabled({ allowedSuffixes: ['example.com'] });
  assert.equal(g.noteOffer(offer('evilexample.com')).reason, 'name-not-allowed');
  assert.equal(g.noteOffer(offer('example.com.evil.test')).reason,
    'name-not-allowed');
  assert.equal(g.noteOffer(offer('deep.api.example.com')).admitted, true);
});

test('ack and served binding denials', () => {
  let g = enabled();
  assert.equal(g.noteServerAck({ present: true }).reason, 'ack-out-of-order');
  assert.equal(g.noteServedName({ hostName: null }).reason, 'served-out-of-order');
  g.noteOffer(NO_SNI);
  assert.equal(g.noteServerAck({ present: true }).reason, 'unsolicited-ack');
  assert.equal(g.noteServedName({ hostName: 'api.example.com' }).reason,
    'unsolicited-served-name');
  assert.equal(g.noteServedName({ hostName: null }).admitted, true);
  assert.equal(g.noteServedName({ hostName: null }).reason, 'served-out-of-order');

  g = enabled({ allowDefaultHostWhenAbsent: true });
  g.noteOffer(NO_SNI);
  assert.equal(g.noteServedName({ hostName: 'default.example.com' }).admitted,
    true);

  g = enabled();
  g.noteOffer(offer('api.example.com'));
  assert.equal(g.noteServedName({ hostName: 'other.example.com' }).reason,
    'served-name-mismatch');
  assert.equal(g.noteServedName({ hostName: null }).reason, 'served-name-mismatch');
  assert.equal(g.noteServedName({ hostName: 'bad_name.com' }).reason,
    'invalid-character');
  assert.equal(g.snapshot().phase, 'offered');
  assert.equal(g.noteServedName({ hostName: 'api.example.com' }).admitted, true);
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = enabled();
  assert.throws(() => g.noteOffer({}), TypeError);
  assert.throws(() => g.noteOffer({ entries: 'x' }), TypeError);
  assert.throws(() => g.noteOffer({ entries: [{ type: 'host_name' }] }), TypeError);
  assert.throws(() => g.noteOffer({ entries: [{ type: 1, value: 'a.com' }] }),
    TypeError);
  assert.throws(() => g.noteServerAck({ present: 'yes' }), TypeError);
  assert.throws(() => g.noteServedName({ hostName: 42 }), TypeError);
  assert.throws(() => g.noteHelloRetryRequest({ x: 1 }), TypeError);
  assert.equal(g.snapshot().counters.denials, 0);
  g.noteOffer(offer('api.example.com'));
  g.reset();
  const s = g.snapshot();
  assert.equal(s.phase, 'start');
  assert.equal(s.counters.offers, 0);
  assert.equal(g.noteOffer(offer('other.example.com')).admitted, true);
});

// --- Independent plain-object model for the randomized run ---
function modelNameProblem(name, cfg) {
  if (name === '') return 'empty-name';
  if (name.length > cfg.maxNameLength) return 'name-too-long';
  if (name[name.length - 1] === '.') return 'trailing-dot';
  if (name[0] === '[' || name.indexOf(':') !== -1) return 'ip-literal';
  const labels = name.split('.');
  if (labels.length > cfg.maxLabels) return 'too-many-labels';
  for (const label of labels) {
    if (label === '') return 'empty-label';
    if (label.length > 63) return 'label-too-long';
    for (const ch of label) {
      if (!/[A-Za-z0-9-]/.test(ch)) return 'invalid-character';
    }
    if (label[0] === '-') return 'label-leading-hyphen';
    if (label[label.length - 1] === '-') return 'label-trailing-hyphen';
  }
  if (labels.every((l) => /^[0-9]+$/.test(l))) return 'ip-literal';
  if (labels.length === 1 && !cfg.allowSingleLabel) return 'single-label';
  return null;
}

function makeModel(cfg) {
  const m = {
    phase: 'start', offered: null,
    counters: { offers: 0, helloRetries: 0, acks: 0, served: 0,
      denials: 0, normalizedCase: 0 },
  };
  const deny = (reason) => { m.counters.denials += 1; return { admitted: false, reason }; };
  m.offer = (entries) => {
    const second = m.phase === 'retry';
    if (m.phase !== 'start' && !second) return deny('offer-out-of-order');
    if (entries.length > cfg.maxEntries) return deny('too-many-entries');
    const seen = new Set();
    for (const e of entries) {
      const k = `${e.type} ${e.value.toLowerCase()}`;
      if (seen.has(k)) return deny('duplicate-entry');
      seen.add(k);
    }
    if (entries.some((e) => e.type !== 'host_name')) return deny('unknown-name-type');
    const hosts = entries.filter((e) => e.type === 'host_name');
    if (hosts.length > 1) return deny('multiple-host-names');
    let name = null; let norm = false;
    if (hosts.length === 1) {
      const p = modelNameProblem(hosts[0].value, cfg);
      if (p) return deny(p);
      name = hosts[0].value.toLowerCase();
      norm = name !== hosts[0].value;
      if (cfg.suffixes.length
        && !cfg.suffixes.some((s) => name === s || name.endsWith(`.${s}`))) {
        return deny('name-not-allowed');
      }
    } else if (cfg.requireOffer) return deny('server-name-required');
    if (second && name !== m.offered) return deny('second-hello-name-changed');
    if (!second) m.offered = name;
    m.phase = second ? 'reoffered' : 'offered';
    m.counters.offers += 1;
    if (norm) m.counters.normalizedCase += 1;
    return { admitted: true, present: name !== null, secondHello: second };
  };
  m.hrr = () => {
    if (m.phase !== 'offered') return deny('hello-retry-out-of-order');
    m.phase = 'retry'; m.counters.helloRetries += 1;
    return { admitted: true };
  };
  m.ack = (present) => {
    if (m.phase !== 'offered' && m.phase !== 'reoffered') return deny('ack-out-of-order');
    if (present && m.offered === null) return deny('unsolicited-ack');
    if (!present && cfg.requireAck && m.offered !== null) return deny('ack-required');
    m.phase = 'acked'; m.counters.acks += 1;
    return { admitted: true, present };
  };
  m.serve = (hostName) => {
    if (!['offered', 'reoffered', 'acked'].includes(m.phase)) {
      return deny('served-out-of-order');
    }
    let served = null; let norm = false;
    if (hostName !== null) {
      const p = modelNameProblem(hostName, cfg);
      if (p) return deny(p);
      served = hostName.toLowerCase();
      norm = served !== hostName;
    }
    if (m.offered === null) {
      if (served !== null && !cfg.allowDefaultHostWhenAbsent) {
        return deny('unsolicited-served-name');
      }
    } else if (served !== m.offered) return deny('served-name-mismatch');
    m.phase = 'served'; m.counters.served += 1;
    if (norm) m.counters.normalizedCase += 1;
    return { admitted: true, present: served !== null };
  };
  m.reset = () => {
    m.phase = 'start'; m.offered = null;
    m.counters = { offers: 0, helloRetries: 0, acks: 0, served: 0,
      denials: 0, normalizedCase: 0 };
  };
  return m;
}

test('seeded randomized model vs independent model (30k steps, two configs)', () => {
  const NAMES = [
    'api.example.com', 'API.EXAMPLE.COM', 'example.com', 'deep.api.example.com',
    'other.example.com', 'zion.test', 'a.zion.test', 'evilexample.com',
    'localhost', '192.0.2.1', '[2001:db8::1]', 'api.example.com.',
    'api_v2.example.com', '*.example.com', '-api.example.com', 'a..b.com',
    '', 'xn--exmple-cua.com', 'a.b.c.d.example.com', '123.456',
  ];
  const configs = [
    { opts: { allowedSuffixes: ['example.com', 'zion.test'] },
      cfg: { requireOffer: false, requireAck: false, allowSingleLabel: false,
        allowDefaultHostWhenAbsent: false, maxEntries: 4, maxNameLength: 253,
        maxLabels: 32, suffixes: ['example.com', 'zion.test'] } },
    { opts: { requireOffer: true, requireAck: true, allowSingleLabel: true,
        maxEntries: 2, maxLabels: 3 },
      cfg: { requireOffer: true, requireAck: true, allowSingleLabel: true,
        allowDefaultHostWhenAbsent: false, maxEntries: 2, maxNameLength: 253,
        maxLabels: 3, suffixes: [] } },
  ];
  let seed = 0x5eed81;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  let admissions = 0;
  const reasons = new Set();

  for (const { opts, cfg } of configs) {
    const g = enabled(opts);
    const m = makeModel(cfg);
    for (let step = 0; step < 15000; step += 1) {
      // Bias toward the plausible next action so deep phases
      // are reached, but keep plenty of out-of-order noise.
      let action;
      const r = rnd();
      if (r < 0.05) action = 'reset';
      else if (r < 0.65) {
        action = { start: 'offer', offered: pick(['hrr', 'ack', 'serve']),
          retry: 'offer', reoffered: pick(['ack', 'serve']),
          acked: 'serve', served: 'reset' }[m.phase];
      } else action = pick(['offer', 'hrr', 'ack', 'serve']);
      let got; let want;
      if (action === 'reset') { g.reset(); m.reset(); continue; }
      if (action === 'offer') {
        const kind = rnd();
        let entries;
        if (kind < 0.15) entries = [];
        else if (kind < 0.75) entries = [{ type: 'host_name', value: pick(NAMES) }];
        else if (kind < 0.85) {
          entries = [{ type: 'host_name', value: pick(NAMES) },
            { type: 'host_name', value: pick(NAMES) }];
        } else if (kind < 0.93) {
          entries = [{ type: pick(['other_name', 'x']), value: pick(NAMES) }];
        } else {
          entries = Array.from({ length: 5 },
            () => ({ type: 'host_name', value: pick(NAMES) }));
        }
        got = g.noteOffer({ entries });
        want = m.offer(entries);
      } else if (action === 'hrr') {
        got = g.noteHelloRetryRequest();
        want = m.hrr();
      } else if (action === 'ack') {
        const present = rnd() < 0.6;
        got = g.noteServerAck({ present });
        want = m.ack(present);
      } else {
        const hostName = rnd() < 0.25 ? null : pick(NAMES);
        got = g.noteServedName({ hostName });
        want = m.serve(hostName);
      }
      assert.deepEqual(got, want, `step ${step} action ${action}`);
      if (got.admitted) admissions += 1; else reasons.add(got.reason);
    }
    const s = g.snapshot();
    assert.equal(s.phase, m.phase);
    assert.deepEqual(s.counters, m.counters);
    assert.equal(s.namePresent, m.offered !== null);
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 12, `reasons=${[...reasons].join(',')}`);
});
