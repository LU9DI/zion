
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochAlpnGuard } from '../src/epoch-alpn-guard.js';

const on = (opts = {}) => new EpochAlpnGuard({ enabled: true, ...opts });
const offered = (opts, protocols = ['h3', 'h2', 'http/1.1']) => {
  const g = on(opts);
  assert.equal(g.noteOffer({ protocols }).admitted, true);
  return g;
};

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochAlpnGuard();
  assert.equal(g.noteOffer({ protocols: [] }).admitted, true);
  assert.equal(g.noteSelection({ protocol: 'never-offered' }).admitted, true);
  assert.equal(g.noteNoSelection().admitted, true);
  assert.equal(g.checkResumption({ protocol: null }).admitted, true);
  assert.throws(() => g.reset());
  assert.deepEqual(g.snapshot(), {
    enabled: false, requireSelection: true, offered: false, offeredCount: 0,
    selected: false, noSelection: false,
    counters: { offers: 0, selections: 0, noSelections: 0, resumptionChecks: 0, denials: 0 },
  });
});

test('constructor validation', () => {
  assert.throws(() => new EpochAlpnGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochAlpnGuard({ maxOffered: 0 }), TypeError);
  assert.throws(() => new EpochAlpnGuard({ maxOffered: 33 }), TypeError);
  assert.throws(() => new EpochAlpnGuard({ maxOffered: 2.5 }), TypeError);
  assert.throws(() => new EpochAlpnGuard({ requireSelection: 1 }), TypeError);
  assert.throws(() => new EpochAlpnGuard({ bogus: true }), TypeError);
  assert.throws(() => new EpochAlpnGuard(null), TypeError);
  const g = on({ maxOffered: 1, requireSelection: false });
  assert.equal(g.snapshot().requireSelection, false);
});

test('happy path: server preference admitted with rank, resumption matches', () => {
  const g = offered();
  assert.deepEqual(g.noteSelection({ protocol: 'h2' }),
    { admitted: true, preferenceRank: 1 });
  assert.equal(g.checkResumption({ protocol: 'h2' }).admitted, true);
  assert.deepEqual(g.snapshot(), {
    enabled: true, requireSelection: true, offered: true, offeredCount: 3,
    selected: true, noSelection: false,
    counters: { offers: 1, selections: 1, noSelections: 0, resumptionChecks: 1, denials: 0 },
  });
});

test('offer denials are ordered and unmutated; boundary offer admitted', () => {
  const g = on({ maxOffered: 2 });
  const before = g.snapshot();
  assert.equal(g.noteOffer({ protocols: [] }).reason, 'offer-empty');
  assert.equal(g.noteOffer({ protocols: ['a', 'b', 'c'] }).reason, 'offer-too-large');
  assert.equal(g.noteOffer({ protocols: ['a', ''] }).reason, 'offer-name-empty');
  assert.equal(g.noteOffer({ protocols: ['x'.repeat(256)] }).reason, 'offer-name-too-long');
  assert.equal(g.noteOffer({ protocols: ['h3', 'h3'] }).reason, 'duplicate-offer');
  const after = g.snapshot();
  assert.equal(after.offered, false);
  assert.equal(after.counters.offers, before.counters.offers);
  assert.equal(after.counters.denials, 5);
  // Boundary: exactly maxOffered names, one exactly 255 bytes.
  assert.equal(g.noteOffer({ protocols: ['y'.repeat(255), 'h3'] }).admitted, true);
  assert.equal(g.noteOffer({ protocols: ['h2'] }).reason, 'already-offered');
});

test('selection denials: sequencing, shape of peer name, never offered, case-sensitive', () => {
  const g = on();
  assert.equal(g.noteSelection({ protocol: 'h3' }).reason, 'no-offer');
  assert.equal(g.noteNoSelection().reason, 'no-offer');
  assert.equal(g.checkResumption({ protocol: 'h3' }).reason, 'no-offer');
  assert.equal(g.noteOffer({ protocols: ['h3', 'h2'] }).admitted, true);
  assert.equal(g.checkResumption({ protocol: 'h3' }).reason, 'selection-pending');
  assert.equal(g.noteSelection({ protocol: '' }).reason, 'empty-selection');
  assert.equal(g.noteSelection({ protocol: 'z'.repeat(256) }).reason, 'selection-too-long');
  assert.equal(g.noteSelection({ protocol: 'h 3' }).reason, 'selection-invalid-characters');
  assert.equal(g.noteSelection({ protocol: 'h3\u0000' }).reason, 'selection-invalid-characters');
  assert.equal(g.noteSelection({ protocol: 'H3' }).reason, 'selection-not-offered');
  assert.equal(g.noteSelection({ protocol: 'spdy/3' }).reason, 'selection-not-offered');
  assert.equal(g.snapshot().selected, false);
  assert.equal(g.noteSelection({ protocol: 'h3' }).admitted, true);
  // Duplicate extension is fatal even when it repeats the same name.
  assert.equal(g.noteSelection({ protocol: 'h3' }).reason, 'already-selected');
  assert.equal(g.noteNoSelection().reason, 'already-selected');
});

test('absence: required by default, admitted only when not required, then terminal', () => {
  const strict = offered();
  assert.equal(strict.noteNoSelection().reason, 'selection-required');
  assert.equal(strict.snapshot().noSelection, false);
  assert.equal(strict.noteSelection({ protocol: 'h3' }).admitted, true);

  const lax = offered({ requireSelection: false });
  assert.equal(lax.noteNoSelection().admitted, true);
  assert.equal(lax.noteNoSelection().reason, 'already-no-selection');
  assert.equal(lax.noteSelection({ protocol: 'h3' }).reason, 'already-no-selection');
  assert.equal(lax.checkResumption({ protocol: null }).admitted, true);
  assert.equal(lax.checkResumption({ protocol: 'h3' }).reason,
    'resumption-unexpected-protocol');
});

test('resumption must equal the negotiated outcome', () => {
  const g = offered();
  assert.equal(g.noteSelection({ protocol: 'h2' }).admitted, true);
  assert.equal(g.checkResumption({ protocol: null }).reason, 'resumption-missing-protocol');
  assert.equal(g.checkResumption({ protocol: 'h3' }).reason, 'resumption-mismatch');
  assert.equal(g.checkResumption({ protocol: '' }).reason, 'resumption-mismatch');
  assert.equal(g.checkResumption({ protocol: 'h2' }).admitted, true);
  assert.equal(g.snapshot().counters.resumptionChecks, 1);
});

test('invalid shape throws unmutated', () => {
  const g = offered();
  const before = g.snapshot();
  assert.throws(() => g.noteOffer({ protocols: 'h3' }), TypeError);
  assert.throws(() => g.noteOffer({ protocols: [42] }), TypeError);
  assert.throws(() => g.noteOffer({ protocols: ['h 3'] }), TypeError);
  assert.throws(() => g.noteOffer({ protocols: ['h3'], extra: 1 }), TypeError);
  assert.throws(() => g.noteSelection({}), TypeError);
  assert.throws(() => g.noteSelection({ protocol: 3 }), TypeError);
  assert.throws(() => g.noteNoSelection({ protocol: 'h3' }), TypeError);
  assert.throws(() => g.checkResumption({ protocol: 3 }), TypeError);
  assert.throws(() => g.checkResumption(null), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores initial state; snapshot carries no names', () => {
  const g = offered();
  g.noteSelection({ protocol: 'h2' });
  g.reset();
  assert.deepEqual(g.snapshot(), {
    enabled: true, requireSelection: true, offered: false, offeredCount: 0,
    selected: false, noSelection: false,
    counters: { offers: 0, selections: 0, noSelections: 0, resumptionChecks: 0, denials: 0 },
  });
  assert.equal(g.noteOffer({ protocols: ['h3'] }).admitted, true);
  assert.equal(JSON.stringify(g.snapshot()).includes('h3'), false);
});

// Independent plain-object model of the documented semantics.
function makeModel(maxOffered, requireSelection) {
  return {
    offered: null, selected: null, noSelection: false,
    counters: { offers: 0, selections: 0, noSelections: 0, resumptionChecks: 0, denials: 0 },
    deny(reason) { this.counters.denials += 1; return { admitted: false, reason }; },
    noteOffer(protocols) {
      if (this.offered !== null) return this.deny('already-offered');
      if (protocols.length === 0) return this.deny('offer-empty');
      if (protocols.length > maxOffered) return this.deny('offer-too-large');
      if (protocols.some((p) => p.length === 0)) return this.deny('offer-name-empty');
      if (protocols.some((p) => p.length > 255)) return this.deny('offer-name-too-long');
      if (new Set(protocols).size !== protocols.length) return this.deny('duplicate-offer');
      this.offered = [...protocols];
      this.counters.offers += 1;
      return { admitted: true, offeredCount: protocols.length };
    },
    noteSelection(protocol) {
      if (this.offered === null) return this.deny('no-offer');
      if (this.selected !== null) return this.deny('already-selected');
      if (this.noSelection) return this.deny('already-no-selection');
      if (protocol.length === 0) return this.deny('empty-selection');
      if (protocol.length > 255) return this.deny('selection-too-long');
      if ([...protocol].some((ch) => ch.charCodeAt(0) < 0x21 || ch.charCodeAt(0) > 0x7e)) {
        return this.deny('selection-invalid-characters');
      }
      const rank = this.offered.indexOf(protocol);
      if (rank === -1) return this.deny('selection-not-offered');
      this.selected = protocol;
      this.counters.selections += 1;
      return { admitted: true, preferenceRank: rank };
    },
    noteNoSelection() {
      if (this.offered === null) return this.deny('no-offer');
      if (this.selected !== null) return this.deny('already-selected');
      if (this.noSelection) return this.deny('already-no-selection');
      if (requireSelection) return this.deny('selection-required');
      this.noSelection = true;
      this.counters.noSelections += 1;
      return { admitted: true };
    },
    checkResumption(protocol) {
      if (this.offered === null) return this.deny('no-offer');
      if (this.selected === null && !this.noSelection) return this.deny('selection-pending');
      if (this.selected !== null) {
        if (protocol === null) return this.deny('resumption-missing-protocol');
        if (protocol !== this.selected) return this.deny('resumption-mismatch');
      } else if (protocol !== null) {
        return this.deny('resumption-unexpected-protocol');
      }
      this.counters.resumptionChecks += 1;
      return { admitted: true };
    },
    reset() {
      this.offered = null; this.selected = null; this.noSelection = false;
      this.counters = { offers: 0, selections: 0, noSelections: 0, resumptionChecks: 0, denials: 0 };
    },
    snapshot() {
      return {
        enabled: true, requireSelection,
        offered: this.offered !== null,
        offeredCount: this.offered === null ? 0 : this.offered.length,
        selected: this.selected !== null, noSelection: this.noSelection,
        counters: { ...this.counters },
      };
    },
  };
}

test('seeded randomized model: 30000 steps vs independent model', () => {
  // mulberry32
  let s = 0x5eed77 >>> 0;
  const rnd = () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const NAMES = ['h3', 'h2', 'http/1.1', 'H3', 'spdy/3', '', 'x'.repeat(256), 'h 3', 'a'];
  const OFFER_NAMES = ['h3', 'h2', 'http/1.1', 'a', '', 'x'.repeat(256)];
  const reasons = new Set();
  let admissions = 0;
  for (const requireSelection of [true, false]) {
    const g = on({ maxOffered: 3, requireSelection });
    const m = makeModel(3, requireSelection);
    for (let i = 0; i < 15000; i += 1) {
      const r = rnd();
      let got; let want;
      if (r < 0.25) {
        const n = Math.floor(rnd() * 6);
        const protocols = Array.from({ length: n }, () => pick(OFFER_NAMES));
        got = g.noteOffer({ protocols });
        want = m.noteOffer(protocols);
      } else if (r < 0.55) {
        const protocol = pick(NAMES);
        got = g.noteSelection({ protocol });
        want = m.noteSelection(protocol);
      } else if (r < 0.7) {
        got = g.noteNoSelection();
        want = m.noteNoSelection();
      } else if (r < 0.95) {
        const protocol = rnd() < 0.3 ? null : pick(NAMES);
        got = g.checkResumption({ protocol });
        want = m.checkResumption(protocol);
      } else {
        g.reset(); m.reset();
        got = { admitted: true }; want = { admitted: true };
      }
      assert.deepEqual(got, want, `step ${i} requireSelection=${requireSelection}`);
      if (got.admitted) admissions += 1; else reasons.add(got.reason);
    }
    assert.deepEqual(g.snapshot(), m.snapshot());
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 13, `reasons=${[...reasons].join(',')}`);
});
