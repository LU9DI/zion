
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPskBinderGuard } from '../src/epoch-psk-binder-guard.js';

const offer = (over = {}) => ({
  phase: 'initial',
  modes: ['psk_dhe_ke'],
  identities: ['aabb', 'ccdd'],
  binderLengths: [32, 32],
  hash: 'sha256',
  ...over,
});
const selection = (over = {}) => ({
  selectedIndex: 1,
  binderValid: true,
  mode: 'psk_dhe_ke',
  dheSharePresent: true,
  ...over,
});

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochPskBinderGuard();
  assert.deepEqual(g.noteOffer(offer({ identities: [], binderLengths: [] })),
    { admitted: true, reason: null });
  assert.deepEqual(g.noteSelection(selection({ selectedIndex: 99 })),
    { admitted: true, reason: null });
  assert.throws(() => g.reset(), /disabled/);
  assert.deepEqual(g.snapshot(), {
    enabled: false, offered: false, retryOffered: false, identityCount: 0,
    pskKeOffered: false, pskDheKeOffered: false, selectionMade: false,
    pskSelected: false, admissions: 0, denials: 0,
  });
});

test('constructor validation', () => {
  assert.throws(() => new EpochPskBinderGuard(null), TypeError);
  assert.throws(() => new EpochPskBinderGuard({ nope: 1 }), /unknown option/);
  assert.throws(() => new EpochPskBinderGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochPskBinderGuard({ allowPsk: 1 }), TypeError);
  assert.throws(() => new EpochPskBinderGuard({ maxIdentities: 0 }), TypeError);
  assert.throws(() => new EpochPskBinderGuard({ maxIdentityBytes: 8193 }), TypeError);
  assert.ok(new EpochPskBinderGuard({ enabled: true, maxIdentities: 64 }));
});

test('happy path: offer -> retry (same set) -> selection', () => {
  const g = new EpochPskBinderGuard({ enabled: true });
  assert.equal(g.noteOffer(offer()).admitted, true);
  assert.equal(g.noteOffer(offer({ phase: 'retry', identities: ['AABB', 'CCDD'] })).admitted, true);
  assert.equal(g.noteSelection(selection()).admitted, true);
  const s = g.snapshot();
  assert.equal(s.offered, true);
  assert.equal(s.retryOffered, true);
  assert.equal(s.identityCount, 2);
  assert.equal(s.pskDheKeOffered, true);
  assert.equal(s.pskSelected, true);
  assert.equal(s.admissions, 3);
  assert.equal(s.denials, 0);
  assert.ok(!JSON.stringify(s).toLowerCase().includes('aabb'));
});

test('no selection is admitted and binds mode/binder claims', () => {
  const g = new EpochPskBinderGuard({ enabled: true });
  g.noteOffer(offer());
  assert.equal(g.noteSelection(selection({
    selectedIndex: -1, binderValid: false, mode: null, dheSharePresent: true,
  })).admitted, true);
  assert.equal(g.snapshot().pskSelected, false);
  assert.equal(g.snapshot().selectionMade, true);
});

test('offer discipline denials are unmutated', () => {
  const cases = [
    [{ allowPsk: false }, offer(), 'psk-not-allowed'],
    [{}, offer({ phase: 'retry' }), 'retry-without-offer'],
    [{}, offer({ modes: [] }), 'modes-empty'],
    [{}, offer({ modes: ['psk_ke', 'psk_ke'] }), 'duplicate-mode'],
    [{}, offer({ modes: ['psk_magic'] }), 'unknown-mode'],
    [{ requireDhe: true }, offer({ modes: ['psk_ke'] }), 'dhe-mode-required'],
    [{}, offer({ identities: [], binderLengths: [] }), 'identities-empty'],
    [{ maxIdentities: 1 }, offer(), 'too-many-identities'],
    [{}, offer({ identities: ['zz', 'ccdd'] }), 'invalid-identity'],
    [{}, offer({ identities: ['abc', 'ccdd'] }), 'invalid-identity'],
    [{ maxIdentityBytes: 1 }, offer(), 'identity-too-long'],
    [{}, offer({ identities: ['aabb', 'AABB'] }), 'duplicate-identity'],
    [{}, offer({ hash: 'md5' }), 'unknown-hash'],
    [{}, offer({ binderLengths: [32] }), 'binder-count-mismatch'],
    [{}, offer({ binderLengths: [32, 48] }), 'binder-length-mismatch'],
    [{}, offer({ hash: 'sha384' }), 'binder-length-mismatch'],
  ];
  for (const [opts, input, reason] of cases) {
    const g = new EpochPskBinderGuard({ enabled: true, ...opts });
    const before = g.snapshot();
    assert.deepEqual(g.noteOffer(input), { admitted: false, reason }, reason);
    const after = g.snapshot();
    assert.equal(after.denials, before.denials + 1);
    assert.equal(after.offered, false);
    assert.equal(after.admissions, 0);
  }
  // sha384 with 48-byte binders is admitted.
  const g = new EpochPskBinderGuard({ enabled: true });
  assert.equal(g.noteOffer(offer({ hash: 'sha384', binderLengths: [48, 48] })).admitted, true);
  assert.deepEqual(g.noteOffer(offer()), { admitted: false, reason: 'duplicate-offer' });
});

test('retry must carry identical identities and mode set', () => {
  const g = new EpochPskBinderGuard({ enabled: true });
  g.noteOffer(offer({ modes: ['psk_ke', 'psk_dhe_ke'] }));
  assert.deepEqual(g.noteOffer(offer({
    phase: 'retry', modes: ['psk_ke', 'psk_dhe_ke'], identities: ['ccdd', 'aabb'],
  })), { admitted: false, reason: 'retry-identity-mismatch' });
  assert.deepEqual(g.noteOffer(offer({ phase: 'retry', modes: ['psk_dhe_ke'] })),
    { admitted: false, reason: 'retry-mode-mismatch' });
  // Mode order may differ; the set must not.
  assert.equal(g.noteOffer(offer({
    phase: 'retry', modes: ['psk_dhe_ke', 'psk_ke'],
  })).admitted, true);
  assert.deepEqual(g.noteOffer(offer({
    phase: 'retry', modes: ['psk_ke', 'psk_dhe_ke'],
  })), { admitted: false, reason: 'duplicate-retry-offer' });
});

test('selection discipline denials are unmutated', () => {
  const fresh = () => {
    const g = new EpochPskBinderGuard({ enabled: true });
    g.noteOffer(offer({ modes: ['psk_ke', 'psk_dhe_ke'] }));
    return g;
  };
  const noOffer = new EpochPskBinderGuard({ enabled: true });
  assert.deepEqual(noOffer.noteSelection(selection()),
    { admitted: false, reason: 'selection-without-offer' });
  const cases = [
    [selection({ selectedIndex: 2 }), 'selected-index-out-of-range'],
    [selection({ selectedIndex: -1, binderValid: false }), 'mode-without-selection'],
    [selection({ selectedIndex: -1, mode: null }), 'binder-valid-without-selection'],
    [selection({ binderValid: false }), 'binder-invalid'],
    [selection({ mode: null }), 'mode-required'],
    [selection({ dheSharePresent: false }), 'dhe-share-required'],
    [selection({ mode: 'psk_ke' }), 'spurious-dhe-share'],
  ];
  for (const [input, reason] of cases) {
    const g = fresh();
    assert.deepEqual(g.noteSelection(input), { admitted: false, reason }, reason);
    assert.equal(g.snapshot().selectionMade, false);
    assert.equal(g.snapshot().denials, 1);
  }
  // Mode never offered.
  const g = new EpochPskBinderGuard({ enabled: true });
  g.noteOffer(offer({ modes: ['psk_dhe_ke'] }));
  assert.deepEqual(g.noteSelection(selection({ mode: 'psk_ke', dheSharePresent: false })),
    { admitted: false, reason: 'mode-not-offered' });
  // psk_ke happy path, then duplicate selection and late offer.
  const h = fresh();
  assert.equal(h.noteSelection(selection({ mode: 'psk_ke', dheSharePresent: false })).admitted, true);
  assert.deepEqual(h.noteSelection(selection()), { admitted: false, reason: 'duplicate-selection' });
  assert.deepEqual(h.noteOffer(offer({ phase: 'retry' })),
    { admitted: false, reason: 'offer-after-selection' });
});

test('invalid shape throws unmutated (also while disabled)', () => {
  const g = new EpochPskBinderGuard({ enabled: true });
  g.noteOffer(offer());
  const before = g.snapshot();
  assert.throws(() => g.noteOffer({ phase: 'initial' }), TypeError);
  assert.throws(() => g.noteOffer(offer({ extra: 1 })), TypeError);
  assert.throws(() => g.noteOffer(offer({ phase: 'second' })), TypeError);
  assert.throws(() => g.noteOffer(offer({ identities: [42] })), TypeError);
  assert.throws(() => g.noteOffer(offer({ binderLengths: [-1, 32] })), TypeError);
  assert.throws(() => g.noteSelection(selection({ selectedIndex: -2 })), TypeError);
  assert.throws(() => g.noteSelection(selection({ binderValid: 'yes' })), TypeError);
  assert.throws(() => g.noteSelection(selection({ mode: 7 })), TypeError);
  assert.deepEqual(g.snapshot(), before);
  const off = new EpochPskBinderGuard();
  assert.throws(() => off.noteOffer(null), TypeError);
});

test('reset restores initial state', () => {
  const g = new EpochPskBinderGuard({ enabled: true });
  g.noteOffer(offer());
  g.noteSelection(selection());
  g.reset();
  assert.deepEqual(g.snapshot(), {
    enabled: true, offered: false, retryOffered: false, identityCount: 0,
    pskKeOffered: false, pskDheKeOffered: false, selectionMade: false,
    pskSelected: false, admissions: 0, denials: 0,
  });
  assert.equal(g.noteOffer(offer()).admitted, true);
});

// --- Seeded randomized model vs an independent plain-object model ---

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const HASH_LEN = { sha256: 32, sha384: 48, sha512: 64 };

// Independent model: same contract, written from the spec text.
function makeModel(opts) {
  return {
    opts, offer: null, retry: false, selection: null, adm: 0, den: 0,
    deny(r) { this.den += 1; return { admitted: false, reason: r }; },
    admit() { this.adm += 1; return { admitted: true, reason: null }; },
    noteOffer({ phase, modes, identities, binderLengths, hash }) {
      if (!this.opts.allowPsk) return this.deny('psk-not-allowed');
      if (this.selection) return this.deny('offer-after-selection');
      if (phase === 'initial' && this.offer) return this.deny('duplicate-offer');
      if (phase === 'retry' && !this.offer) return this.deny('retry-without-offer');
      if (phase === 'retry' && this.retry) return this.deny('duplicate-retry-offer');
      if (modes.length === 0) return this.deny('modes-empty');
      if (new Set(modes).size !== modes.length) return this.deny('duplicate-mode');
      if (modes.some((m) => m !== 'psk_ke' && m !== 'psk_dhe_ke')) return this.deny('unknown-mode');
      if (this.opts.requireDhe && !modes.includes('psk_dhe_ke')) return this.deny('dhe-mode-required');
      if (identities.length === 0) return this.deny('identities-empty');
      if (identities.length > this.opts.maxIdentities) return this.deny('too-many-identities');
      const low = identities.map((i) => i.toLowerCase());
      for (const id of identities) {
        if (!id || id.length % 2 || /[^0-9a-f]/i.test(id)) return this.deny('invalid-identity');
        if (id.length / 2 > this.opts.maxIdentityBytes) return this.deny('identity-too-long');
      }
      if (new Set(low).size !== low.length) return this.deny('duplicate-identity');
      if (!(hash in HASH_LEN)) return this.deny('unknown-hash');
      if (binderLengths.length !== identities.length) return this.deny('binder-count-mismatch');
      if (binderLengths.some((n) => n !== HASH_LEN[hash])) return this.deny('binder-length-mismatch');
      if (phase === 'retry') {
        if (low.join() !== this.offer.ids.join()) return this.deny('retry-identity-mismatch');
        if ([...modes].sort().join() !== [...this.offer.modes].sort().join()) {
          return this.deny('retry-mode-mismatch');
        }
        this.retry = true;
      } else {
        this.offer = { ids: low, modes: [...modes] };
      }
      return this.admit();
    },
    noteSelection({ selectedIndex, binderValid, mode, dheSharePresent }) {
      if (!this.offer) return this.deny('selection-without-offer');
      if (this.selection) return this.deny('duplicate-selection');
      if (selectedIndex >= this.offer.ids.length) return this.deny('selected-index-out-of-range');
      if (selectedIndex === -1) {
        if (mode !== null) return this.deny('mode-without-selection');
        if (binderValid) return this.deny('binder-valid-without-selection');
      } else {
        if (!binderValid) return this.deny('binder-invalid');
        if (mode === null) return this.deny('mode-required');
        if (!this.offer.modes.includes(mode)) return this.deny('mode-not-offered');
        if (mode === 'psk_dhe_ke' && !dheSharePresent) return this.deny('dhe-share-required');
        if (mode === 'psk_ke' && dheSharePresent) return this.deny('spurious-dhe-share');
      }
      this.selection = { selected: selectedIndex >= 0 };
      return this.admit();
    },
    reset() {
      this.offer = null; this.retry = false; this.selection = null;
      this.adm = 0; this.den = 0;
    },
  };
}

test('seeded randomized model: 30000 steps, two configs', () => {
  const configs = [
    { allowPsk: true, requireDhe: false, maxIdentities: 8, maxIdentityBytes: 1024 },
    { allowPsk: true, requireDhe: true, maxIdentities: 2, maxIdentityBytes: 2 },
  ];
  const reasons = new Set();
  let admissions = 0;
  for (const [ci, cfg] of configs.entries()) {
    const rand = mulberry32(0x83_2026 + ci);
    const pick = (arr) => arr[Math.floor(rand() * arr.length)];
    const guard = new EpochPskBinderGuard({ enabled: true, ...cfg });
    const model = makeModel(cfg);
    // A plausible offer remembered so retry/selection often bind.
    let lastGood = null;
    for (let step = 0; step < 15000; step += 1) {
      const roll = rand();
      if (roll < 0.10) {
        guard.reset(); model.reset(); lastGood = null;
        continue;
      }
      if (roll < 0.62) {
        let input;
        if (lastGood && rand() < 0.45) {
          input = {
            phase: pick(['initial', 'retry', 'retry']),
            modes: [...lastGood.modes],
            identities: [...lastGood.identities],
            binderLengths: [...lastGood.binderLengths],
            hash: lastGood.hash,
          };
          if (rand() < 0.3) input.identities = [...input.identities].reverse();
          if (rand() < 0.2) input.modes = pick([['psk_ke'], ['psk_dhe_ke'], []]);
        } else {
          const hash = pick(['sha256', 'sha384', 'sha512', 'md5']);
          const ids = pick([
            ['aabb'], ['aabb', 'ccdd'], ['aabb', 'AABB'], [], ['zz'],
            ['aabb', 'ccdd', 'eeff'], ['aabbcc'], [''],
          ]);
          input = {
            phase: pick(['initial', 'initial', 'retry']),
            modes: pick([['psk_dhe_ke'], ['psk_ke'], ['psk_ke', 'psk_dhe_ke'],
              [], ['psk_ke', 'psk_ke'], ['bogus']]),
            identities: ids,
            binderLengths: ids.map(() => (rand() < 0.75 ? (HASH_LEN[hash] || 32) : pick([0, 16, 32, 48]))),
            hash,
          };
          if (rand() < 0.15 && input.binderLengths.length) input.binderLengths.pop();
        }
        const got = guard.noteOffer(input);
        const want = model.noteOffer(input);
        assert.deepEqual(got, want, `cfg${ci} step${step} offer ${JSON.stringify(input)}`);
        if (got.admitted) { admissions += 1; if (input.phase === 'initial') lastGood = input; }
        if (got.reason) reasons.add(got.reason);
      } else {
        const input = {
          selectedIndex: pick([-1, 0, 1, 2, 5]),
          binderValid: rand() < 0.65,
          mode: pick([null, 'psk_ke', 'psk_dhe_ke', 'bogus']),
          dheSharePresent: rand() < 0.5,
        };
        if (lastGood && rand() < 0.4) {
          input.selectedIndex = pick([-1, 0]);
          input.binderValid = input.selectedIndex >= 0;
          input.mode = input.selectedIndex >= 0 ? lastGood.modes[0] : null;
          input.dheSharePresent = input.mode === 'psk_dhe_ke';
        }
        const got = guard.noteSelection(input);
        const want = model.noteSelection(input);
        assert.deepEqual(got, want, `cfg${ci} step${step} sel ${JSON.stringify(input)}`);
        if (got.admitted) admissions += 1;
        if (got.reason) reasons.add(got.reason);
      }
    }
    const s = guard.snapshot();
    assert.equal(s.admissions, model.adm);
    assert.equal(s.denials, model.den);
    assert.equal(s.offered, model.offer !== null);
    assert.equal(s.retryOffered, model.retry);
    assert.equal(s.selectionMade, model.selection !== null);
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 15, `reasons=${[...reasons].join(',')}`);
});
