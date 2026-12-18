
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPreferredAddressGuard } from '../src/epoch-preferred-address-guard.js';

const OFFER = {
  ipv4Present: true, ipv4Port: 4433, ipv6Present: true, ipv6Port: 4433,
  connectionIdBytes: 8, statelessResetTokenBytes: 16,
};
const on = (opts = {}) => new EpochPreferredAddressGuard({ enabled: true, ...opts });
const begun = (opts, disableActiveMigration = false) => {
  const g = on(opts);
  assert.equal(g.begin({ disableActiveMigration }).admitted, true);
  return g;
};
const offered = (opts, disableActiveMigration) => {
  const g = begun(opts, disableActiveMigration);
  assert.equal(g.noteOffer({ ...OFFER }).admitted, true);
  return g;
};
const confirmed = (opts, disableActiveMigration) => {
  const g = offered(opts, disableActiveMigration);
  assert.equal(g.noteHandshakeConfirmed().admitted, true);
  return g;
};

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochPreferredAddressGuard();
  assert.equal(g.begin({ disableActiveMigration: true }).admitted, true);
  assert.equal(g.noteOffer({ ...OFFER, ipv4Present: false, ipv6Present: false }).admitted, true);
  assert.equal(g.noteHandshakeConfirmed().admitted, true);
  assert.equal(g.beginProbe({ family: 'ipv4' }).admitted, true);
  assert.equal(g.noteProbeResult({ family: 'ipv6', validated: false }).admitted, true);
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 1 }).admitted, true);
  assert.throws(() => g.reset());
  assert.deepEqual(g.snapshot(), {
    enabled: false, begun: false, disableActiveMigration: false, offered: false,
    ipv4Offered: false, ipv6Offered: false, handshakeConfirmed: false,
    probeActive: false, validated: false, migrated: false,
    counters: { offers: 0, probes: 0, probeFailures: 0, validations: 0, migrations: 0, denials: 0 },
  });
});

test('constructor validation', () => {
  assert.throws(() => new EpochPreferredAddressGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochPreferredAddressGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochPreferredAddressGuard({ maxProbeAttempts: 0 }), TypeError);
  assert.throws(() => new EpochPreferredAddressGuard({ maxProbeAttempts: 17 }), TypeError);
  assert.throws(() => new EpochPreferredAddressGuard(null), TypeError);
});

test('happy path: offer, confirm, probe, validate, migrate', () => {
  const g = begun();
  assert.deepEqual(g.noteOffer({ ...OFFER }), { admitted: true, families: 2 });
  assert.equal(g.beginProbe({ family: 'ipv6' }).reason, 'handshake-not-confirmed');
  assert.equal(g.noteHandshakeConfirmed().admitted, true);
  assert.deepEqual(g.beginProbe({ family: 'ipv6' }),
    { admitted: true, attempt: 1, preferredAddressExempt: false });
  assert.deepEqual(g.noteProbeResult({ family: 'ipv6', validated: true }),
    { admitted: true, validated: true });
  assert.deepEqual(g.migrate({ family: 'ipv6', connectionIdBytes: 8 }),
    { admitted: true, preferredAddressExempt: false });
  const s = g.snapshot();
  assert.deepEqual(
    [s.begun, s.offered, s.ipv4Offered, s.ipv6Offered, s.handshakeConfirmed,
     s.probeActive, s.validated, s.migrated],
    [true, true, true, true, true, false, true, true]);
  assert.deepEqual(s.counters,
    { offers: 1, probes: 1, probeFailures: 0, validations: 1, migrations: 1, denials: 1 });
});

test('disable_active_migration does not block preferred-address migration', () => {
  const g = confirmed(undefined, true);
  assert.equal(g.snapshot().disableActiveMigration, true);
  assert.equal(g.beginProbe({ family: 'ipv4' }).preferredAddressExempt, true);
  g.noteProbeResult({ family: 'ipv4', validated: true });
  assert.deepEqual(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }),
    { admitted: true, preferredAddressExempt: true });
});

test('offer denials are unmutated and ordered; boundaries admitted', () => {
  const g = on();
  assert.equal(g.noteOffer({ ...OFFER }).reason, 'not-begun');
  g.begin({ disableActiveMigration: false });
  assert.equal(g.begin({ disableActiveMigration: false }).reason, 'already-begun');
  const bad = [
    [{ ipv4Present: false, ipv4Port: 0, ipv6Present: false, ipv6Port: 0 }, 'no-address'],
    [{ ipv4Present: false, ipv4Port: 4433 }, 'port-without-address'],
    [{ ipv6Present: false, ipv6Port: 4433 }, 'port-without-address'],
    [{ ipv4Port: 0 }, 'zero-port'],
    [{ ipv6Port: 0 }, 'zero-port'],
    [{ connectionIdBytes: 0 }, 'connection-id-length-invalid'],
    [{ connectionIdBytes: 21 }, 'connection-id-length-invalid'],
    [{ statelessResetTokenBytes: 15 }, 'stateless-reset-token-length-invalid'],
    [{ statelessResetTokenBytes: 17 }, 'stateless-reset-token-length-invalid'],
  ];
  for (const [patch, reason] of bad) {
    const before = g.snapshot();
    assert.equal(g.noteOffer({ ...OFFER, ...patch }).reason, reason);
    const after = g.snapshot();
    assert.equal(after.offered, false);
    assert.equal(after.counters.offers, before.counters.offers);
    assert.equal(after.counters.denials, before.counters.denials + 1);
  }
  // Boundary: single family, 20-byte CID, max port.
  assert.deepEqual(g.noteOffer({
    ipv4Present: false, ipv4Port: 0, ipv6Present: true, ipv6Port: 65535,
    connectionIdBytes: 20, statelessResetTokenBytes: 16,
  }), { admitted: true, families: 1 });
  assert.equal(g.noteOffer({ ...OFFER }).reason, 'already-offered');
  assert.equal(g.snapshot().ipv4Offered, false);
});

test('probe/migrate sequencing denials', () => {
  const g = on();
  assert.equal(g.beginProbe({ family: 'ipv4' }).reason, 'no-offer');
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason, 'no-offer');
  assert.equal(g.noteHandshakeConfirmed().reason, 'not-begun');
  assert.equal(g.noteProbeResult({ family: 'ipv4', validated: true }).reason, 'no-probe-active');
  g.begin({ disableActiveMigration: false });
  g.noteOffer({ ...OFFER, ipv6Present: false, ipv6Port: 0 });
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason,
    'handshake-not-confirmed');
  g.noteHandshakeConfirmed();
  assert.equal(g.noteHandshakeConfirmed().reason, 'already-confirmed');
  assert.equal(g.beginProbe({ family: 'ipv6' }).reason, 'family-not-offered');
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason,
    'family-not-validated');
  g.beginProbe({ family: 'ipv4' });
  assert.equal(g.beginProbe({ family: 'ipv4' }).reason, 'probe-already-active');
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason,
    'probe-already-active');
  assert.equal(g.noteProbeResult({ family: 'ipv6', validated: true }).reason,
    'family-mismatch');
  assert.equal(g.snapshot().probeActive, true); // mismatch unmutated
  g.noteProbeResult({ family: 'ipv4', validated: true });
  assert.equal(g.migrate({ family: 'ipv6', connectionIdBytes: 8 }).reason,
    'family-not-validated');
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 7 }).reason,
    'connection-id-mismatch');
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).admitted, true);
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason, 'already-migrated');
  assert.equal(g.beginProbe({ family: 'ipv4' }).reason, 'already-migrated');
});

test('failed probes consume budget; other family may still validate', () => {
  const g = confirmed({ maxProbeAttempts: 2 });
  g.beginProbe({ family: 'ipv4' });
  assert.deepEqual(g.noteProbeResult({ family: 'ipv4', validated: false }),
    { admitted: true, validated: false });
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason,
    'family-not-validated');
  g.beginProbe({ family: 'ipv6' });
  g.noteProbeResult({ family: 'ipv6', validated: false });
  assert.equal(g.beginProbe({ family: 'ipv4' }).reason, 'probe-budget-exhausted');
  assert.deepEqual(g.snapshot().counters,
    { offers: 1, probes: 2, probeFailures: 2, validations: 0, migrations: 0, denials: 2 });
});

test('re-probing a validated family and failing clears validation', () => {
  const g = confirmed();
  g.beginProbe({ family: 'ipv4' });
  g.noteProbeResult({ family: 'ipv4', validated: true });
  g.beginProbe({ family: 'ipv4' });
  g.noteProbeResult({ family: 'ipv4', validated: false });
  assert.equal(g.snapshot().validated, false);
  assert.equal(g.migrate({ family: 'ipv4', connectionIdBytes: 8 }).reason,
    'family-not-validated');
});

test('invalid shape throws unmutated', () => {
  const g = confirmed();
  const before = g.snapshot();
  assert.throws(() => g.begin({}), TypeError);
  assert.throws(() => g.begin({ disableActiveMigration: 'no' }), TypeError);
  assert.throws(() => g.noteOffer({ ...OFFER, extra: 1 }), TypeError);
  assert.throws(() => g.noteOffer({ ...OFFER, ipv4Port: 65536 }), TypeError);
  assert.throws(() => g.noteOffer({ ...OFFER, connectionIdBytes: 1.5 }), TypeError);
  assert.throws(() => g.noteHandshakeConfirmed({ x: 1 }), TypeError);
  assert.throws(() => g.beginProbe({ family: 'ipv5' }), TypeError);
  assert.throws(() => g.noteProbeResult({ family: 'ipv4', validated: 1 }), TypeError);
  assert.throws(() => g.migrate({ family: 'ipv4' }), TypeError);
  assert.throws(() => g.migrate(null), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores initial state; snapshot has no ports/identifiers', () => {
  const g = confirmed();
  g.beginProbe({ family: 'ipv4' });
  g.noteProbeResult({ family: 'ipv4', validated: true });
  g.migrate({ family: 'ipv4', connectionIdBytes: 8 });
  const s = g.snapshot();
  assert.equal(JSON.stringify(s).includes('4433'), false);
  g.reset();
  assert.deepEqual(g.snapshot(), on().snapshot());
  assert.equal(g.begin({ disableActiveMigration: true }).admitted, true);
});

test('seeded randomized model vs independent plain-object model', () => {
  // Independent model: same contract, re-derived with plain state.
  function model(maxAttempts) {
    const m = {
      begun: false, dam: false, offer: null, confirmed: false,
      probe: null, validated: null, migrated: false,
      c: { offers: 0, probes: 0, probeFailures: 0, validations: 0, migrations: 0, denials: 0 },
    };
    const deny = (reason) => { m.c.denials += 1; return { admitted: false, reason }; };
    return {
      state: m,
      begin(dam) {
        if (m.begun) return deny('already-begun');
        m.begun = true; m.dam = dam;
        return { admitted: true };
      },
      offer(o) {
        if (!m.begun) return deny('not-begun');
        if (m.offer) return deny('already-offered');
        if (!o.ipv4Present && !o.ipv6Present) return deny('no-address');
        if ((!o.ipv4Present && o.ipv4Port !== 0) || (!o.ipv6Present && o.ipv6Port !== 0)) {
          return deny('port-without-address');
        }
        if ((o.ipv4Present && o.ipv4Port === 0) || (o.ipv6Present && o.ipv6Port === 0)) {
          return deny('zero-port');
        }
        if (o.connectionIdBytes < 1 || o.connectionIdBytes > 20) {
          return deny('connection-id-length-invalid');
        }
        if (o.statelessResetTokenBytes !== 16) {
          return deny('stateless-reset-token-length-invalid');
        }
        m.offer = { ipv4: o.ipv4Present, ipv6: o.ipv6Present, cid: o.connectionIdBytes };
        m.c.offers += 1;
        return { admitted: true, families: (o.ipv4Present ? 1 : 0) + (o.ipv6Present ? 1 : 0) };
      },
      confirm() {
        if (!m.begun) return deny('not-begun');
        if (m.confirmed) return deny('already-confirmed');
        m.confirmed = true;
        return { admitted: true };
      },
      probe(fam) {
        if (!m.offer) return deny('no-offer');
        if (!m.confirmed) return deny('handshake-not-confirmed');
        if (m.migrated) return deny('already-migrated');
        if (!m.offer[fam]) return deny('family-not-offered');
        if (m.probe) return deny('probe-already-active');
        if (m.c.probes >= maxAttempts) return deny('probe-budget-exhausted');
        m.probe = fam; m.c.probes += 1;
        return { admitted: true, attempt: m.c.probes, preferredAddressExempt: m.dam };
      },
      result(fam, validated) {
        if (!m.probe) return deny('no-probe-active');
        if (fam !== m.probe) return deny('family-mismatch');
        m.probe = null;
        if (validated) { m.validated = fam; m.c.validations += 1; } else {
          m.c.probeFailures += 1;
          if (m.validated === fam) m.validated = null;
        }
        return { admitted: true, validated };
      },
      migrate(fam, cid) {
        if (!m.offer) return deny('no-offer');
        if (!m.confirmed) return deny('handshake-not-confirmed');
        if (m.migrated) return deny('already-migrated');
        if (m.probe) return deny('probe-already-active');
        if (m.validated !== fam) return deny('family-not-validated');
        if (cid !== m.offer.cid) return deny('connection-id-mismatch');
        m.migrated = true; m.c.migrations += 1;
        return { admitted: true, preferredAddressExempt: m.dam };
      },
      reset() {
        Object.assign(m, {
          begun: false, dam: false, offer: null, confirmed: false,
          probe: null, validated: null, migrated: false,
          c: { offers: 0, probes: 0, probeFailures: 0, validations: 0, migrations: 0, denials: 0 },
        });
      },
    };
  }

  let seed = 0x9e3779b9;
  const rnd = () => { // mulberry32
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];

  const g = on({ maxProbeAttempts: 3 });
  const m = model(3);
  const reasons = new Set();
  let admissions = 0;
  for (let step = 0; step < 30000; step += 1) {
    const op = Math.floor(rnd() * 8);
    let got; let want;
    if (op === 0) {
      const dam = rnd() < 0.5;
      got = g.begin({ disableActiveMigration: dam }); want = m.begin(dam);
    } else if (op === 1) {
      const o = {
        ipv4Present: rnd() < 0.7, ipv4Port: pick([0, 4433, 65535]),
        ipv6Present: rnd() < 0.7, ipv6Port: pick([0, 4433, 65535]),
        connectionIdBytes: pick([0, 1, 8, 20, 21]),
        statelessResetTokenBytes: pick([15, 16, 16, 17]),
      };
      got = g.noteOffer(o); want = m.offer(o);
    } else if (op === 2) {
      got = g.noteHandshakeConfirmed(); want = m.confirm();
    } else if (op === 3) {
      const fam = pick(['ipv4', 'ipv6']);
      got = g.beginProbe({ family: fam }); want = m.probe(fam);
    } else if (op === 4) {
      const fam = pick(['ipv4', 'ipv6']); const v = rnd() < 0.6;
      got = g.noteProbeResult({ family: fam, validated: v }); want = m.result(fam, v);
    } else if (op === 5) {
      const fam = pick(['ipv4', 'ipv6']); const cid = pick([1, 8, 20]);
      got = g.migrate({ family: fam, connectionIdBytes: cid }); want = m.migrate(fam, cid);
    } else if (op === 6 && rnd() < 0.3) {
      g.reset(); m.reset();
      continue;
    } else {
      // Bias toward progress: confirm if possible.
      got = g.noteHandshakeConfirmed(); want = m.confirm();
    }
    assert.deepEqual(got, want, `step ${step} op ${op}`);
    if (got.admitted) admissions += 1; else reasons.add(got.reason);
  }
  assert.ok(admissions > 1000, `admissions ${admissions}`);
  assert.ok(reasons.size >= 14, `denial reasons exercised: ${[...reasons].join(',')}`);
  const s = g.snapshot();
  assert.deepEqual(s.counters, m.state.c);
  assert.equal(s.migrated, m.state.migrated);
  assert.equal(s.validated, m.state.validated !== null);
  assert.equal(s.probeActive, m.state.probe !== null);
});
