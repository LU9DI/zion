import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochTlsAlertGuard } from '../src/epoch-tls-alert-guard.js';

const alert = (over = {}) => ({
  direction: 'received', level: 1, description: 0,
  protectionLevel: 'application', handshakeComplete: true, ...over,
});
const ok = { admitted: true, reason: null };

function deniedUnmutated(g, fn, reason) {
  const before = g.snapshot();
  assert.deepEqual(fn(), { admitted: false, reason });
  assert.deepEqual(g.snapshot(), { ...before, denials: before.denials + 1 });
}

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochTlsAlertGuard();
  assert.deepEqual(g.noteAlert(alert({ level: 2, description: 999 })), ok);
  assert.deepEqual(g.noteData({ direction: 'sent', bytes: 5 }), ok);
  assert.deepEqual(g.noteTransportClose({ clean: true }), ok);
  assert.equal(g.snapshot().enabled, false);
  assert.equal(g.snapshot().admissions, 0);
  assert.throws(() => g.reset());
});

test('constructor validation', () => {
  assert.throws(() => new EpochTlsAlertGuard(null), TypeError);
  assert.throws(() => new EpochTlsAlertGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochTlsAlertGuard({ bogus: true }), TypeError);
  assert.throws(() => new EpochTlsAlertGuard({ enabled: true, allowUserCanceled: 1 }), TypeError);
  assert.equal(new EpochTlsAlertGuard({ enabled: true }).snapshot().enabled, true);
});

test('happy path: data, peer close_notify, answering close_notify, clean close', () => {
  const g = new EpochTlsAlertGuard({ enabled: true });
  assert.deepEqual(g.noteData({ direction: 'received', bytes: 100 }), ok);
  assert.deepEqual(g.noteAlert(alert()), ok);
  // Half-close: we may still send data until our own close_notify.
  assert.deepEqual(g.noteData({ direction: 'sent', bytes: 10 }), ok);
  assert.deepEqual(g.noteAlert(alert({ direction: 'sent' })), ok);
  assert.equal(g.snapshot().fullyClosed, true);
  assert.deepEqual(g.noteTransportClose({ clean: true }), ok);
  assert.equal(g.snapshot().cleanClose, true);
  assert.equal(g.snapshot().admissions, 5);
  assert.equal(g.snapshot().dataBytes, 110);
});

test('happy paths: plaintext fatal pre-handshake, user_canceled then close_notify', () => {
  const g = new EpochTlsAlertGuard({ enabled: true });
  assert.deepEqual(g.noteAlert(alert({
    level: 2, description: 40, protectionLevel: 'plaintext',
    handshakeComplete: false,
  })), ok);
  assert.equal(g.snapshot().fatalSeen, true);

  const h = new EpochTlsAlertGuard({ enabled: true });
  assert.deepEqual(h.noteAlert(alert({ direction: 'sent', description: 90 })), ok);
  assert.deepEqual(h.noteAlert(alert({ direction: 'sent' })), ok);
  assert.deepEqual(h.noteAlert(alert()), ok);
  assert.deepEqual(h.noteTransportClose({ clean: true }), ok);
});

test('alert denial table, unmutated', () => {
  const cases = [
    [{ direction: 'sideways' }, 'unknown-direction'],
    [{ level: 3 }, 'unknown-level'],
    [{ description: 999 }, 'unknown-description'],
    [{ description: 21, level: 2 }, 'legacy-description'],
    [{ level: 2 }, 'level-mismatch'], // fatal close_notify
    [{ description: 40, level: 1 }, 'level-mismatch'], // warning fatal-error
    [{ protectionLevel: 'magic' }, 'unknown-protection-level'],
    [{ protectionLevel: 'handshake' }, 'protection-level-invalid'],
    [{ protectionLevel: 'early', handshakeComplete: false }, 'protection-level-invalid'],
    [{ protectionLevel: 'application', handshakeComplete: false }, 'protection-level-invalid'],
  ];
  for (const [over, reason] of cases) {
    const g = new EpochTlsAlertGuard({ enabled: true });
    deniedUnmutated(g, () => g.noteAlert(alert(over)), reason);
  }
  const noCancel = new EpochTlsAlertGuard({ enabled: true, allowUserCanceled: false });
  deniedUnmutated(noCancel,
    () => noCancel.noteAlert(alert({ description: 90 })),
    'user-canceled-not-allowed');
  const enc = new EpochTlsAlertGuard({ enabled: true, requireEncryptedAlerts: true });
  deniedUnmutated(enc, () => enc.noteAlert(alert({
    level: 2, description: 40, protectionLevel: 'plaintext',
    handshakeComplete: false,
  })), 'protection-level-invalid');
  // Legacy admitted only when explicitly allowed.
  const legacy = new EpochTlsAlertGuard({ enabled: true, allowLegacyDescriptions: true });
  assert.deepEqual(legacy.noteAlert(alert({ level: 2, description: 21 })), ok);
});

test('terminal discipline denials, unmutated', () => {
  const g = new EpochTlsAlertGuard({ enabled: true });
  g.noteAlert(alert({ level: 2, description: 47 }));
  deniedUnmutated(g, () => g.noteAlert(alert()), 'alert-after-fatal');
  deniedUnmutated(g, () => g.noteData({ direction: 'sent', bytes: 1 }), 'data-after-fatal');
  assert.deepEqual(g.noteTransportClose({ clean: false }), ok);
  deniedUnmutated(g, () => g.noteAlert(alert()), 'transport-closed');
  deniedUnmutated(g, () => g.noteData({ direction: 'sent', bytes: 1 }), 'transport-closed');
  deniedUnmutated(g, () => g.noteTransportClose({ clean: false }), 'duplicate-transport-close');

  const h = new EpochTlsAlertGuard({ enabled: true });
  h.noteAlert(alert()); // received close_notify
  deniedUnmutated(h, () => h.noteAlert(alert()), 'duplicate-close-notify');
  deniedUnmutated(h,
    () => h.noteAlert(alert({ direction: 'sent', level: 2, description: 80 })),
    'alert-after-close-notify');
  deniedUnmutated(h, () => h.noteData({ direction: 'received', bytes: 1 }),
    'data-after-close-notify');

  const c = new EpochTlsAlertGuard({ enabled: true });
  c.noteAlert(alert({ direction: 'sent', description: 90 }));
  deniedUnmutated(c,
    () => c.noteAlert(alert({ direction: 'sent', description: 90 })),
    'duplicate-user-canceled');
  deniedUnmutated(c,
    () => c.noteAlert(alert({ direction: 'sent', level: 2, description: 80 })),
    'close-notify-required-after-cancel');
  deniedUnmutated(c, () => c.noteData({ direction: 'sent', bytes: 1 }),
    'data-after-user-canceled');
  // Peer direction unaffected by our cancel.
  assert.deepEqual(c.noteData({ direction: 'received', bytes: 3 }), ok);

  const p = new EpochTlsAlertGuard({ enabled: true });
  p.noteAlert(alert({ description: 90 })); // completes phase seen
  deniedUnmutated(p, () => p.noteAlert(alert({
    direction: 'sent', protectionLevel: 'handshake',
    handshakeComplete: false,
  })), 'phase-regressed');
  deniedUnmutated(p, () => p.noteData({ direction: 'sideways', bytes: 1 }),
    'unknown-direction');
});

test('truncation shape: clean close without received close_notify denied', () => {
  const g = new EpochTlsAlertGuard({ enabled: true });
  g.noteAlert(alert({ direction: 'sent' })); // only ours
  deniedUnmutated(g, () => g.noteTransportClose({ clean: true }),
    'clean-close-without-close-notify');
  assert.deepEqual(g.noteTransportClose({ clean: false }), ok);
  assert.equal(g.snapshot().cleanClose, false);
});

test('invalid shape throws unmutated; reset restores; snapshot has no codes', () => {
  const g = new EpochTlsAlertGuard({ enabled: true });
  const before = g.snapshot();
  assert.throws(() => g.noteAlert({ direction: 'sent' }), TypeError);
  assert.throws(() => g.noteAlert(alert({ level: 'fatal' })), TypeError);
  assert.throws(() => g.noteAlert(alert({ extra: 1 })), TypeError);
  assert.throws(() => g.noteData({ direction: 'sent', bytes: 0 }), TypeError);
  assert.throws(() => g.noteData({ direction: 'sent', bytes: 1.5 }), TypeError);
  assert.throws(() => g.noteTransportClose({ clean: 'yes' }), TypeError);
  assert.deepEqual(g.snapshot(), before);
  g.noteAlert(alert({ level: 2, description: 80 }));
  assert.ok(!JSON.stringify(g.snapshot()).includes('80'));
  g.reset();
  assert.deepEqual(g.snapshot(), before);
});

// Independent plain-object model, same fixed check order.
function makeModel(opts) {
  const KNOWN = new Set([0, 10, 20, 21, 22, 30, 40, 42, 43, 44, 45, 46,
    47, 48, 49, 50, 51, 60, 70, 71, 80, 86, 90, 100, 109, 110, 111,
    112, 113, 114, 115, 116, 120]);
  const LEGACY = new Set([21, 30, 60, 100]);
  const s = { admissions: 0, denials: 0, alertsSent: 0, alertsReceived: 0,
    dataEvents: 0, dataBytes: 0, sentCloseNotify: false,
    receivedCloseNotify: false, sentUserCanceled: false,
    receivedUserCanceled: false, fatalSeen: false,
    handshakeCompleteSeen: false, transportClosed: false, cleanClose: false };
  const deny = (r) => { s.denials += 1; return { admitted: false, reason: r }; };
  const admit = () => { s.admissions += 1; return { admitted: true, reason: null }; };
  return {
    state: s,
    reset() { Object.assign(s, { admissions: 0, denials: 0, alertsSent: 0,
      alertsReceived: 0, dataEvents: 0, dataBytes: 0, sentCloseNotify: false,
      receivedCloseNotify: false, sentUserCanceled: false,
      receivedUserCanceled: false, fatalSeen: false,
      handshakeCompleteSeen: false, transportClosed: false, cleanClose: false }); },
    alert(a) {
      if (s.transportClosed) return deny('transport-closed');
      if (!['sent', 'received'].includes(a.direction)) return deny('unknown-direction');
      if (a.level !== 1 && a.level !== 2) return deny('unknown-level');
      if (!KNOWN.has(a.description)) return deny('unknown-description');
      if (LEGACY.has(a.description) && !opts.allowLegacyDescriptions) return deny('legacy-description');
      if (a.description === 90 && !opts.allowUserCanceled) return deny('user-canceled-not-allowed');
      if (a.level !== ([0, 90].includes(a.description) ? 1 : 2)) return deny('level-mismatch');
      if (!['plaintext', 'handshake', 'early', 'application'].includes(a.protectionLevel)) return deny('unknown-protection-level');
      if (s.handshakeCompleteSeen && !a.handshakeComplete) return deny('phase-regressed');
      if (a.handshakeComplete) {
        if (a.protectionLevel !== 'application') return deny('protection-level-invalid');
      } else if (a.protectionLevel === 'early' || a.protectionLevel === 'application' ||
          (a.protectionLevel === 'plaintext' && opts.requireEncryptedAlerts)) {
        return deny('protection-level-invalid');
      }
      if (s.fatalSeen) return deny('alert-after-fatal');
      const sameClose = a.direction === 'sent' ? s.sentCloseNotify : s.receivedCloseNotify;
      const otherClose = a.direction === 'sent' ? s.receivedCloseNotify : s.sentCloseNotify;
      if (sameClose) return deny('duplicate-close-notify');
      if (otherClose && a.description !== 0) return deny('alert-after-close-notify');
      const sameCanceled = a.direction === 'sent' ? s.sentUserCanceled : s.receivedUserCanceled;
      if (a.description === 90 && sameCanceled) return deny('duplicate-user-canceled');
      if (sameCanceled && a.description !== 0) return deny('close-notify-required-after-cancel');
      if (a.handshakeComplete) s.handshakeCompleteSeen = true;
      if (a.direction === 'sent') s.alertsSent += 1; else s.alertsReceived += 1;
      if (a.description === 0) {
        if (a.direction === 'sent') s.sentCloseNotify = true; else s.receivedCloseNotify = true;
      } else if (a.description === 90) {
        if (a.direction === 'sent') s.sentUserCanceled = true; else s.receivedUserCanceled = true;
      } else s.fatalSeen = true;
      return admit();
    },
    data(d) {
      if (s.transportClosed) return deny('transport-closed');
      if (!['sent', 'received'].includes(d.direction)) return deny('unknown-direction');
      if (s.fatalSeen) return deny('data-after-fatal');
      if (d.direction === 'sent' ? s.sentCloseNotify : s.receivedCloseNotify) return deny('data-after-close-notify');
      if (d.direction === 'sent' ? s.sentUserCanceled : s.receivedUserCanceled) return deny('data-after-user-canceled');
      s.dataEvents += 1; s.dataBytes += d.bytes;
      return admit();
    },
    close(c) {
      if (s.transportClosed) return deny('duplicate-transport-close');
      if (c.clean && !s.receivedCloseNotify) return deny('clean-close-without-close-notify');
      s.transportClosed = true; s.cleanClose = c.clean;
      return admit();
    },
  };
}

test('seeded randomized model: 30000 steps, two configs', () => {
  let seed = 0x86_2026;
  const rnd = () => { // mulberry32
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const configs = [
    { allowLegacyDescriptions: false, allowUserCanceled: true, requireEncryptedAlerts: false },
    { allowLegacyDescriptions: true, allowUserCanceled: false, requireEncryptedAlerts: true },
  ];
  let admissions = 0;
  const reasons = new Set();
  for (const cfg of configs) {
    const g = new EpochTlsAlertGuard({ enabled: true, ...cfg });
    const m = makeModel(cfg);
    for (let i = 0; i < 15000; i += 1) {
      const roll = rnd();
      let got; let want;
      if (roll < 0.04) { g.reset(); m.reset(); continue; }
      if (roll < 0.55) {
        // Plausible-biased alert, with mutation noise.
        const description = pick([0, 0, 90, 40, 47, 80, 10, 21, 999, 116]);
        const a = {
          direction: pick(['sent', 'received', 'received', 'sideways']),
          level: [0, 90].includes(description) ? 1 : 2,
          description,
          protectionLevel: 'application',
          handshakeComplete: true,
        };
        if (rnd() < 0.25) a.level = pick([1, 2, 3]);
        if (rnd() < 0.25) {
          a.handshakeComplete = false;
          a.protectionLevel = pick(['plaintext', 'handshake', 'early', 'application', 'magic']);
        }
        got = g.noteAlert(a); want = m.alert(a);
      } else if (roll < 0.85) {
        const d = { direction: pick(['sent', 'received', 'sideways']),
          bytes: 1 + Math.floor(rnd() * 500) };
        got = g.noteData(d); want = m.data(d);
      } else {
        const c = { clean: rnd() < 0.6 };
        got = g.noteTransportClose(c); want = m.close(c);
      }
      assert.deepEqual(got, want);
      if (got.admitted) admissions += 1; else reasons.add(got.reason);
    }
    const snap = g.snapshot();
    for (const k of Object.keys(m.state)) assert.equal(snap[k], m.state[k], k);
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 15, `reasons=${[...reasons].join(',')}`);
});
