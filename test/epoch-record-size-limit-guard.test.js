
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochRecordSizeLimitGuard,
} from '../src/epoch-record-size-limit-guard.js';

const on = (over = {}) =>
  new EpochRecordSizeLimitGuard({ enabled: true, ...over });
const ann = (over = {}) => ({
  direction: 'local',
  message: 'client-hello',
  limit: 1024,
  ...over,
});
const rec = (over = {}) => ({
  direction: 'inbound',
  recordLength: 100,
  protectedRecord: true,
  ...over,
});

test('disabled by default admits everything, records nothing', () => {
  const g = new EpochRecordSizeLimitGuard();
  assert.deepEqual(g.noteAnnouncement({ nonsense: 1 }), {
    admitted: true,
    reason: null,
  });
  assert.deepEqual(g.noteRecord(rec({ recordLength: 999999 })), {
    admitted: true,
    reason: null,
  });
  assert.equal(g.snapshot().admissions, 0);
  assert.equal(g.snapshot().enabled, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochRecordSizeLimitGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochRecordSizeLimitGuard({ role: 'peer' }));
  assert.throws(() => new EpochRecordSizeLimitGuard({ bogus: true }));
  assert.throws(() => new EpochRecordSizeLimitGuard(null));
});

test('happy path client role: caps bind both directions', () => {
  const g = on();
  // Plaintext hello record may precede the announcement it carries.
  assert.equal(
    g.noteRecord(rec({ direction: 'outbound', protectedRecord: false }))
      .admitted,
    true,
  );
  assert.equal(g.noteAnnouncement(ann({ limit: 1024 })).admitted, true);
  assert.equal(
    g.noteAnnouncement(
      ann({ direction: 'peer', message: 'encrypted-extensions', limit: 512 }),
    ).admitted,
    true,
  );
  assert.equal(g.noteRecord(rec({ recordLength: 1024 })).admitted, true);
  assert.equal(
    g.noteRecord(rec({ direction: 'outbound', recordLength: 512 })).admitted,
    true,
  );
  const s = g.snapshot();
  assert.equal(s.localAnnounced, true);
  assert.equal(s.peerAnnounced, true);
  assert.equal(s.clientAnnounced, true);
  assert.equal(s.serverAnnounced, true);
  assert.equal(s.maxInboundLength, 1024);
  assert.equal(s.maxOutboundLength, 512);
  assert.equal('localLimit' in s, false);
  assert.equal('peerLimit' in s, false);
});

test('happy path server role mirrors messages', () => {
  const g = on({ role: 'server' });
  assert.equal(
    g.noteAnnouncement(ann({ direction: 'peer', limit: 2048 })).admitted,
    true,
  );
  assert.equal(
    g.noteAnnouncement(ann({ message: 'encrypted-extensions', limit: 256 }))
      .admitted,
    true,
  );
  assert.equal(g.noteRecord(rec({ recordLength: 256 })).admitted, true);
  assert.equal(
    g.noteRecord(rec({ direction: 'outbound', recordLength: 2048 })).admitted,
    true,
  );
});

test('no announcement: absolute ceiling 16385 applies', () => {
  const g = on();
  assert.equal(g.noteRecord(rec({ recordLength: 16385 })).admitted, true);
  assert.deepEqual(g.noteRecord(rec({ recordLength: 16386 })), {
    admitted: false,
    reason: 'inbound-record-too-large',
  });
  assert.deepEqual(
    g.noteRecord(rec({ direction: 'outbound', recordLength: 20000 })),
    { admitted: false, reason: 'outbound-record-too-large' },
  );
});

test('denial table: every reason, unmutated', () => {
  const cases = [
    // [setup, call, reason]
    [() => on(), (g) => g.noteAnnouncement(ann({ direction: 'us' })), 'unknown-direction'],
    [() => on(), (g) => g.noteAnnouncement(ann({ message: 'server-hello' })), 'unknown-message'],
    [() => on(), (g) => g.noteAnnouncement(ann({ message: 'encrypted-extensions' })), 'announcement-message-mismatch'],
    [() => on({ role: 'server' }), (g) => g.noteAnnouncement(ann()), 'announcement-message-mismatch'],
    [
      () => { const g = on(); g.noteAnnouncement(ann()); return g; },
      (g) => g.noteAnnouncement(ann({ limit: 2048 })),
      'duplicate-local-announcement',
    ],
    [
      () => {
        const g = on();
        g.noteAnnouncement(ann());
        g.noteAnnouncement(ann({ direction: 'peer', message: 'encrypted-extensions' }));
        return g;
      },
      (g) => g.noteAnnouncement(ann({ direction: 'peer', message: 'encrypted-extensions', limit: 64 })),
      'duplicate-peer-announcement',
    ],
    [
      () => { const g = on(); g.noteRecord(rec()); return g; },
      (g) => g.noteAnnouncement(ann()),
      'announcement-too-late',
    ],
    [
      () => on(),
      (g) => g.noteAnnouncement(ann({ direction: 'peer', message: 'encrypted-extensions' })),
      'unsolicited-server-announcement',
    ],
    [
      () => on({ role: 'server' }),
      (g) => g.noteAnnouncement(ann({ message: 'encrypted-extensions' })),
      'unsolicited-server-announcement',
    ],
    [() => on(), (g) => g.noteAnnouncement(ann({ limit: 63 })), 'limit-below-minimum'],
    [() => on(), (g) => g.noteAnnouncement(ann({ limit: 0 })), 'limit-below-minimum'],
    [() => on(), (g) => g.noteAnnouncement(ann({ limit: 16386 })), 'limit-above-maximum'],
    [() => on(), (g) => g.noteRecord(rec({ direction: 'sideways' })), 'unknown-record-direction'],
    [() => on(), (g) => g.noteRecord(rec({ recordLength: -1 })), 'negative-record-length'],
    [
      () => { const g = on(); g.noteAnnouncement(ann({ limit: 128 })); return g; },
      (g) => g.noteRecord(rec({ recordLength: 129 })),
      'inbound-record-too-large',
    ],
    [
      () => {
        const g = on();
        g.noteAnnouncement(ann());
        g.noteAnnouncement(ann({ direction: 'peer', message: 'encrypted-extensions', limit: 128 }));
        return g;
      },
      (g) => g.noteRecord(rec({ direction: 'outbound', recordLength: 129 })),
      'outbound-record-too-large',
    ],
  ];
  const reasons = new Set();
  for (const [setup, call, reason] of cases) {
    const g = setup();
    const before = g.snapshot();
    assert.deepEqual(call(g), { admitted: false, reason }, reason);
    reasons.add(reason);
    const after = g.snapshot();
    assert.equal(after.denials, before.denials + 1, reason);
    assert.equal(after.admissions, before.admissions, reason);
    for (const k of Object.keys(before)) {
      if (k !== 'denials') assert.equal(after[k], before[k], `${reason}:${k}`);
    }
  }
  assert.equal(reasons.size, 13);
});

test('boundary limits 64 and 16385 admitted; denied announcement does not pin', () => {
  const g = on();
  assert.equal(g.noteAnnouncement(ann({ limit: 63 })).admitted, false);
  assert.equal(g.noteAnnouncement(ann({ limit: 64 })).admitted, true);
  assert.equal(g.noteRecord(rec({ recordLength: 64 })).admitted, true);
  assert.equal(g.noteRecord(rec({ recordLength: 65 })).admitted, false);

  const h = on();
  assert.equal(h.noteAnnouncement(ann({ limit: 16385 })).admitted, true);
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.noteAnnouncement(ann());
  const before = g.snapshot();
  assert.throws(() => g.noteAnnouncement(ann({ limit: 1.5 })));
  assert.throws(() => g.noteAnnouncement({ direction: 'local' }));
  assert.throws(() => g.noteAnnouncement(ann({ extra: 1 })));
  assert.throws(() => g.noteRecord(rec({ recordLength: '100' })));
  assert.throws(() => g.noteRecord(rec({ protectedRecord: 1 })));
  assert.throws(() => g.noteRecord(null));
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores initial state', () => {
  const g = on();
  g.noteAnnouncement(ann({ limit: 64 }));
  g.noteRecord(rec({ recordLength: 64 }));
  g.reset();
  const s = g.snapshot();
  assert.equal(s.admissions, 0);
  assert.equal(s.localAnnounced, false);
  assert.equal(s.protectedSeen, false);
  assert.equal(g.noteAnnouncement(ann({ limit: 128 })).admitted, true);
});

// Independent plain-object model of the same contract.
function modelInit(role) {
  return {
    role, admissions: 0, denials: 0, localLimit: null, peerLimit: null,
    clientAnnounced: false, serverAnnounced: false, protectedSeen: false,
    inboundRecords: 0, outboundRecords: 0,
    maxInboundLength: 0, maxOutboundLength: 0,
  };
}
function modelAnnounce(m, e) {
  const deny = (reason) => { m.denials += 1; return { admitted: false, reason }; };
  if (!['local', 'peer'].includes(e.direction)) return deny('unknown-direction');
  if (!['client-hello', 'encrypted-extensions'].includes(e.message)) {
    return deny('unknown-message');
  }
  const announcer = e.direction === 'local'
    ? m.role
    : m.role === 'client' ? 'server' : 'client';
  const want = announcer === 'client' ? 'client-hello' : 'encrypted-extensions';
  if (e.message !== want) return deny('announcement-message-mismatch');
  if (e.direction === 'local' && m.localLimit !== null) {
    return deny('duplicate-local-announcement');
  }
  if (e.direction === 'peer' && m.peerLimit !== null) {
    return deny('duplicate-peer-announcement');
  }
  if (m.protectedSeen) return deny('announcement-too-late');
  if (announcer === 'server' && !m.clientAnnounced) {
    return deny('unsolicited-server-announcement');
  }
  if (e.limit < 64) return deny('limit-below-minimum');
  if (e.limit > 16385) return deny('limit-above-maximum');
  if (e.direction === 'local') m.localLimit = e.limit;
  else m.peerLimit = e.limit;
  if (announcer === 'client') m.clientAnnounced = true;
  else m.serverAnnounced = true;
  m.admissions += 1;
  return { admitted: true, reason: null };
}
function modelRecord(m, e) {
  const deny = (reason) => { m.denials += 1; return { admitted: false, reason }; };
  if (!['inbound', 'outbound'].includes(e.direction)) {
    return deny('unknown-record-direction');
  }
  if (e.recordLength < 0) return deny('negative-record-length');
  const cap = e.direction === 'inbound'
    ? (m.localLimit === null ? 16385 : m.localLimit)
    : (m.peerLimit === null ? 16385 : m.peerLimit);
  if (e.recordLength > cap) {
    return deny(e.direction === 'inbound'
      ? 'inbound-record-too-large'
      : 'outbound-record-too-large');
  }
  if (e.protectedRecord) m.protectedSeen = true;
  if (e.direction === 'inbound') {
    m.inboundRecords += 1;
    m.maxInboundLength = Math.max(m.maxInboundLength, e.recordLength);
  } else {
    m.outboundRecords += 1;
    m.maxOutboundLength = Math.max(m.maxOutboundLength, e.recordLength);
  }
  m.admissions += 1;
  return { admitted: true, reason: null };
}

test('seeded randomized model vs independent model (both roles)', () => {
  // mulberry32
  let seed = 0x89_2026_1218 % 0xffffffff;
  const rnd = () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const limits = [0, 1, 63, 64, 65, 128, 512, 1024, 4096, 16384, 16385, 16386, 65535];
  const lengths = [-1, 0, 1, 63, 64, 65, 128, 512, 1024, 4096, 16385, 16386, 20000];

  let admissions = 0;
  const reasons = new Set();
  for (const role of ['client', 'server']) {
    let g = on({ role });
    let m = modelInit(role);
    for (let i = 0; i < 15000; i += 1) {
      const r = rnd();
      if (r < 0.02) {
        g.reset();
        m = modelInit(role);
        continue;
      }
      let got;
      let want;
      if (r < 0.45) {
        const e = {
          direction: pick(['local', 'peer', 'local', 'peer', 'us']),
          message: pick([
            'client-hello', 'encrypted-extensions',
            'client-hello', 'encrypted-extensions', 'server-hello',
          ]),
          limit: pick(limits),
        };
        got = g.noteAnnouncement(e);
        want = modelAnnounce(m, e);
      } else {
        const e = {
          direction: pick(['inbound', 'outbound', 'inbound', 'outbound', 'sideways']),
          recordLength: pick(lengths),
          protectedRecord: rnd() < 0.8,
        };
        got = g.noteRecord(e);
        want = modelRecord(m, e);
      }
      assert.deepEqual(got, want, `${role} step ${i}`);
      if (got.admitted) admissions += 1;
      else reasons.add(got.reason);
    }
    const s = g.snapshot();
    assert.equal(s.admissions, m.admissions);
    assert.equal(s.denials, m.denials);
    assert.equal(s.inboundRecords, m.inboundRecords);
    assert.equal(s.outboundRecords, m.outboundRecords);
    assert.equal(s.maxInboundLength, m.maxInboundLength);
    assert.equal(s.maxOutboundLength, m.maxOutboundLength);
    assert.equal(s.localAnnounced, m.localLimit !== null);
    assert.equal(s.peerAnnounced, m.peerLimit !== null);
    g = null;
  }
  assert.ok(admissions > 500, `admissions=${admissions}`);
  assert.ok(reasons.size >= 12, `reasons=${[...reasons].join(',')}`);
});
