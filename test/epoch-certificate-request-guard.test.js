import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochCertificateRequestGuard } from '../src/epoch-certificate-request-guard.js';

const SA = ['signature_algorithms'];
const req = (over = {}) => ({
  phase: 'handshake', context: '', extensions: [...SA],
  authorityCount: 0, oidFilterCount: 0, ...over,
});
const post = (context, over = {}) => req({
  phase: 'post-handshake', context, ...over,
});
const resp = (over = {}) => ({
  context: '', certificatePresent: true,
  certificateVerifyPresent: true, authorityMatched: false, ...over,
});
const on = (over = {}) => new EpochCertificateRequestGuard(
  { enabled: true, ...over });

test('disabled by default admits everything, records nothing', () => {
  const g = new EpochCertificateRequestGuard();
  assert.equal(g.snapshot().enabled, false);
  assert.deepEqual(g.noteRequest(req({ phase: 'bogus' })),
    { admitted: true, disabled: true });
  assert.equal(g.noteResponse(resp()).admitted, true);
  assert.equal(g.noteHandshakeComplete().admitted, true);
  assert.equal(g.snapshot().counters.requests, 0);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => on({ nope: 1 }), TypeError);
  assert.throws(() => on({ enabled: 'yes' }), TypeError);
  assert.throws(() => on({ requireCertificate: 1 }), TypeError);
  assert.throws(() => on({ maxRequests: 0 }), TypeError);
  assert.throws(() => on({ maxContextBytes: 256 }), TypeError);
  assert.throws(() => on({ maxRequests: 2, maxOutstanding: 3 }), TypeError);
});

test('happy path: handshake request, matched cert, post-handshake', () => {
  const g = on();
  assert.equal(g.noteRequest(req({
    extensions: [...SA, 'certificate_authorities', 'oid_filters'],
    authorityCount: 2, oidFilterCount: 1,
  })).admitted, true);
  assert.equal(g.noteHandshakeComplete().reason,
    'handshake-request-pending');
  assert.equal(g.noteResponse(resp({ authorityMatched: true })).admitted,
    true);
  assert.equal(g.noteHandshakeComplete().admitted, true);
  assert.equal(g.noteRequest(post('A1b2')).admitted, true);
  assert.equal(g.noteResponse(resp({ context: 'a1B2' })).admitted, true);
  const s = g.snapshot();
  assert.equal(s.counters.requests, 2);
  assert.equal(s.counters.certificates, 2);
  assert.equal(JSON.stringify(s).includes('a1b2'), false);
});

test('empty certificate admitted unless required', () => {
  const g = on();
  g.noteRequest(req());
  assert.equal(g.noteResponse(resp({
    certificatePresent: false, certificateVerifyPresent: false,
  })).admitted, true);
  assert.equal(g.snapshot().counters.emptyResponses, 1);
  const strict = on({ requireCertificate: true });
  strict.noteRequest(req());
  assert.equal(strict.noteResponse(resp({
    certificatePresent: false, certificateVerifyPresent: false,
  })).reason, 'certificate-required');
  // Denial unmutated: a real certificate still answers.
  assert.equal(strict.noteResponse(resp()).admitted, true);
});

test('request phase/context discipline, unmutated', () => {
  const g = on({ allowPostHandshake: false });
  assert.equal(g.noteRequest(req({ phase: 'early' })).reason,
    'unknown-phase');
  assert.equal(g.noteRequest(post('aa')).reason,
    'post-handshake-before-complete');
  assert.equal(g.noteRequest(req({ context: 'aa' })).reason,
    'handshake-context-not-empty');
  assert.equal(g.noteRequest(req()).admitted, true);
  assert.equal(g.noteRequest(req()).reason, 'duplicate-handshake-request');
  g.noteResponse(resp());
  g.noteHandshakeComplete();
  assert.equal(g.noteRequest(req()).reason,
    'handshake-request-after-complete');
  assert.equal(g.noteRequest(post('aa')).reason,
    'post-handshake-not-allowed');
  assert.equal(g.snapshot().counters.requests, 1);
});

test('post-handshake context discipline', () => {
  const g = on({ maxContextBytes: 2 });
  g.noteHandshakeComplete();
  assert.equal(g.noteRequest(post('')).reason,
    'post-handshake-context-empty');
  assert.equal(g.noteRequest(post('abc')).reason, 'invalid-context');
  assert.equal(g.noteRequest(post('zz')).reason, 'invalid-context');
  assert.equal(g.noteRequest(post('aabbcc')).reason, 'context-too-long');
  assert.equal(g.noteRequest(post('AA')).admitted, true);
  g.noteResponse(resp({ context: 'aa' }));
  assert.equal(g.noteRequest(post('aa')).reason, 'duplicate-context');
});

test('extension and count discipline', () => {
  const g = on({ maxAuthorities: 2, maxOidFilters: 1 });
  const cases = [
    [req({ extensions: [] }), 'signature-algorithms-required'],
    [req({ extensions: [...SA, ...SA] }), 'duplicate-extension'],
    [req({ extensions: [...SA, 'server_name'] }), 'unknown-extension'],
    [req({ extensions: [...SA, 'certificate_authorities'] }),
      'authorities-empty'],
    [req({
      extensions: [...SA, 'certificate_authorities'], authorityCount: 3,
    }), 'too-many-authorities'],
    [req({ authorityCount: 1 }), 'authorities-without-extension'],
    [req({ extensions: [...SA, 'oid_filters'] }), 'oid-filters-empty'],
    [req({ extensions: [...SA, 'oid_filters'], oidFilterCount: 2 }),
      'too-many-oid-filters'],
    [req({ oidFilterCount: 1 }), 'oid-filters-without-extension'],
  ];
  for (const [input, reason] of cases) {
    assert.equal(g.noteRequest(input).reason, reason, reason);
  }
  assert.equal(g.snapshot().counters.requests, 0);
  assert.equal(g.noteRequest(req({
    extensions: [...SA, 'signature_algorithms_cert'],
  })).admitted, true);
});

test('request/outstanding limits', () => {
  const g = on({ maxRequests: 2, maxOutstanding: 1 });
  g.noteHandshakeComplete();
  assert.equal(g.noteRequest(post('01')).admitted, true);
  assert.equal(g.noteRequest(post('02')).reason, 'too-many-outstanding');
  g.noteResponse(resp({ context: '01' }));
  assert.equal(g.noteRequest(post('02')).admitted, true);
  g.noteResponse(resp({ context: '02' }));
  assert.equal(g.noteRequest(post('03')).reason, 'request-limit');
});

test('response binding discipline', () => {
  const g = on({ maxOutstanding: 2 });
  assert.equal(g.noteResponse(resp()).reason, 'unsolicited-response');
  g.noteHandshakeComplete();
  g.noteRequest(post('01', {
    extensions: [...SA, 'certificate_authorities'], authorityCount: 1,
  }));
  g.noteRequest(post('02'));
  assert.equal(g.noteResponse(resp({ context: '02' })).reason,
    'response-out-of-order');
  assert.equal(g.noteResponse(resp({ context: 'ff' })).reason,
    'unknown-context');
  assert.equal(g.noteResponse(resp({
    context: '01', certificateVerifyPresent: false,
    authorityMatched: true,
  })).reason, 'certificate-without-verify');
  assert.equal(g.noteResponse(resp({
    context: '01', certificatePresent: false,
  })).reason, 'verify-without-certificate');
  assert.equal(g.noteResponse(resp({ context: '01' })).reason,
    'authority-mismatch');
  assert.equal(g.noteResponse(resp({
    context: '01', authorityMatched: true,
  })).admitted, true);
  assert.equal(g.noteResponse(resp({
    context: '02', authorityMatched: true,
  })).reason, 'spurious-authority-match');
  assert.equal(g.noteResponse(resp({ context: '02' })).admitted, true);
  assert.equal(g.noteHandshakeComplete().reason,
    'duplicate-handshake-complete');
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = on();
  assert.throws(() => g.noteRequest({ phase: 'handshake' }), TypeError);
  assert.throws(() => g.noteRequest(req({ authorityCount: -1 })),
    TypeError);
  assert.throws(() => g.noteResponse(resp({ extra: 1 })), TypeError);
  assert.throws(() => g.noteHandshakeComplete({ x: 1 }), TypeError);
  assert.equal(g.snapshot().counters.denials, 0);
  g.noteRequest(req());
  g.reset();
  const s = g.snapshot();
  assert.equal(s.counters.requests, 0);
  assert.equal(s.handshakeRequested, false);
  assert.equal(g.noteRequest(req()).admitted, true);
});

// Independent plain-object model of the documented semantics.
function makeModel(cfg) {
  return {
    cfg, complete: false, hsReq: false, seen: new Set(), out: [],
    c: {
      requests: 0, handshakeRequests: 0, postHandshakeRequests: 0,
      responses: 0, certificates: 0, emptyResponses: 0,
      handshakeCompletions: 0, denials: 0,
    },
  };
}
function modelRequest(m, i) {
  const deny = (r) => { m.c.denials += 1; return r; };
  const ctx = i.context.toLowerCase();
  if (i.phase !== 'handshake' && i.phase !== 'post-handshake') {
    return deny('unknown-phase');
  }
  if (i.phase === 'handshake') {
    if (m.complete) return deny('handshake-request-after-complete');
    if (m.hsReq) return deny('duplicate-handshake-request');
    if (ctx !== '') return deny('handshake-context-not-empty');
  } else {
    if (!m.complete) return deny('post-handshake-before-complete');
    if (!m.cfg.allowPostHandshake) return deny('post-handshake-not-allowed');
    if (ctx === '') return deny('post-handshake-context-empty');
    if (ctx.length % 2 || !/^[0-9a-f]+$/.test(ctx)) {
      return deny('invalid-context');
    }
    if (ctx.length / 2 > m.cfg.maxContextBytes) {
      return deny('context-too-long');
    }
    if (m.seen.has(ctx)) return deny('duplicate-context');
  }
  if (m.c.requests >= m.cfg.maxRequests) return deny('request-limit');
  if (m.out.length >= m.cfg.maxOutstanding) {
    return deny('too-many-outstanding');
  }
  const exts = i.extensions;
  if (new Set(exts).size !== exts.length) return deny('duplicate-extension');
  const allowed = ['signature_algorithms', 'signature_algorithms_cert',
    'certificate_authorities', 'oid_filters'];
  if (exts.some((e) => !allowed.includes(e))) {
    return deny('unknown-extension');
  }
  if (!exts.includes('signature_algorithms')) {
    return deny('signature-algorithms-required');
  }
  const ha = exts.includes('certificate_authorities');
  if (ha && i.authorityCount === 0) return deny('authorities-empty');
  if (ha && i.authorityCount > m.cfg.maxAuthorities) {
    return deny('too-many-authorities');
  }
  if (!ha && i.authorityCount > 0) {
    return deny('authorities-without-extension');
  }
  const ho = exts.includes('oid_filters');
  if (ho && i.oidFilterCount === 0) return deny('oid-filters-empty');
  if (ho && i.oidFilterCount > m.cfg.maxOidFilters) {
    return deny('too-many-oid-filters');
  }
  if (!ho && i.oidFilterCount > 0) {
    return deny('oid-filters-without-extension');
  }
  if (i.phase === 'handshake') {
    m.hsReq = true; m.c.handshakeRequests += 1;
  } else {
    m.seen.add(ctx); m.c.postHandshakeRequests += 1;
  }
  m.out.push({ phase: i.phase, context: ctx, authorityCount: i.authorityCount });
  m.c.requests += 1;
  return null;
}
function modelResponse(m, i) {
  const deny = (r) => { m.c.denials += 1; return r; };
  if (m.out.length === 0) return deny('unsolicited-response');
  const ctx = i.context.toLowerCase();
  const head = m.out[0];
  if (ctx !== head.context) {
    return deny(m.out.some((o) => o.context === ctx)
      ? 'response-out-of-order' : 'unknown-context');
  }
  if (i.certificatePresent && !i.certificateVerifyPresent) {
    return deny('certificate-without-verify');
  }
  if (!i.certificatePresent && i.certificateVerifyPresent) {
    return deny('verify-without-certificate');
  }
  if (!i.certificatePresent && m.cfg.requireCertificate) {
    return deny('certificate-required');
  }
  if (i.certificatePresent && head.authorityCount > 0 &&
      !i.authorityMatched) return deny('authority-mismatch');
  if (i.authorityMatched &&
      (!i.certificatePresent || head.authorityCount === 0)) {
    return deny('spurious-authority-match');
  }
  m.out.shift();
  m.c.responses += 1;
  if (i.certificatePresent) m.c.certificates += 1;
  else m.c.emptyResponses += 1;
  return null;
}
function modelComplete(m) {
  if (m.complete) { m.c.denials += 1; return 'duplicate-handshake-complete'; }
  if (m.out.some((o) => o.phase === 'handshake')) {
    m.c.denials += 1; return 'handshake-request-pending';
  }
  m.complete = true;
  m.c.handshakeCompletions += 1;
  return null;
}

test('seeded randomized model, two configs', () => {
  let seed = 0x82ce27;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const contexts = ['', '01', '02', '03', 'AA', 'zz', 'abc', 'aabbccdd'];
  const extSets = [
    [...SA], [], [...SA, ...SA], [...SA, 'server_name'],
    [...SA, 'certificate_authorities'], [...SA, 'oid_filters'],
    [...SA, 'signature_algorithms_cert'],
    [...SA, 'certificate_authorities', 'oid_filters'],
  ];
  let admitted = 0;
  const reasons = new Set();
  for (const over of [
    {},
    {
      requireCertificate: true, allowPostHandshake: false,
      maxRequests: 3, maxOutstanding: 1, maxContextBytes: 2,
      maxAuthorities: 1, maxOidFilters: 1,
    },
  ]) {
    const cfg = {
      requireCertificate: false, allowPostHandshake: true,
      maxRequests: 8, maxOutstanding: 2, maxContextBytes: 255,
      maxAuthorities: 32, maxOidFilters: 16, ...over,
    };
    let g = on(over);
    let m = makeModel(cfg);
    for (let step = 0; step < 15000; step += 1) {
      const roll = rnd();
      let got; let want;
      if (roll < 0.02) {
        g.reset(); m = makeModel(cfg); continue;
      } else if (roll < 0.45) {
        // Plausible-phase bias, plus noise.
        const phase = rnd() < 0.8
          ? (m.complete ? 'post-handshake' : 'handshake')
          : pick(['handshake', 'post-handshake', 'early']);
        const input = {
          phase,
          context: phase === 'handshake' && rnd() < 0.8
            ? '' : pick(contexts),
          extensions: pick(extSets),
          authorityCount: pick([0, 0, 1, 2, 40]),
          oidFilterCount: pick([0, 0, 1, 20]),
        };
        got = g.noteRequest(input); want = modelRequest(m, input);
      } else if (roll < 0.85) {
        const head = m.out[0];
        const input = {
          context: head && rnd() < 0.7 ? head.context : pick(contexts),
          certificatePresent: rnd() < 0.75,
          certificateVerifyPresent: rnd() < 0.75,
          authorityMatched: rnd() < 0.5,
        };
        got = g.noteResponse(input); want = modelResponse(m, input);
      } else {
        got = g.noteHandshakeComplete(); want = modelComplete(m);
      }
      assert.equal(got.admitted, want === null,
        `step ${step}: ${JSON.stringify(got)} vs ${want}`);
      if (want !== null) {
        assert.equal(got.reason, want);
        reasons.add(want);
      } else admitted += 1;
    }
    const s = g.snapshot();
    assert.deepEqual(s.counters, m.c);
    assert.equal(s.handshakeComplete, m.complete);
    assert.equal(s.outstanding, m.out.length);
  }
  assert.ok(admitted > 1000, `admissions ${admitted}`);
  assert.ok(reasons.size >= 15, `reasons ${[...reasons].join(',')}`);
});
