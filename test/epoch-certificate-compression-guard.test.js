
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochCertificateCompressionGuard,
} from '../src/epoch-certificate-compression-guard.js';

const on = (over = {}) =>
  new EpochCertificateCompressionGuard({ enabled: true, ...over });
const offer = (over = {}) => ({
  direction: 'local',
  message: 'client-hello',
  algorithms: ['brotli', 'zstd'],
  ...over,
});
const cert = (over = {}) => ({
  direction: 'inbound',
  compressed: true,
  algorithm: 'brotli',
  compressedLength: 400,
  uncompressedLength: 1200,
  ...over,
});
const plain = (over = {}) =>
  cert({
    compressed: false,
    algorithm: null,
    compressedLength: 1200,
    uncompressedLength: 1200,
    ...over,
  });

test('disabled by default admits everything, records nothing', () => {
  const g = new EpochCertificateCompressionGuard();
  assert.deepEqual(g.noteOffer({ nonsense: 1 }), {
    admitted: true,
    reason: null,
  });
  assert.deepEqual(g.noteCertificate(cert({ compressedLength: 999999 })), {
    admitted: true,
    reason: null,
  });
  assert.equal(g.snapshot().admissions, 0);
  assert.equal(g.snapshot().enabled, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochCertificateCompressionGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochCertificateCompressionGuard({ role: 'peer' }));
  assert.throws(() => new EpochCertificateCompressionGuard({ bogus: true }));
  assert.throws(() => new EpochCertificateCompressionGuard(null));
  assert.throws(
    () => new EpochCertificateCompressionGuard({ maxUncompressedBytes: 0 }),
  );
  assert.throws(
    () =>
      new EpochCertificateCompressionGuard({ maxUncompressedBytes: 16777216 }),
  );
  assert.throws(
    () => new EpochCertificateCompressionGuard({ maxExpansionRatio: 0 }),
  );
  assert.throws(
    () => new EpochCertificateCompressionGuard({ maxExpansionRatio: 1.5 }),
  );
});

test('happy path client role: both directions compress', () => {
  const g = on();
  // Client offers in ClientHello; server offers in CertificateRequest.
  assert.equal(g.noteOffer(offer()).admitted, true);
  assert.equal(
    g.noteOffer(
      offer({
        direction: 'peer',
        message: 'certificate-request',
        algorithms: ['zlib'],
      }),
    ).admitted,
    true,
  );
  // Server certificate inbound, compressed with an offered algorithm.
  assert.equal(g.noteCertificate(cert()).admitted, true);
  // Client certificate outbound, compressed per the peer offer.
  assert.equal(
    g.noteCertificate(
      cert({ direction: 'outbound', algorithm: 'zlib' }),
    ).admitted,
    true,
  );
  const s = g.snapshot();
  assert.equal(s.offers, 2);
  assert.equal(s.compressedCertificates, 2);
  assert.equal(s.plainCertificates, 0);
  assert.equal(s.clientCertificateSeen, true);
  assert.equal(s.serverCertificateSeen, true);
});

test('happy path server role: plain certificates need no offer', () => {
  const g = on({ role: 'server' });
  assert.equal(g.noteCertificate(plain({ direction: 'outbound' })).admitted, true);
  assert.equal(g.noteCertificate(plain()).admitted, true);
  assert.equal(g.snapshot().plainCertificates, 2);
});

test('denial table: every reason, unmutated', () => {
  const cases = [
    // [setup, act, reason]
    [() => {}, (g) => g.noteOffer(offer({ direction: 'sideways' })), 'unknown-direction'],
    [() => {}, (g) => g.noteOffer(offer({ message: 'server-hello' })), 'unknown-message'],
    [() => {}, (g) => g.noteOffer(offer({ message: 'certificate-request' })), 'offer-message-mismatch'],
    [(g) => g.noteOffer(offer()), (g) => g.noteOffer(offer()), 'duplicate-local-offer'],
    [
      (g) =>
        g.noteOffer(
          offer({ direction: 'peer', message: 'certificate-request', algorithms: ['zlib'] }),
        ),
      (g) =>
        g.noteOffer(
          offer({ direction: 'peer', message: 'certificate-request', algorithms: ['zlib'] }),
        ),
      'duplicate-peer-offer',
    ],
    [
      (g) => g.noteCertificate(plain()),
      (g) => g.noteOffer(offer()),
      'offer-too-late',
    ],
    [() => {}, (g) => g.noteOffer(offer({ algorithms: [] })), 'empty-algorithm-list'],
    [
      () => {},
      (g) => g.noteOffer(offer({ algorithms: ['zstd', 'zstd'] })),
      'duplicate-algorithm',
    ],
    [
      () => {},
      (g) => g.noteOffer(offer({ algorithms: ['lz4'] })),
      'unknown-algorithm',
    ],
    [
      () => {},
      (g) => g.noteCertificate(cert({ direction: 'sideways' })),
      'unknown-certificate-direction',
    ],
    [
      (g) => g.noteCertificate(plain()),
      (g) => g.noteCertificate(plain()),
      'duplicate-certificate',
    ],
    [
      () => {},
      (g) => g.noteCertificate(plain({ compressedLength: 0, uncompressedLength: 0 })),
      'non-positive-length',
    ],
    [
      () => {},
      (g) =>
        g.noteCertificate(
          plain({ compressedLength: 2000000, uncompressedLength: 2000000 }),
        ),
      'uncompressed-too-large',
    ],
    [
      () => {},
      (g) => g.noteCertificate(plain({ algorithm: 'zstd' })),
      'algorithm-on-plain-certificate',
    ],
    [
      () => {},
      (g) => g.noteCertificate(plain({ compressedLength: 1100 })),
      'plain-length-mismatch',
    ],
    [
      (g) => g.noteOffer(offer()),
      (g) => g.noteCertificate(cert({ algorithm: null })),
      'missing-algorithm',
    ],
    [
      (g) => g.noteOffer(offer()),
      (g) => g.noteCertificate(cert({ algorithm: 'lz4' })),
      'unknown-algorithm',
    ],
    [() => {}, (g) => g.noteCertificate(cert()), 'compressed-without-offer'],
    [
      (g) => g.noteOffer(offer({ algorithms: ['zstd'] })),
      (g) => g.noteCertificate(cert({ algorithm: 'brotli' })),
      'algorithm-not-offered',
    ],
    [
      (g) => g.noteOffer(offer()),
      (g) => g.noteCertificate(cert({ compressedLength: 1200 })),
      'compressed-not-smaller',
    ],
    [
      (g) => g.noteOffer(offer()),
      (g) =>
        g.noteCertificate(
          cert({ compressedLength: 10, uncompressedLength: 5000 }),
        ),
      'expansion-ratio-exceeded',
    ],
  ];
  const seen = new Set();
  for (const [setup, act, reason] of cases) {
    const g = on();
    setup(g);
    const before = g.snapshot();
    const verdict = act(g);
    assert.deepEqual(verdict, { admitted: false, reason }, reason);
    const after = g.snapshot();
    assert.equal(after.denials, before.denials + 1, reason);
    assert.equal(after.admissions, before.admissions, reason);
    for (const k of Object.keys(before)) {
      if (k !== 'denials') assert.equal(after[k], before[k], `${reason}:${k}`);
    }
    seen.add(reason);
  }
  assert.equal(seen.size, 20);
});

test('denied offer does not pin; boundaries admitted', () => {
  const g = on({ maxUncompressedBytes: 1200, maxExpansionRatio: 3 });
  assert.equal(g.noteOffer(offer({ algorithms: ['lz4'] })).admitted, false);
  assert.equal(g.noteOffer(offer()).admitted, true);
  // Ratio exactly at the bound and size exactly at the cap.
  assert.equal(g.noteCertificate(cert()).admitted, true);
});

test('server offer after server certificate is not too late', () => {
  const g = on();
  assert.equal(g.noteCertificate(plain()).admitted, true);
  assert.equal(
    g.noteOffer(
      offer({ direction: 'peer', message: 'certificate-request', algorithms: ['zlib'] }),
    ).admitted,
    true,
  );
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.noteOffer(offer());
  const before = g.snapshot();
  assert.throws(() => g.noteOffer(offer({ extra: 1 })));
  assert.throws(() => g.noteOffer(offer({ algorithms: 'zstd' })));
  assert.throws(() => g.noteOffer(offer({ algorithms: [3] })));
  assert.throws(() => g.noteCertificate(cert({ compressedLength: 1.5 })));
  assert.throws(() => g.noteCertificate(cert({ algorithm: 2 })));
  assert.throws(() => g.noteCertificate(null));
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores initial state; snapshot hides values', () => {
  const g = on();
  g.noteOffer(offer());
  g.noteCertificate(cert());
  const s = g.snapshot();
  assert.ok(!JSON.stringify(s).includes('brotli'));
  assert.ok(!JSON.stringify(s).includes('1200'));
  g.reset();
  assert.deepEqual(g.snapshot(), on().snapshot());
  assert.equal(g.noteOffer(offer()).admitted, true);
});

// Independent plain-object model for the randomized check.
function makeModel(role, maxBytes, maxRatio) {
  return {
    role,
    maxBytes,
    maxRatio,
    admissions: 0,
    denials: 0,
    localOffer: null,
    peerOffer: null,
    clientOffered: false,
    serverOffered: false,
    clientCert: false,
    serverCert: false,
    offers: 0,
    plain: 0,
    compressed: 0,
  };
}
const KNOWN = new Set(['zlib', 'brotli', 'zstd']);
function modelOffer(m, e) {
  const deny = (r) => { m.denials += 1; return { admitted: false, reason: r }; };
  if (!['local', 'peer'].includes(e.direction)) return deny('unknown-direction');
  if (!['client-hello', 'certificate-request'].includes(e.message)) return deny('unknown-message');
  const offerer = e.direction === 'local' ? m.role : m.role === 'client' ? 'server' : 'client';
  if (e.message !== (offerer === 'client' ? 'client-hello' : 'certificate-request')) {
    return deny('offer-message-mismatch');
  }
  if (e.direction === 'local' && m.localOffer) return deny('duplicate-local-offer');
  if (e.direction === 'peer' && m.peerOffer) return deny('duplicate-peer-offer');
  if (offerer === 'client' ? m.serverCert : m.clientCert) return deny('offer-too-late');
  if (e.algorithms.length === 0) return deny('empty-algorithm-list');
  if (new Set(e.algorithms).size !== e.algorithms.length) return deny('duplicate-algorithm');
  if (e.algorithms.some((a) => !KNOWN.has(a))) return deny('unknown-algorithm');
  if (e.direction === 'local') m.localOffer = new Set(e.algorithms);
  else m.peerOffer = new Set(e.algorithms);
  if (offerer === 'client') m.clientOffered = true; else m.serverOffered = true;
  m.offers += 1;
  m.admissions += 1;
  return { admitted: true, reason: null };
}
function modelCert(m, e) {
  const deny = (r) => { m.denials += 1; return { admitted: false, reason: r }; };
  if (!['inbound', 'outbound'].includes(e.direction)) return deny('unknown-certificate-direction');
  const sender = e.direction === 'outbound' ? m.role : m.role === 'client' ? 'server' : 'client';
  if (sender === 'client' ? m.clientCert : m.serverCert) return deny('duplicate-certificate');
  if (e.compressedLength < 1 || e.uncompressedLength < 1) return deny('non-positive-length');
  if (e.uncompressedLength > m.maxBytes) return deny('uncompressed-too-large');
  if (!e.compressed) {
    if (e.algorithm !== null) return deny('algorithm-on-plain-certificate');
    if (e.compressedLength !== e.uncompressedLength) return deny('plain-length-mismatch');
  } else {
    if (e.algorithm === null) return deny('missing-algorithm');
    if (!KNOWN.has(e.algorithm)) return deny('unknown-algorithm');
    const recv = e.direction === 'inbound' ? m.localOffer : m.peerOffer;
    if (!recv) return deny('compressed-without-offer');
    if (!recv.has(e.algorithm)) return deny('algorithm-not-offered');
    if (e.compressedLength >= e.uncompressedLength) return deny('compressed-not-smaller');
    if (e.uncompressedLength > e.compressedLength * m.maxRatio) return deny('expansion-ratio-exceeded');
  }
  if (sender === 'client') m.clientCert = true; else m.serverCert = true;
  if (e.compressed) m.compressed += 1; else m.plain += 1;
  m.admissions += 1;
  return { admitted: true, reason: null };
}

test('seeded randomized model, both roles', () => {
  let seed = 0x90ce27;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  let admissions = 0;
  const reasons = new Set();
  for (const role of ['client', 'server']) {
    let g = on({ role, maxUncompressedBytes: 4096, maxExpansionRatio: 10 });
    let m = makeModel(role, 4096, 10);
    for (let i = 0; i < 15000; i += 1) {
      if (rnd() < 0.02) {
        g.reset();
        m = makeModel(role, 4096, 10);
        continue;
      }
      let got;
      let want;
      if (rnd() < 0.45) {
        const e = {
          direction: pick(['local', 'peer', 'local', 'peer', 'sideways']),
          message: pick(['client-hello', 'certificate-request', 'client-hello', 'certificate-request', 'server-hello']),
          algorithms: pick([
            ['brotli'], ['zstd', 'zlib'], ['zlib'], [], ['zstd', 'zstd'], ['lz4'],
          ]),
        };
        got = g.noteOffer(e);
        want = modelOffer(m, e);
      } else {
        const compressed = rnd() < 0.6;
        const uncompressedLength = pick([0, 100, 1200, 4096, 5000, 20000]);
        const e = {
          direction: pick(['inbound', 'outbound', 'inbound', 'outbound', 'sideways']),
          compressed,
          algorithm: compressed
            ? pick(['brotli', 'zstd', 'zlib', null, 'lz4'])
            : pick([null, null, 'zstd']),
          compressedLength: compressed
            ? pick([0, 10, 400, 1200, 5000])
            : pick([uncompressedLength, uncompressedLength, 999]),
          uncompressedLength,
        };
        got = g.noteCertificate(e);
        want = modelCert(m, e);
      }
      assert.deepEqual(got, want, `role=${role} step=${i}`);
      if (got.admitted) admissions += 1;
      else reasons.add(got.reason);
    }
    const s = g.snapshot();
    assert.equal(s.admissions, m.admissions);
    assert.equal(s.denials, m.denials);
    assert.equal(s.offers, m.offers);
    assert.equal(s.plainCertificates, m.plain);
    assert.equal(s.compressedCertificates, m.compressed);
    assert.equal(s.clientCertificateSeen, m.clientCert);
    assert.equal(s.serverCertificateSeen, m.serverCert);
  }
  assert.ok(admissions > 500, `admissions=${admissions}`);
  assert.ok(reasons.size >= 15, `reasons=${[...reasons].join(',')}`);
});
