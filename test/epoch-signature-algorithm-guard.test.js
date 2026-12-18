
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochSignatureAlgorithmGuard,
} from '../src/epoch-signature-algorithm-guard.js';

const ECDSA256 = 0x0403;
const ECDSA384 = 0x0503;
const PSS256 = 0x0804;
const ED25519 = 0x0807;
const PKCS1_256 = 0x0401;
const PKCS1_512 = 0x0601;
const SHA1_RSA = 0x0201;
const MD5_ECDSA = 0x0103;
const GREASE_A = 0x0a0a;
const GREASE_B = 0x1a1a;
const UNKNOWN = 0x9999;

const on = (opts = {}) => new EpochSignatureAlgorithmGuard({ enabled: true, ...opts });
const offered = (opts, schemes = [ECDSA256, PSS256, ED25519], certSchemes = null) => {
  const g = on(opts);
  assert.equal(g.noteOffer({ schemes, certSchemes }).admitted, true);
  return g;
};

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochSignatureAlgorithmGuard();
  assert.equal(g.noteOffer({ schemes: [], certSchemes: [] }).admitted, true);
  assert.equal(g.noteCertificate({ scheme: SHA1_RSA }).admitted, true);
  assert.equal(g.noteCertificateVerify({ scheme: PKCS1_256 }).admitted, true);
  assert.equal(g.noteNoCertificate().admitted, true);
  assert.throws(() => g.reset());
  assert.deepEqual(g.snapshot(), {
    enabled: false, maxOffered: 16, offered: false, offeredCount: 0,
    certOfferedCount: 0, certSchemesExplicit: false, certificate: false,
    certificateVerify: false, noCertificate: false, complete: false,
    counters: {
      offers: 0, certificates: 0, certificateVerifies: 0,
      noCertificates: 0, denials: 0,
    },
  });
});

test('constructor validation', () => {
  assert.throws(() => new EpochSignatureAlgorithmGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochSignatureAlgorithmGuard({ maxOffered: 0 }), TypeError);
  assert.throws(() => new EpochSignatureAlgorithmGuard({ maxOffered: 65 }), TypeError);
  assert.throws(() => new EpochSignatureAlgorithmGuard({ maxOffered: 2.5 }), TypeError);
  assert.throws(() => new EpochSignatureAlgorithmGuard({ bogus: true }), TypeError);
  assert.throws(() => new EpochSignatureAlgorithmGuard(null), TypeError);
  assert.equal(on({ maxOffered: 1 }).snapshot().maxOffered, 1);
  assert.equal(on({ maxOffered: 64 }).snapshot().maxOffered, 64);
});

test('happy path: server preference admitted with rank, implicit cert list', () => {
  const g = on();
  assert.deepEqual(
    g.noteOffer({ schemes: [GREASE_A, ECDSA256, PSS256, ED25519], certSchemes: null }),
    { admitted: true, offeredCount: 3, certOfferedCount: 3 });
  assert.deepEqual(g.noteCertificate({ scheme: ED25519 }),
    { admitted: true, preferenceRank: 2 });
  assert.deepEqual(g.noteCertificateVerify({ scheme: PSS256 }),
    { admitted: true, preferenceRank: 1 });
  assert.deepEqual(g.snapshot(), {
    enabled: true, maxOffered: 16, offered: true, offeredCount: 3,
    certOfferedCount: 3, certSchemesExplicit: false, certificate: true,
    certificateVerify: true, noCertificate: false, complete: true,
    counters: {
      offers: 1, certificates: 1, certificateVerifies: 1,
      noCertificates: 0, denials: 0,
    },
  });
});

test('explicit cert list: pkcs1 legal in certificate, forbidden in verify', () => {
  const g = offered({}, [ECDSA256, PSS256], [PKCS1_256, ECDSA384]);
  assert.deepEqual(g.noteCertificate({ scheme: PKCS1_256 }),
    { admitted: true, preferenceRank: 0 });
  assert.equal(g.noteCertificateVerify({ scheme: PKCS1_256 }).reason,
    'pkcs1-not-allowed-for-certificate-verify');
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA384 }).reason,
    'scheme-not-offered'); // cert-only offer does not authorize verify
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA256 }).admitted, true);
  assert.equal(g.snapshot().certSchemesExplicit, true);
});

test('offer denials are ordered and unmutated; boundary offer admitted', () => {
  const g = on({ maxOffered: 2 });
  const before = g.snapshot();
  assert.equal(g.noteOffer({ schemes: [], certSchemes: null }).reason, 'offer-empty');
  assert.equal(g.noteOffer({ schemes: [ECDSA256, PSS256, ED25519], certSchemes: null })
    .reason, 'offer-too-large');
  assert.equal(g.noteOffer({ schemes: [ECDSA256, ECDSA256], certSchemes: null }).reason,
    'duplicate-offer');
  assert.equal(g.noteOffer({ schemes: [GREASE_A, GREASE_A], certSchemes: null }).reason,
    'offer-no-selectable'); // repeated GREASE is not a duplicate
  assert.equal(g.noteOffer({ schemes: [ECDSA256], certSchemes: [] }).reason,
    'cert-offer-empty');
  assert.equal(g.noteOffer({ schemes: [ECDSA256], certSchemes: [ECDSA256, PSS256, ED25519] })
    .reason, 'cert-offer-too-large');
  assert.equal(g.noteOffer({ schemes: [ECDSA256], certSchemes: [PSS256, PSS256] }).reason,
    'duplicate-cert-offer');
  assert.equal(g.noteOffer({ schemes: [ECDSA256], certSchemes: [GREASE_B] }).reason,
    'cert-offer-no-selectable');
  const after = g.snapshot();
  assert.equal(after.offered, false);
  assert.equal(after.counters.offers, before.counters.offers);
  assert.equal(after.counters.denials, 8);
  assert.equal(g.noteOffer({ schemes: [ECDSA256, PSS256], certSchemes: null }).admitted,
    true);
  assert.equal(g.noteOffer({ schemes: [ECDSA256], certSchemes: null }).reason,
    'already-offered');
});

test('local weak/pkcs1 offer throws as caller bug, unmutated', () => {
  const g = on();
  assert.throws(() => g.noteOffer({ schemes: [SHA1_RSA], certSchemes: null }), TypeError);
  assert.throws(() => g.noteOffer({ schemes: [ECDSA256], certSchemes: [MD5_ECDSA] }),
    TypeError);
  assert.throws(() => g.noteOffer({ schemes: [PKCS1_256], certSchemes: null }), TypeError);
  assert.equal(g.snapshot().offered, false);
  assert.equal(g.snapshot().counters.denials, 0);
  // pkcs1 in the certificate list is fine.
  assert.equal(g.noteOffer({ schemes: [ECDSA256], certSchemes: [PKCS1_512] }).admitted,
    true);
});

test('certificate denials: sequencing, weak, grease, not offered', () => {
  const g = on();
  assert.equal(g.noteCertificate({ scheme: ECDSA256 }).reason, 'no-offer');
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA256 }).reason, 'no-offer');
  assert.equal(g.noteNoCertificate().reason, 'no-offer');
  g.noteOffer({ schemes: [ECDSA256, GREASE_A], certSchemes: null });
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA256 }).reason,
    'certificate-pending');
  assert.equal(g.noteCertificate({ scheme: SHA1_RSA }).reason, 'weak-scheme');
  assert.equal(g.noteCertificate({ scheme: GREASE_A }).reason, 'grease-selected');
  assert.equal(g.noteCertificate({ scheme: PKCS1_256 }).reason,
    'scheme-not-offered-for-certificate'); // implicit cert list has no pkcs1
  assert.equal(g.noteCertificate({ scheme: UNKNOWN }).reason,
    'scheme-not-offered-for-certificate');
  assert.equal(g.noteCertificate({ scheme: ECDSA256 }).admitted, true);
  assert.equal(g.noteCertificate({ scheme: ECDSA256 }).reason, 'already-certificate');
  assert.equal(g.noteNoCertificate().reason, 'already-certificate');
  assert.equal(g.noteCertificateVerify({ scheme: MD5_ECDSA }).reason, 'weak-scheme');
  assert.equal(g.noteCertificateVerify({ scheme: GREASE_B }).reason, 'grease-selected');
  assert.equal(g.noteCertificateVerify({ scheme: UNKNOWN }).reason, 'scheme-not-offered');
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA256 }).admitted, true);
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA256 }).reason,
    'already-certificate-verify');
  assert.equal(g.snapshot().complete, true);
});

test('PSK-only: no-certificate note bars certificate and verify', () => {
  const g = offered();
  assert.equal(g.noteNoCertificate().admitted, true);
  assert.equal(g.noteNoCertificate().reason, 'already-no-certificate');
  assert.equal(g.noteCertificate({ scheme: ECDSA256 }).reason,
    'certificate-not-expected');
  assert.equal(g.noteCertificateVerify({ scheme: ECDSA256 }).reason,
    'certificate-not-expected');
  const snap = g.snapshot();
  assert.equal(snap.complete, true);
  assert.equal(snap.counters.noCertificates, 1);
  assert.equal(snap.counters.denials, 3);
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = offered();
  const before = g.snapshot();
  assert.throws(() => g.noteOffer({ schemes: [ECDSA256] }), TypeError);
  assert.throws(() => g.noteOffer({ schemes: 'x', certSchemes: null }), TypeError);
  assert.throws(() => g.noteOffer({ schemes: [0x10000], certSchemes: null }), TypeError);
  assert.throws(() => g.noteOffer({ schemes: [ECDSA256], certSchemes: 'x' }), TypeError);
  assert.throws(() => g.noteCertificate({}), TypeError);
  assert.throws(() => g.noteCertificate({ scheme: -1 }), TypeError);
  assert.throws(() => g.noteCertificate({ scheme: 1.5 }), TypeError);
  assert.throws(() => g.noteCertificateVerify(null), TypeError);
  assert.throws(() => g.noteNoCertificate({ scheme: ECDSA256 }), TypeError);
  assert.deepEqual(g.snapshot(), before);
  g.noteCertificate({ scheme: ECDSA256 });
  g.reset();
  assert.deepEqual(g.snapshot(), {
    enabled: true, maxOffered: 16, offered: false, offeredCount: 0,
    certOfferedCount: 0, certSchemesExplicit: false, certificate: false,
    certificateVerify: false, noCertificate: false, complete: false,
    counters: {
      offers: 0, certificates: 0, certificateVerifies: 0,
      noCertificates: 0, denials: 0,
    },
  });
});

test('snapshot carries counts/flags only, no scheme values', () => {
  const g = offered({}, [ECDSA256, PSS256], [PKCS1_256]);
  g.noteCertificate({ scheme: PKCS1_256 });
  const text = JSON.stringify(g.snapshot());
  for (const v of [ECDSA256, PSS256, PKCS1_256]) {
    assert.equal(text.includes(String(v)), false);
  }
});

// Independent plain-object model of the documented semantics.
function makeModel(maxOffered) {
  const WEAK = new Set([0x0101, 0x0102, 0x0103, 0x0201, 0x0202, 0x0203,
    0x0301, 0x0302, 0x0303]);
  const PKCS1 = new Set([0x0401, 0x0501, 0x0601]);
  const grease = (v) => (v >> 8) === (v & 0xff) && (v & 0x0f) === 0x0a;
  const sel = (l) => l.filter((s) => !grease(s));
  const dup = (l) => new Set(sel(l)).size !== sel(l).length;
  const m = {
    schemes: null, cert: null, explicit: false,
    certificate: false, verify: false, noCert: false,
    counters: {
      offers: 0, certificates: 0, certificateVerifies: 0,
      noCertificates: 0, denials: 0,
    },
  };
  const deny = (reason) => {
    m.counters.denials += 1;
    return { admitted: false, reason };
  };
  return {
    offer(schemes, certSchemes) {
      if (m.schemes) return deny('already-offered');
      if (!schemes.length) return deny('offer-empty');
      if (schemes.length > maxOffered) return deny('offer-too-large');
      if (dup(schemes)) return deny('duplicate-offer');
      if (!sel(schemes).length) return deny('offer-no-selectable');
      if (certSchemes !== null) {
        if (!certSchemes.length) return deny('cert-offer-empty');
        if (certSchemes.length > maxOffered) return deny('cert-offer-too-large');
        if (dup(certSchemes)) return deny('duplicate-cert-offer');
        if (!sel(certSchemes).length) return deny('cert-offer-no-selectable');
      }
      m.schemes = sel(schemes);
      m.explicit = certSchemes !== null;
      m.cert = certSchemes === null ? [...m.schemes] : sel(certSchemes);
      m.counters.offers += 1;
      return {
        admitted: true,
        offeredCount: m.schemes.length,
        certOfferedCount: m.cert.length,
      };
    },
    certificate(scheme) {
      if (!m.schemes) return deny('no-offer');
      if (m.certificate) return deny('already-certificate');
      if (m.noCert) return deny('certificate-not-expected');
      if (WEAK.has(scheme)) return deny('weak-scheme');
      if (grease(scheme)) return deny('grease-selected');
      const rank = m.cert.indexOf(scheme);
      if (rank < 0) return deny('scheme-not-offered-for-certificate');
      m.certificate = true;
      m.counters.certificates += 1;
      return { admitted: true, preferenceRank: rank };
    },
    verify(scheme) {
      if (!m.schemes) return deny('no-offer');
      if (m.verify) return deny('already-certificate-verify');
      if (m.noCert) return deny('certificate-not-expected');
      if (!m.certificate) return deny('certificate-pending');
      if (WEAK.has(scheme)) return deny('weak-scheme');
      if (grease(scheme)) return deny('grease-selected');
      if (PKCS1.has(scheme)) {
        return deny('pkcs1-not-allowed-for-certificate-verify');
      }
      const rank = m.schemes.indexOf(scheme);
      if (rank < 0) return deny('scheme-not-offered');
      m.verify = true;
      m.counters.certificateVerifies += 1;
      return { admitted: true, preferenceRank: rank };
    },
    noCertificate() {
      if (!m.schemes) return deny('no-offer');
      if (m.certificate) return deny('already-certificate');
      if (m.noCert) return deny('already-no-certificate');
      m.noCert = true;
      m.counters.noCertificates += 1;
      return { admitted: true };
    },
    reset() {
      m.schemes = null; m.cert = null; m.explicit = false;
      m.certificate = false; m.verify = false; m.noCert = false;
      m.counters = {
        offers: 0, certificates: 0, certificateVerifies: 0,
        noCertificates: 0, denials: 0,
      };
    },
    snapshot() {
      return {
        enabled: true, maxOffered,
        offered: m.schemes !== null,
        offeredCount: m.schemes ? m.schemes.length : 0,
        certOfferedCount: m.cert ? m.cert.length : 0,
        certSchemesExplicit: m.explicit,
        certificate: m.certificate,
        certificateVerify: m.verify,
        noCertificate: m.noCert,
        complete: m.noCert || (m.certificate && m.verify),
        counters: { ...m.counters },
      };
    },
  };
}

test('seeded randomized model: 30000 steps vs independent model', () => {
  let seed = 0x5eed78;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  // Offer pools exclude weak/pkcs1-in-schemes (those throw, tested above).
  const schemePool = [ECDSA256, ECDSA384, PSS256, ED25519, GREASE_A, GREASE_B];
  const certPool = [...schemePool, PKCS1_256, PKCS1_512];
  const peerPool = [...certPool, SHA1_RSA, MD5_ECDSA, UNKNOWN];
  const randList = (pool) => {
    const n = Math.floor(rnd() * 6); // 0..5, maxOffered 4 exercises bounds
    return Array.from({ length: n }, () => pick(pool));
  };
  const reasons = new Set();
  let admissions = 0;
  for (const maxOffered of [4, 16]) {
    const g = on({ maxOffered });
    const m = makeModel(maxOffered);
    for (let step = 0; step < 15000; step += 1) {
      const roll = rnd();
      let got;
      let want;
      if (roll < 0.3) {
        const schemes = randList(schemePool);
        const certSchemes = rnd() < 0.5 ? null : randList(certPool);
        got = g.noteOffer({ schemes, certSchemes });
        want = m.offer(schemes, certSchemes);
      } else if (roll < 0.55) {
        const scheme = pick(peerPool);
        got = g.noteCertificate({ scheme });
        want = m.certificate(scheme);
      } else if (roll < 0.8) {
        const scheme = pick(peerPool);
        got = g.noteCertificateVerify({ scheme });
        want = m.verify(scheme);
      } else if (roll < 0.9) {
        got = g.noteNoCertificate();
        want = m.noCertificate();
      } else {
        g.reset();
        m.reset();
        continue;
      }
      assert.deepEqual(got, want, `step ${step} maxOffered ${maxOffered}`);
      if (got.admitted) admissions += 1;
      else reasons.add(got.reason);
    }
    assert.deepEqual(g.snapshot(), m.snapshot());
  }
  assert.ok(admissions > 1000, `admissions ${admissions}`);
  assert.ok(reasons.size >= 15, `denial reasons exercised: ${[...reasons]}`);
});
