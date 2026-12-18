
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochDelegatedCredentialGuard,
} from '../src/epoch-delegated-credential-guard.js';

const NB = 1700000000000; // cert notBefore (ms)
const DAY = 86400000;

function cred(overrides = {}) {
  return {
    direction: 'inbound',
    entryPosition: 'end-entity',
    validTimeSeconds: 86400,
    certNotBeforeMs: NB,
    certNotAfterMs: NB + 90 * DAY,
    nowMs: NB + 3600000,
    expectedScheme: 'ecdsa_secp256r1_sha256',
    signatureScheme: 'ecdsa_secp384r1_sha384',
    publicKeyFamily: 'ec-p256',
    certKeyFamily: 'ec-p384',
    delegationUsagePresent: true,
    spkiLength: 91,
    signatureLength: 72,
    ...overrides,
  };
}

function clientGuard(overrides = {}) {
  return new EpochDelegatedCredentialGuard({ enabled: true, ...overrides });
}

function offeredClient(overrides = {}) {
  const g = clientGuard(overrides);
  assert.deepEqual(
    g.noteOffer({
      direction: 'local',
      message: 'client-hello',
      schemes: ['ecdsa_secp256r1_sha256', 'ed25519'],
    }),
    { admitted: true, reason: null },
  );
  return g;
}

test('disabled by default: admits everything, records nothing', () => {
  const g = new EpochDelegatedCredentialGuard();
  assert.equal(g.noteOffer({}).admitted, true);
  assert.equal(g.noteCredential({}).admitted, true);
  assert.equal(g.noteCertificateVerify({}).admitted, true);
  assert.deepEqual(g.snapshot(), {
    enabled: false, admissions: 0, denials: 0, offers: 0,
    localOffered: false, peerOffered: false, clientOffered: false,
    serverOffered: false, clientCredentialSeen: false,
    serverCredentialSeen: false, credentials: 0,
    certificateVerifies: 0, delegatedVerifies: 0,
  });
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochDelegatedCredentialGuard({ enabled: 'x' }), TypeError);
  assert.throws(() => new EpochDelegatedCredentialGuard({ role: 'peer' }), TypeError);
  assert.throws(() => new EpochDelegatedCredentialGuard({ maxValidSeconds: 0 }), TypeError);
  assert.throws(
    () => new EpochDelegatedCredentialGuard({ maxValidSeconds: 604801 }),
    TypeError,
  );
  assert.throws(() => new EpochDelegatedCredentialGuard({ nope: 1 }), TypeError);
  assert.equal(clientGuard({ role: 'server' }).role, 'server');
  assert.equal(clientGuard().maxValidSeconds, 604800);
});

test('happy path client role: offer, credential, delegated verify', () => {
  const g = offeredClient();
  assert.deepEqual(g.noteCredential(cred()), { admitted: true, reason: null });
  assert.deepEqual(
    g.noteCertificateVerify({
      direction: 'inbound',
      scheme: 'ecdsa_secp256r1_sha256',
      usedDelegatedKey: true,
    }),
    { admitted: true, reason: null },
  );
  const s = g.snapshot();
  assert.equal(s.credentials, 1);
  assert.equal(s.delegatedVerifies, 1);
  assert.equal(s.serverCredentialSeen, true);
  assert.equal(s.admissions, 3);
});

test('happy path server role: request in CertificateRequest, client credential', () => {
  const g = clientGuard({ role: 'server' });
  assert.equal(g.noteOffer({
    direction: 'local', message: 'certificate-request', schemes: ['ed25519'],
  }).admitted, true);
  assert.equal(g.noteCredential(cred({
    expectedScheme: 'ed25519', publicKeyFamily: 'ed25519',
    signatureScheme: 'rsa_pss_rsae_sha256', certKeyFamily: 'rsa',
  })).admitted, true);
  assert.equal(g.noteCertificateVerify({
    direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: true,
  }).admitted, true);
  assert.equal(g.snapshot().clientCredentialSeen, true);
});

test('plain verify without credential is admitted', () => {
  const g = clientGuard();
  assert.equal(g.noteCertificateVerify({
    direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: false,
  }).admitted, true);
});

test('denial table: every reason, unmutated', () => {
  const cases = [
    // [setup, act, reason]
    ['fresh', (g) => g.noteOffer({ direction: 'x', message: 'client-hello', schemes: ['ed25519'] }), 'unknown-direction'],
    ['fresh', (g) => g.noteOffer({ direction: 'local', message: 'x', schemes: ['ed25519'] }), 'unknown-message'],
    ['fresh', (g) => g.noteOffer({ direction: 'local', message: 'certificate-request', schemes: ['ed25519'] }), 'offer-message-mismatch'],
    ['offered', (g) => g.noteOffer({ direction: 'local', message: 'client-hello', schemes: ['ed25519'] }), 'duplicate-local-offer'],
    ['peer-offered', (g) => g.noteOffer({ direction: 'peer', message: 'certificate-request', schemes: ['ed25519'] }), 'duplicate-peer-offer'],
    ['fresh', (g) => g.noteOffer({ direction: 'local', message: 'client-hello', schemes: [] }), 'empty-scheme-list'],
    ['fresh', (g) => g.noteOffer({ direction: 'local', message: 'client-hello', schemes: ['ed25519', 'ed25519'] }), 'duplicate-scheme'],
    ['fresh', (g) => g.noteOffer({ direction: 'local', message: 'client-hello', schemes: ['rsa_pkcs1_sha256'] }), 'unknown-scheme'],
    ['offered', (g) => g.noteCredential(cred({ direction: 'x' })), 'unknown-credential-direction'],
    ['credentialed', (g) => g.noteCredential(cred()), 'duplicate-credential'],
    ['offered', (g) => g.noteCredential(cred({ entryPosition: 'leaf' })), 'unknown-entry-position'],
    ['offered', (g) => g.noteCredential(cred({ entryPosition: 'intermediate' })), 'credential-not-end-entity'],
    ['offered', (g) => g.noteCredential(cred({ spkiLength: 0 })), 'invalid-credential-length'],
    ['offered', (g) => g.noteCredential(cred({ signatureLength: 65536 })), 'invalid-credential-length'],
    ['offered', (g) => g.noteCredential(cred({ validTimeSeconds: 0 })), 'non-positive-valid-time'],
    ['offered', (g) => g.noteCredential(cred({ validTimeSeconds: 604801 })), 'valid-time-too-long'],
    ['offered', (g) => g.noteCredential(cred({ expectedScheme: 'x' })), 'unknown-expected-scheme'],
    ['offered', (g) => g.noteCredential(cred({ signatureScheme: 'x' })), 'unknown-signature-scheme'],
    ['offered', (g) => g.noteCredential(cred({ publicKeyFamily: 'x' })), 'unknown-key-family'],
    ['fresh', (g) => g.noteCredential(cred()), 'credential-without-offer'],
    ['offered', (g) => g.noteCredential(cred({
      expectedScheme: 'ecdsa_secp384r1_sha384', publicKeyFamily: 'ec-p384',
    })), 'expected-scheme-not-offered'],
    ['offered', (g) => g.noteCredential(cred({ publicKeyFamily: 'ec-p384' })), 'public-key-family-mismatch'],
    ['offered', (g) => g.noteCredential(cred({ certKeyFamily: 'rsa' })), 'signature-family-mismatch'],
    ['offered', (g) => g.noteCredential(cred({ delegationUsagePresent: false })), 'missing-delegation-usage'],
    ['offered', (g) => g.noteCredential(cred({ certNotAfterMs: NB - 1 })), 'invalid-certificate-window'],
    ['offered', (g) => g.noteCredential(cred({ nowMs: NB - 1 })), 'certificate-not-yet-valid'],
    ['offered', (g) => g.noteCredential(cred({ nowMs: NB + 91 * DAY })), 'certificate-expired'],
    ['offered', (g) => g.noteCredential(cred({ certNotAfterMs: NB + 3600000 })), 'credential-outlives-certificate'],
    ['offered', (g) => g.noteCredential(cred({ nowMs: NB + DAY })), 'credential-expired'],
    ['fresh', (g) => g.noteCertificateVerify({ direction: 'x', scheme: 'ed25519', usedDelegatedKey: false }), 'unknown-verify-direction'],
    ['verified', (g) => g.noteCertificateVerify({ direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: false }), 'duplicate-certificate-verify'],
    ['fresh', (g) => g.noteCertificateVerify({ direction: 'inbound', scheme: 'x', usedDelegatedKey: false }), 'unknown-verify-scheme'],
    ['fresh', (g) => g.noteCertificateVerify({ direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: true }), 'delegated-key-without-credential'],
    ['credentialed', (g) => g.noteCertificateVerify({ direction: 'inbound', scheme: 'ecdsa_secp256r1_sha256', usedDelegatedKey: false }), 'credential-not-used'],
    ['credentialed', (g) => g.noteCertificateVerify({ direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: true }), 'verify-scheme-mismatch'],
  ];
  const setups = {
    fresh: () => clientGuard(),
    offered: () => offeredClient(),
    'peer-offered': () => {
      const g = clientGuard();
      g.noteOffer({ direction: 'peer', message: 'certificate-request', schemes: ['ed25519'] });
      return g;
    },
    credentialed: () => {
      const g = offeredClient();
      g.noteCredential(cred());
      return g;
    },
    verified: () => {
      const g = clientGuard();
      g.noteCertificateVerify({ direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: false });
      return g;
    },
  };
  const seen = new Set();
  for (const [setup, act, reason] of cases) {
    const g = setups[setup]();
    const before = g.snapshot();
    assert.deepEqual(act(g), { admitted: false, reason }, reason);
    const after = g.snapshot();
    assert.equal(after.denials, before.denials + 1, reason);
    assert.deepEqual({ ...after, denials: before.denials }, before, reason);
    seen.add(reason);
  }
  assert.equal(seen.size, 34);
});

test('denied offer/credential does not pin state', () => {
  const g = clientGuard();
  assert.equal(g.noteOffer({
    direction: 'local', message: 'client-hello', schemes: [],
  }).admitted, false);
  assert.equal(g.noteOffer({
    direction: 'local', message: 'client-hello', schemes: ['ed25519'],
  }).admitted, true);
  assert.equal(g.noteCredential(cred()).reason, 'expected-scheme-not-offered');
  assert.equal(g.noteCredential(cred({
    expectedScheme: 'ed25519', publicKeyFamily: 'ed25519',
  })).admitted, true);
});

test('exact time/length boundaries', () => {
  // validTime exactly 7 days, expiry exactly certNotAfter, now at notBefore.
  const g = offeredClient();
  assert.equal(g.noteCredential(cred({
    validTimeSeconds: 604800,
    certNotAfterMs: NB + 604800000,
    nowMs: NB,
    spkiLength: 16777215,
    signatureLength: 65535,
  })).admitted, true);
  // One ms before expiry admitted; expiry instant itself expired.
  const g2 = offeredClient();
  assert.equal(g2.noteCredential(cred({ nowMs: NB + DAY - 1 })).admitted, true);
  const g3 = offeredClient();
  assert.equal(g3.noteCredential(cred({ nowMs: NB + DAY })).reason,
    'credential-expired');
  // Lowered local ceiling binds below the RFC ceiling.
  const g4 = offeredClient({ maxValidSeconds: 3600 });
  assert.equal(g4.noteCredential(cred()).reason, 'valid-time-too-long');
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = offeredClient();
  const before = g.snapshot();
  assert.throws(() => g.noteOffer({ direction: 'local' }), TypeError);
  assert.throws(() => g.noteCredential(cred({ nowMs: 1.5 })), TypeError);
  assert.throws(() => g.noteCredential({ ...cred(), extra: 1 }), TypeError);
  assert.throws(
    () => g.noteCertificateVerify({ direction: 'inbound', scheme: 'ed25519', usedDelegatedKey: 'yes' }),
    TypeError,
  );
  assert.deepEqual(g.snapshot(), before);
  g.noteCredential(cred());
  g.reset();
  assert.equal(g.snapshot().admissions, 0);
  assert.equal(g.noteOffer({
    direction: 'local', message: 'client-hello', schemes: ['ed25519'],
  }).admitted, true);
});

test('snapshot carries no scheme, family, length or timestamp', () => {
  const g = offeredClient();
  g.noteCredential(cred());
  const text = JSON.stringify(g.snapshot());
  for (const leak of ['ecdsa', 'ed25519', 'ec-p256', '91', String(NB)]) {
    assert.equal(text.includes(leak), false, leak);
  }
});

// --- Seeded randomized model vs independent plain-object model ---

const FAMILY = {
  ecdsa_secp256r1_sha256: 'ec-p256', ecdsa_secp384r1_sha384: 'ec-p384',
  ecdsa_secp521r1_sha512: 'ec-p521', ed25519: 'ed25519', ed448: 'ed448',
  rsa_pss_rsae_sha256: 'rsa', rsa_pss_rsae_sha384: 'rsa',
  rsa_pss_rsae_sha512: 'rsa', rsa_pss_pss_sha256: 'rsa-pss',
  rsa_pss_pss_sha384: 'rsa-pss', rsa_pss_pss_sha512: 'rsa-pss',
};

function modelInit(role) {
  return {
    role, admissions: 0, denials: 0, localOffer: null, peerOffer: null,
    cred: { client: null, server: null },
    verify: { client: false, server: false },
    offers: 0, credentials: 0, verifies: 0, delegated: 0,
  };
}
const other = (r) => (r === 'client' ? 'server' : 'client');
function mDeny(m, reason) { m.denials += 1; return { admitted: false, reason }; }
function mAdmit(m) { m.admissions += 1; return { admitted: true, reason: null }; }

function mOffer(m, e) {
  if (!['local', 'peer'].includes(e.direction)) return mDeny(m, 'unknown-direction');
  if (!['client-hello', 'certificate-request'].includes(e.message)) return mDeny(m, 'unknown-message');
  const offerer = e.direction === 'local' ? m.role : other(m.role);
  if (e.message !== (offerer === 'client' ? 'client-hello' : 'certificate-request')) {
    return mDeny(m, 'offer-message-mismatch');
  }
  if (e.direction === 'local' && m.localOffer) return mDeny(m, 'duplicate-local-offer');
  if (e.direction === 'peer' && m.peerOffer) return mDeny(m, 'duplicate-peer-offer');
  if (e.schemes.length === 0) return mDeny(m, 'empty-scheme-list');
  if (new Set(e.schemes).size !== e.schemes.length) return mDeny(m, 'duplicate-scheme');
  if (e.schemes.some((s) => !(s in FAMILY))) return mDeny(m, 'unknown-scheme');
  if (e.direction === 'local') m.localOffer = new Set(e.schemes);
  else m.peerOffer = new Set(e.schemes);
  m.offers += 1;
  return mAdmit(m);
}

function mCred(m, e) {
  if (!['inbound', 'outbound'].includes(e.direction)) return mDeny(m, 'unknown-credential-direction');
  const sender = e.direction === 'outbound' ? m.role : other(m.role);
  if (m.cred[sender] !== null) return mDeny(m, 'duplicate-credential');
  if (!['end-entity', 'intermediate', 'root'].includes(e.entryPosition)) return mDeny(m, 'unknown-entry-position');
  if (e.entryPosition !== 'end-entity') return mDeny(m, 'credential-not-end-entity');
  if (e.spkiLength < 1 || e.spkiLength > 16777215 ||
      e.signatureLength < 1 || e.signatureLength > 65535) return mDeny(m, 'invalid-credential-length');
  if (e.validTimeSeconds < 1) return mDeny(m, 'non-positive-valid-time');
  if (e.validTimeSeconds > 604800) return mDeny(m, 'valid-time-too-long');
  if (!(e.expectedScheme in FAMILY)) return mDeny(m, 'unknown-expected-scheme');
  if (!(e.signatureScheme in FAMILY)) return mDeny(m, 'unknown-signature-scheme');
  const fams = new Set(Object.values(FAMILY));
  if (!fams.has(e.publicKeyFamily) || !fams.has(e.certKeyFamily)) return mDeny(m, 'unknown-key-family');
  const offer = e.direction === 'inbound' ? m.localOffer : m.peerOffer;
  if (!offer) return mDeny(m, 'credential-without-offer');
  if (!offer.has(e.expectedScheme)) return mDeny(m, 'expected-scheme-not-offered');
  if (FAMILY[e.expectedScheme] !== e.publicKeyFamily) return mDeny(m, 'public-key-family-mismatch');
  if (FAMILY[e.signatureScheme] !== e.certKeyFamily) return mDeny(m, 'signature-family-mismatch');
  if (!e.delegationUsagePresent) return mDeny(m, 'missing-delegation-usage');
  if (e.certNotAfterMs < e.certNotBeforeMs) return mDeny(m, 'invalid-certificate-window');
  if (e.nowMs < e.certNotBeforeMs) return mDeny(m, 'certificate-not-yet-valid');
  if (e.nowMs > e.certNotAfterMs) return mDeny(m, 'certificate-expired');
  const expiry = e.certNotBeforeMs + e.validTimeSeconds * 1000;
  if (expiry > e.certNotAfterMs) return mDeny(m, 'credential-outlives-certificate');
  if (e.nowMs >= expiry) return mDeny(m, 'credential-expired');
  m.cred[sender] = e.expectedScheme;
  m.credentials += 1;
  return mAdmit(m);
}

function mVerify(m, e) {
  if (!['inbound', 'outbound'].includes(e.direction)) return mDeny(m, 'unknown-verify-direction');
  const sender = e.direction === 'outbound' ? m.role : other(m.role);
  if (m.verify[sender]) return mDeny(m, 'duplicate-certificate-verify');
  if (!(e.scheme in FAMILY)) return mDeny(m, 'unknown-verify-scheme');
  const expected = m.cred[sender];
  if (expected === null && e.usedDelegatedKey) return mDeny(m, 'delegated-key-without-credential');
  if (expected !== null && !e.usedDelegatedKey) return mDeny(m, 'credential-not-used');
  if (expected !== null && e.scheme !== expected) return mDeny(m, 'verify-scheme-mismatch');
  m.verify[sender] = true;
  m.verifies += 1;
  if (e.usedDelegatedKey) m.delegated += 1;
  return mAdmit(m);
}

test('seeded randomized model, both roles, 30000 steps', () => {
  let seed = 0x91dc2026;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const schemes = [...Object.keys(FAMILY), 'rsa_pkcs1_sha256', 'x'];
  const reasons = new Set();
  let admissions = 0;

  for (const role of ['client', 'server']) {
    let g = clientGuard({ role });
    let m = modelInit(role);
    for (let i = 0; i < 15000; i += 1) {
      if (rnd() < 0.02) { g.reset(); m = modelInit(role); continue; }
      const kind = rnd();
      let got; let want;
      if (kind < 0.3) {
        const e = {
          direction: pick(['local', 'peer', 'local', 'peer', 'x']),
          message: pick(['client-hello', 'certificate-request', 'x']),
          schemes: Array.from(
            { length: Math.floor(rnd() * 4) },
            () => pick(schemes),
          ),
        };
        // Bias toward plausible offers so admissions happen.
        if (rnd() < 0.5) {
          e.direction = pick(['local', 'peer']);
          const offerer = e.direction === 'local' ? role : other(role);
          e.message = offerer === 'client' ? 'client-hello' : 'certificate-request';
          e.schemes = ['ecdsa_secp256r1_sha256', 'ed25519'];
        }
        got = g.noteOffer(e); want = mOffer(m, e);
      } else if (kind < 0.75) {
        const e = cred({
          direction: pick(['inbound', 'outbound', 'inbound', 'x']),
          entryPosition: pick(['end-entity', 'end-entity', 'intermediate', 'root', 'leaf']),
          validTimeSeconds: pick([3600, 86400, 604800, 604801, 0, -5]),
          certNotAfterMs: NB + pick([90 * DAY, DAY, 3600000, -1]),
          nowMs: NB + pick([0, 3600000, DAY - 1, DAY, 91 * DAY, -1]),
          expectedScheme: pick(schemes),
          signatureScheme: pick(schemes),
          publicKeyFamily: pick(['ec-p256', 'ed25519', 'rsa', 'x']),
          certKeyFamily: pick(['ec-p384', 'rsa', 'ed25519', 'x']),
          delegationUsagePresent: rnd() < 0.85,
          spkiLength: pick([91, 1, 0, 16777216]),
          signatureLength: pick([72, 65535, 0, 65536]),
        });
        if (rnd() < 0.45) Object.assign(e, cred({ direction: e.direction === 'x' ? 'inbound' : e.direction }));
        got = g.noteCredential(e); want = mCred(m, e);
      } else {
        const e = {
          direction: pick(['inbound', 'outbound', 'x']),
          scheme: pick(schemes),
          usedDelegatedKey: rnd() < 0.5,
        };
        if (rnd() < 0.4) {
          e.direction = 'inbound';
          e.scheme = 'ecdsa_secp256r1_sha256';
          e.usedDelegatedKey = true;
        }
        got = g.noteCertificateVerify(e); want = mVerify(m, e);
      }
      assert.deepEqual(got, want, `role=${role} step=${i}`);
      if (got.admitted) admissions += 1;
      else reasons.add(got.reason);
    }
    const s = g.snapshot();
    assert.equal(s.admissions, m.admissions);
    assert.equal(s.denials, m.denials);
    assert.equal(s.offers, m.offers);
    assert.equal(s.credentials, m.credentials);
    assert.equal(s.certificateVerifies, m.verifies);
    assert.equal(s.delegatedVerifies, m.delegated);
  }
  assert.ok(admissions > 500, `admissions=${admissions}`);
  assert.ok(reasons.size >= 15, `reasons=${reasons.size}`);
});
