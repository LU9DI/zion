
/**
 * EpochSignatureAlgorithmGuard — opt-in, unwired, default off.
 *
 * Client-side signature-algorithm negotiation discipline for
 * the epoch plane, in the spirit of RFC 8446 section 4.2.3
 * (signature_algorithms / signature_algorithms_cert), section
 * 4.4.2/4.4.3 (Certificate / CertificateVerify) and RFC 8701
 * (GREASE). Queued neighbours own adjacent disciplines —
 * negotiation (night42) pins version/capability agreement,
 * hello-retry (night75) owns the retry sequence including
 * which group gets a key share, ALPN (night77) owns the
 * protocol offer/select sequence, key-update/key-usage own
 * traffic keys after the handshake — but none owns which
 * signature scheme the peer may use, so a server signing
 * CertificateVerify with a scheme the client never offered,
 * falling back to a SHA-1/MD5-era scheme, using
 * rsa_pkcs1_sha256 in CertificateVerify (forbidden in
 * TLS 1.3), presenting a certificate signed with a scheme
 * outside signature_algorithms_cert, selecting a GREASE
 * value, or sending CertificateVerify before (or without)
 * Certificate would sail through every other guard. This
 * guard is that single owner: one instance per connection
 * attempt.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in
 *   order: noteOffer({schemes, certSchemes}) with the
 *   client's signature_algorithms list in preference order
 *   and its signature_algorithms_cert list (null when the
 *   extension was absent, in which case RFC 8446 says
 *   signature_algorithms also governs certificates), then
 *   either noteCertificate({scheme}) followed by
 *   noteCertificateVerify({scheme}), or noteNoCertificate()
 *   for a PSK-only handshake where no Certificate /
 *   CertificateVerify is expected.
 * - Schemes are uint16 codepoints, opaque beyond three
 *   classes this guard knows: weak legacy schemes
 *   (MD5/SHA-1/SHA-224 RSA/DSA/ECDSA, 0x01xx-0x03xx rows),
 *   rsa_pkcs1_sha256/384/512 (0x0401/0x0501/0x0601, legal
 *   in certificates, forbidden in CertificateVerify), and
 *   GREASE values (0x0a0a, 0x1a1a, ..., 0xfafa), which may
 *   appear in an offer but must never be selected. GREASE
 *   entries are not selectable and do not count toward the
 *   selectable offer; every other offered scheme is
 *   selectable exactly as offered. Server preference is
 *   legal: selecting any selectable offered scheme is
 *   admitted and the verdict carries its 0-based rank among
 *   selectable entries.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order per call (see
 *   code): a second offer, an empty / over-large /
 *   duplicate / GREASE-only offer (for either list), any
 *   report before the offer, a second Certificate /
 *   CertificateVerify / no-certificate note, a Certificate
 *   or CertificateVerify after a PSK-only note,
 *   CertificateVerify before Certificate, a weak or GREASE
 *   selection, rsa_pkcs1 in CertificateVerify, and a scheme
 *   outside the applicable offered list are all denied and
 *   change no state, so the caller aborts the handshake
 *   instead of improvising.
 * - Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. A locally offered weak
 *   scheme, or rsa_pkcs1 in the signature_algorithms list,
 *   is a caller bug and throws; the same codepoints arriving
 *   as a peer selection are a peer violation and are denied,
 *   not thrown. reset() restores the initial state (throws
 *   when disabled). snapshot() exposes counts/flags only —
 *   never scheme values.
 *
 * Caller contract: report the real, authenticated offered
 * lists and selected schemes from the handshake transcript
 * and abort on any denial. The guard parses no wire, sends
 * no alert, verifies no signature or certificate chain;
 * fictional reports give a fictional verdict.
 *
 * Non-claims: not version/capability negotiation, not ALPN,
 * not key-share/group selection, not certificate path
 * validation, no WAN/NAT/public-network claim (all evidence
 * is local/synthetic until the external 72h canary gate,
 * which stays Lucas's call).
 */

const DEFAULTS = { maxOffered: 16 };
const LIMITS = { maxOffered: [1, 64] };

// MD5 (0x01xx), SHA-1 (0x02xx) and SHA-224 (0x03xx) rows for
// RSA (x01), DSA (x02) and ECDSA (x03): never selectable.
const WEAK_SCHEMES = new Set([
  0x0101, 0x0102, 0x0103,
  0x0201, 0x0202, 0x0203,
  0x0301, 0x0302, 0x0303,
]);
// rsa_pkcs1_sha256/384/512: legal certificate signatures,
// forbidden in TLS 1.3 CertificateVerify (RFC 8446 4.2.3).
const PKCS1_SCHEMES = new Set([0x0401, 0x0501, 0x0601]);

function isGreaseScheme(v) {
  // RFC 8701 GREASE values: both bytes equal, low nibble 0xa.
  return (v >> 8) === (v & 0xff) && (v & 0x0f) === 0x0a;
}
function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function exactKeys(obj, keys, what) {
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly keys: ${want.join(', ')}`);
  }
}
function intIn(v, what, lo, hi) {
  if (!Number.isSafeInteger(v) || v < lo || v > hi) {
    throw new TypeError(`${what} must be an integer in ${lo}..${hi}`);
  }
  return v;
}
// Shape validation for a locally offered list. Weak schemes
// (and, for signature_algorithms, rsa_pkcs1) in a local offer
// are a caller bug and throw; peer selections never pass here.
function checkOfferList(list, what, forbidPkcs1) {
  if (!Array.isArray(list)) throw new TypeError(`${what} must be an array`);
  for (const s of list) {
    intIn(s, `${what} entries`, 0, 0xffff);
    if (WEAK_SCHEMES.has(s)) {
      throw new TypeError(`${what} must not offer a weak legacy scheme`);
    }
    if (forbidPkcs1 && PKCS1_SCHEMES.has(s)) {
      throw new TypeError(
        `${what} must not offer rsa_pkcs1 schemes (certificate-only)`);
    }
  }
}
function hasDuplicateSelectable(list) {
  const seen = new Set();
  for (const s of list) {
    if (isGreaseScheme(s)) continue; // repeated GREASE is legal
    if (seen.has(s)) return true;
    seen.add(s);
  }
  return false;
}
function selectable(list) {
  return list.filter((s) => !isGreaseScheme(s));
}

class EpochSignatureAlgorithmGuard {
  #enabled;
  #cfg;
  #schemes; // null | selectable signature_algorithms, preference order
  #certSchemes; // null | selectable effective certificate list
  #certExplicit;
  #certificate;
  #certificateVerify;
  #noCertificate;
  #counters;

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    for (const k of Object.keys(options)) {
      if (!['enabled', ...Object.keys(DEFAULTS)].includes(k)) {
        throw new TypeError(`unknown option: ${k}`);
      }
    }
    if (options.enabled !== undefined && typeof options.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.#enabled = options.enabled === true;
    this.#cfg = { ...DEFAULTS };
    if (options.maxOffered !== undefined) {
      const [lo, hi] = LIMITS.maxOffered;
      this.#cfg.maxOffered = intIn(options.maxOffered, 'maxOffered', lo, hi);
    }
    this.#clear();
  }

  #clear() {
    this.#schemes = null;
    this.#certSchemes = null;
    this.#certExplicit = false;
    this.#certificate = false;
    this.#certificateVerify = false;
    this.#noCertificate = false;
    this.#counters = {
      offers: 0, certificates: 0, certificateVerifies: 0,
      noCertificates: 0, denials: 0,
    };
  }

  #deny(reason) {
    this.#counters.denials += 1;
    return { admitted: false, reason };
  }

  noteOffer(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteOffer input must be an object');
    exactKeys(input, ['schemes', 'certSchemes'], 'noteOffer input');
    checkOfferList(input.schemes, 'schemes', true);
    if (input.certSchemes !== null) {
      checkOfferList(input.certSchemes, 'certSchemes', false);
    }
    const { schemes, certSchemes } = input;
    if (this.#schemes !== null) return this.#deny('already-offered');
    if (schemes.length === 0) return this.#deny('offer-empty');
    if (schemes.length > this.#cfg.maxOffered) return this.#deny('offer-too-large');
    if (hasDuplicateSelectable(schemes)) return this.#deny('duplicate-offer');
    if (selectable(schemes).length === 0) return this.#deny('offer-no-selectable');
    if (certSchemes !== null) {
      if (certSchemes.length === 0) return this.#deny('cert-offer-empty');
      if (certSchemes.length > this.#cfg.maxOffered) {
        return this.#deny('cert-offer-too-large');
      }
      if (hasDuplicateSelectable(certSchemes)) {
        return this.#deny('duplicate-cert-offer');
      }
      if (selectable(certSchemes).length === 0) {
        return this.#deny('cert-offer-no-selectable');
      }
    }
    this.#schemes = selectable(schemes);
    this.#certExplicit = certSchemes !== null;
    this.#certSchemes = certSchemes === null
      ? [...this.#schemes]
      : selectable(certSchemes);
    this.#counters.offers += 1;
    return {
      admitted: true,
      offeredCount: this.#schemes.length,
      certOfferedCount: this.#certSchemes.length,
    };
  }

  #checkSchemeInput(input, what) {
    if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
    exactKeys(input, ['scheme'], `${what} input`);
    intIn(input.scheme, 'scheme', 0, 0xffff);
    return input.scheme;
  }

  noteCertificate(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    const scheme = this.#checkSchemeInput(input, 'noteCertificate');
    if (this.#schemes === null) return this.#deny('no-offer');
    if (this.#certificate) return this.#deny('already-certificate');
    if (this.#noCertificate) return this.#deny('certificate-not-expected');
    if (WEAK_SCHEMES.has(scheme)) return this.#deny('weak-scheme');
    if (isGreaseScheme(scheme)) return this.#deny('grease-selected');
    const rank = this.#certSchemes.indexOf(scheme);
    if (rank === -1) return this.#deny('scheme-not-offered-for-certificate');
    this.#certificate = true;
    this.#counters.certificates += 1;
    return { admitted: true, preferenceRank: rank };
  }

  noteCertificateVerify(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    const scheme = this.#checkSchemeInput(input, 'noteCertificateVerify');
    if (this.#schemes === null) return this.#deny('no-offer');
    if (this.#certificateVerify) return this.#deny('already-certificate-verify');
    if (this.#noCertificate) return this.#deny('certificate-not-expected');
    if (!this.#certificate) return this.#deny('certificate-pending');
    if (WEAK_SCHEMES.has(scheme)) return this.#deny('weak-scheme');
    if (isGreaseScheme(scheme)) return this.#deny('grease-selected');
    if (PKCS1_SCHEMES.has(scheme)) {
      return this.#deny('pkcs1-not-allowed-for-certificate-verify');
    }
    const rank = this.#schemes.indexOf(scheme);
    if (rank === -1) return this.#deny('scheme-not-offered');
    this.#certificateVerify = true;
    this.#counters.certificateVerifies += 1;
    return { admitted: true, preferenceRank: rank };
  }

  noteNoCertificate(input = {}) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) {
      throw new TypeError('noteNoCertificate input must be an object');
    }
    exactKeys(input, [], 'noteNoCertificate input');
    if (this.#schemes === null) return this.#deny('no-offer');
    if (this.#certificate) return this.#deny('already-certificate');
    if (this.#noCertificate) return this.#deny('already-no-certificate');
    this.#noCertificate = true;
    this.#counters.noCertificates += 1;
    return { admitted: true };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#clear();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      maxOffered: this.#cfg.maxOffered,
      offered: this.#schemes !== null,
      offeredCount: this.#schemes === null ? 0 : this.#schemes.length,
      certOfferedCount: this.#certSchemes === null ? 0 : this.#certSchemes.length,
      certSchemesExplicit: this.#certExplicit,
      certificate: this.#certificate,
      certificateVerify: this.#certificateVerify,
      noCertificate: this.#noCertificate,
      complete: this.#noCertificate
        || (this.#certificate && this.#certificateVerify),
      counters: { ...this.#counters },
    };
  }
}

export { EpochSignatureAlgorithmGuard };
