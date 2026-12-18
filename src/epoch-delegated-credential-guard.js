
/**
 * EpochDelegatedCredentialGuard — opt-in, unwired, default off.
 *
 * TLS delegated-credential discipline for the epoch plane, in
 * the spirit of RFC 9345 (delegated_credential). Queued
 * neighbours own adjacent layers — extension presence by name
 * (night80), signature-algorithm negotiation (night78),
 * CertificateRequest client-auth discipline (night82),
 * certificate compression (night90) — but none owns delegated
 * credentials, so a peer presenting a credential the receiver
 * never offered to accept (or with an expected
 * CertificateVerify scheme outside that offer), a credential
 * on an intermediate/root entry instead of the end-entity, a
 * valid_time beyond the RFC 9345 seven-day ceiling, a
 * credential already expired at presentation or outliving its
 * certificate, a missing DelegationUsage marker, a delegated
 * public key whose family does not match the expected scheme,
 * a credential signature from the wrong key family, or a
 * CertificateVerify that ignores the delegated key (or claims
 * one that was never presented) would pass every other guard.
 * This guard is that single owner: one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG; time is injected per credential event
 *   (nowMs), never read from a clock. Options: enabled
 *   (default false), role ('client' default | 'server'),
 *   maxValidSeconds (default 604800, integer in [1, 604800] —
 *   the RFC 9345 ceiling; a deployment may only lower it).
 * - Known schemes: the TLS 1.3 CertificateVerify schemes
 *   ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
 *   ecdsa_secp521r1_sha512, ed25519, ed448,
 *   rsa_pss_rsae_sha256/384/512, rsa_pss_pss_sha256/384/512,
 *   each bound to a public-key family (ec-p256, ec-p384,
 *   ec-p521, ed25519, ed448, rsa, rsa-pss).
 * - noteOffer({direction, message, schemes}): direction
 *   'local' | 'peer' (who offered), message 'client-hello' |
 *   'certificate-request' (where), schemes a non-empty list of
 *   distinct known expected-CertificateVerify schemes the
 *   offerer accepts. The client offers only in ClientHello
 *   (for the server credential), the server only in
 *   CertificateRequest (for the client credential). At most
 *   one offer per direction, none after the credential it
 *   would apply to has already been seen.
 * - noteCredential({direction, entryPosition,
 *   validTimeSeconds, certNotBeforeMs, certNotAfterMs, nowMs,
 *   expectedScheme, signatureScheme, publicKeyFamily,
 *   certKeyFamily, delegationUsagePresent, spkiLength,
 *   signatureLength}): direction 'inbound' | 'outbound', at
 *   most one credential per sender (stricter local policy: no
 *   post-handshake second credential). The credential must
 *   ride the end-entity entry, carry DelegationUsage, be
 *   covered by a receiver offer naming expectedScheme, have
 *   validTimeSeconds in [1, maxValidSeconds], be unexpired at
 *   nowMs (expiry = certNotBeforeMs + validTimeSeconds*1000,
 *   the expiry instant itself is expired), not outlive the
 *   certificate (expiry <= certNotAfterMs), and have key
 *   families matching expectedScheme (delegated key) and
 *   signatureScheme (certificate key). spkiLength in
 *   [1, 16777215], signatureLength in [1, 65535] (wire
 *   length-prefix ceilings).
 * - noteCertificateVerify({direction, scheme,
 *   usedDelegatedKey}): at most one per sender. If a
 *   credential was admitted for that sender, the verify must
 *   use the delegated key and exactly its expectedScheme;
 *   claiming a delegated key with no credential is denied.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a scheme, family, length or
 *   timestamp.
 *
 * Caller contract: report each offer, credential and
 * CertificateVerify honestly, in wire order, with the real
 * certificate validity window and presentation time, and
 * abort on any denial. The guard parses no wire, verifies no
 * signature, sends no alert; fictional reports give a
 * fictional verdict.
 *
 * Non-claims: not extension presence (night80), not signature
 * algorithms (night78), not CertificateRequest discipline
 * (night82), not certificate compression (night90), no
 * WAN/NAT claim (evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call).
 */

const SCHEME_FAMILY = {
  ecdsa_secp256r1_sha256: 'ec-p256',
  ecdsa_secp384r1_sha384: 'ec-p384',
  ecdsa_secp521r1_sha512: 'ec-p521',
  ed25519: 'ed25519',
  ed448: 'ed448',
  rsa_pss_rsae_sha256: 'rsa',
  rsa_pss_rsae_sha384: 'rsa',
  rsa_pss_rsae_sha512: 'rsa',
  rsa_pss_pss_sha256: 'rsa-pss',
  rsa_pss_pss_sha384: 'rsa-pss',
  rsa_pss_pss_sha512: 'rsa-pss',
};
const SCHEMES = new Set(Object.keys(SCHEME_FAMILY));
const FAMILIES = new Set(Object.values(SCHEME_FAMILY));
const ROLES = new Set(['client', 'server']);
const DIRECTIONS = new Set(['local', 'peer']);
const MESSAGES = new Set(['client-hello', 'certificate-request']);
const CERT_DIRECTIONS = new Set(['inbound', 'outbound']);
const ENTRY_POSITIONS = new Set(['end-entity', 'intermediate', 'root']);
const MAX_VALID_SECONDS = 604800; // RFC 9345 seven-day ceiling
const MAX_SPKI_LENGTH = 16777215; // uint24 length prefix
const MAX_SIGNATURE_LENGTH = 65535; // uint16 length prefix
const OPTION_KEYS = ['enabled', 'role', 'maxValidSeconds'];
const OFFER_KEYS = ['direction', 'message', 'schemes'];
const CREDENTIAL_KEYS = [
  'direction',
  'entryPosition',
  'validTimeSeconds',
  'certNotBeforeMs',
  'certNotAfterMs',
  'nowMs',
  'expectedScheme',
  'signatureScheme',
  'publicKeyFamily',
  'certKeyFamily',
  'delegationUsagePresent',
  'spkiLength',
  'signatureLength',
];
const VERIFY_KEYS = ['direction', 'scheme', 'usedDelegatedKey'];

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be a plain object`);
  }
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly keys: ${keys.join(', ')}`);
  }
}

class EpochDelegatedCredentialGuard {
  constructor(options = {}) {
    exactKeys(
      {
        enabled: false,
        role: 'client',
        maxValidSeconds: MAX_VALID_SECONDS,
        ...options,
      },
      OPTION_KEYS,
      'options',
    );
    if (options.enabled !== undefined && typeof options.enabled !== 'boolean') {
      throw new TypeError('options.enabled must be a boolean');
    }
    if (options.role !== undefined && !ROLES.has(options.role)) {
      throw new TypeError("options.role must be 'client' or 'server'");
    }
    if (
      options.maxValidSeconds !== undefined &&
      (!Number.isInteger(options.maxValidSeconds) ||
        options.maxValidSeconds < 1 ||
        options.maxValidSeconds > MAX_VALID_SECONDS)
    ) {
      throw new TypeError(
        `options.maxValidSeconds must be an integer in [1, ${MAX_VALID_SECONDS}]`,
      );
    }
    this.enabled = options.enabled === true;
    this.role = options.role === undefined ? 'client' : options.role;
    this.maxValidSeconds =
      options.maxValidSeconds === undefined
        ? MAX_VALID_SECONDS
        : options.maxValidSeconds;
    this._init();
  }

  _init() {
    this.admissions = 0;
    this.denials = 0;
    this.localOffer = null; // Set of scheme names, or null
    this.peerOffer = null;
    this.clientOffered = false;
    this.serverOffered = false;
    // Per sender ('client' | 'server'): admitted credential's
    // expected scheme, or null; and CertificateVerify seen.
    this.credentialScheme = { client: null, server: null };
    this.verifySeen = { client: false, server: false };
    this.offers = 0;
    this.credentials = 0;
    this.certificateVerifies = 0;
    this.delegatedVerifies = 0;
  }

  reset() {
    if (!this.enabled) {
      throw new Error('reset() on a disabled EpochDelegatedCredentialGuard');
    }
    this._init();
  }

  _admit() {
    this.admissions += 1;
    return { admitted: true, reason: null };
  }

  _deny(reason) {
    this.denials += 1;
    return { admitted: false, reason };
  }

  _offerer(direction) {
    if (direction === 'local') return this.role;
    return this.role === 'client' ? 'server' : 'client';
  }

  _sender(direction) {
    if (direction === 'outbound') return this.role;
    return this.role === 'client' ? 'server' : 'client';
  }

  noteOffer(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    exactKeys(event, OFFER_KEYS, 'event');
    if (typeof event.direction !== 'string') {
      throw new TypeError('event.direction must be a string');
    }
    if (typeof event.message !== 'string') {
      throw new TypeError('event.message must be a string');
    }
    if (
      !Array.isArray(event.schemes) ||
      event.schemes.some((s) => typeof s !== 'string')
    ) {
      throw new TypeError('event.schemes must be an array of strings');
    }
    const e = event;

    // Fixed denial order: unknown enums, message/role match,
    // duplicate, then list discipline.
    if (!DIRECTIONS.has(e.direction)) return this._deny('unknown-direction');
    if (!MESSAGES.has(e.message)) return this._deny('unknown-message');
    const offerer = this._offerer(e.direction);
    const wantMessage =
      offerer === 'client' ? 'client-hello' : 'certificate-request';
    if (e.message !== wantMessage) {
      return this._deny('offer-message-mismatch');
    }
    if (e.direction === 'local' && this.localOffer !== null) {
      return this._deny('duplicate-local-offer');
    }
    if (e.direction === 'peer' && this.peerOffer !== null) {
      return this._deny('duplicate-peer-offer');
    }
    if (e.schemes.length === 0) return this._deny('empty-scheme-list');
    if (new Set(e.schemes).size !== e.schemes.length) {
      return this._deny('duplicate-scheme');
    }
    if (e.schemes.some((s) => !SCHEMES.has(s))) {
      return this._deny('unknown-scheme');
    }

    if (e.direction === 'local') this.localOffer = new Set(e.schemes);
    else this.peerOffer = new Set(e.schemes);
    if (offerer === 'client') this.clientOffered = true;
    else this.serverOffered = true;
    this.offers += 1;
    return this._admit();
  }

  noteCredential(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    exactKeys(event, CREDENTIAL_KEYS, 'event');
    for (const k of ['direction', 'entryPosition', 'expectedScheme',
      'signatureScheme', 'publicKeyFamily', 'certKeyFamily']) {
      if (typeof event[k] !== 'string') {
        throw new TypeError(`event.${k} must be a string`);
      }
    }
    for (const k of ['validTimeSeconds', 'certNotBeforeMs',
      'certNotAfterMs', 'nowMs', 'spkiLength', 'signatureLength']) {
      if (!Number.isInteger(event[k])) {
        throw new TypeError(`event.${k} must be an integer`);
      }
    }
    if (typeof event.delegationUsagePresent !== 'boolean') {
      throw new TypeError('event.delegationUsagePresent must be a boolean');
    }
    const e = event;

    // Fixed denial order: unknown enums, duplicate sender,
    // entry position, length/validity sanity, offer binding,
    // key-family binding, DelegationUsage, then time window.
    if (!CERT_DIRECTIONS.has(e.direction)) {
      return this._deny('unknown-credential-direction');
    }
    const sender = this._sender(e.direction);
    if (this.credentialScheme[sender] !== null) {
      return this._deny('duplicate-credential');
    }
    if (!ENTRY_POSITIONS.has(e.entryPosition)) {
      return this._deny('unknown-entry-position');
    }
    if (e.entryPosition !== 'end-entity') {
      return this._deny('credential-not-end-entity');
    }
    if (e.spkiLength < 1 || e.spkiLength > MAX_SPKI_LENGTH ||
        e.signatureLength < 1 || e.signatureLength > MAX_SIGNATURE_LENGTH) {
      return this._deny('invalid-credential-length');
    }
    if (e.validTimeSeconds < 1) {
      return this._deny('non-positive-valid-time');
    }
    if (e.validTimeSeconds > this.maxValidSeconds) {
      return this._deny('valid-time-too-long');
    }
    if (!SCHEMES.has(e.expectedScheme)) {
      return this._deny('unknown-expected-scheme');
    }
    if (!SCHEMES.has(e.signatureScheme)) {
      return this._deny('unknown-signature-scheme');
    }
    if (!FAMILIES.has(e.publicKeyFamily) || !FAMILIES.has(e.certKeyFamily)) {
      return this._deny('unknown-key-family');
    }
    // The receiver is the side that did not send; its offer is
    // the local offer for inbound, the peer offer outbound.
    const receiverOffer =
      e.direction === 'inbound' ? this.localOffer : this.peerOffer;
    if (receiverOffer === null) {
      return this._deny('credential-without-offer');
    }
    if (!receiverOffer.has(e.expectedScheme)) {
      return this._deny('expected-scheme-not-offered');
    }
    if (SCHEME_FAMILY[e.expectedScheme] !== e.publicKeyFamily) {
      return this._deny('public-key-family-mismatch');
    }
    if (SCHEME_FAMILY[e.signatureScheme] !== e.certKeyFamily) {
      return this._deny('signature-family-mismatch');
    }
    if (!e.delegationUsagePresent) {
      return this._deny('missing-delegation-usage');
    }
    if (e.certNotAfterMs < e.certNotBeforeMs) {
      return this._deny('invalid-certificate-window');
    }
    if (e.nowMs < e.certNotBeforeMs) {
      return this._deny('certificate-not-yet-valid');
    }
    if (e.nowMs > e.certNotAfterMs) {
      return this._deny('certificate-expired');
    }
    const expiryMs = e.certNotBeforeMs + e.validTimeSeconds * 1000;
    if (expiryMs > e.certNotAfterMs) {
      return this._deny('credential-outlives-certificate');
    }
    if (e.nowMs >= expiryMs) {
      return this._deny('credential-expired');
    }

    this.credentialScheme[sender] = e.expectedScheme;
    this.credentials += 1;
    return this._admit();
  }

  noteCertificateVerify(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    exactKeys(event, VERIFY_KEYS, 'event');
    if (typeof event.direction !== 'string') {
      throw new TypeError('event.direction must be a string');
    }
    if (typeof event.scheme !== 'string') {
      throw new TypeError('event.scheme must be a string');
    }
    if (typeof event.usedDelegatedKey !== 'boolean') {
      throw new TypeError('event.usedDelegatedKey must be a boolean');
    }
    const e = event;

    if (!CERT_DIRECTIONS.has(e.direction)) {
      return this._deny('unknown-verify-direction');
    }
    const sender = this._sender(e.direction);
    if (this.verifySeen[sender]) {
      return this._deny('duplicate-certificate-verify');
    }
    if (!SCHEMES.has(e.scheme)) return this._deny('unknown-verify-scheme');
    const expected = this.credentialScheme[sender];
    if (expected === null && e.usedDelegatedKey) {
      return this._deny('delegated-key-without-credential');
    }
    if (expected !== null && !e.usedDelegatedKey) {
      return this._deny('credential-not-used');
    }
    if (expected !== null && e.scheme !== expected) {
      return this._deny('verify-scheme-mismatch');
    }

    this.verifySeen[sender] = true;
    this.certificateVerifies += 1;
    if (e.usedDelegatedKey) this.delegatedVerifies += 1;
    return this._admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admissions: this.admissions,
      denials: this.denials,
      offers: this.offers,
      localOffered: this.localOffer !== null,
      peerOffered: this.peerOffer !== null,
      clientOffered: this.clientOffered,
      serverOffered: this.serverOffered,
      clientCredentialSeen: this.credentialScheme.client !== null,
      serverCredentialSeen: this.credentialScheme.server !== null,
      credentials: this.credentials,
      certificateVerifies: this.certificateVerifies,
      delegatedVerifies: this.delegatedVerifies,
    };
  }
}

export { EpochDelegatedCredentialGuard };
