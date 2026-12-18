
/**
 * EpochCertificateCompressionGuard — opt-in, unwired, default off.
 *
 * TLS certificate-compression discipline for the epoch plane, in
 * the spirit of RFC 8879 (compress_certificate). Queued neighbours
 * own adjacent layers — extension presence by name (night80),
 * signature-algorithm negotiation (night78), CertificateRequest
 * client-auth discipline (night82), OCSP stapling (night84),
 * record size limits (night89) — but none owns certificate
 * compression, so a peer sending a CompressedCertificate with an
 * algorithm the receiver never offered (or never offered at all),
 * an offer in the wrong message for the role, a duplicate or
 * empty or unknown-algorithm offer, a second certificate from
 * the same sender, a "compressed" certificate no smaller than
 * the original, or a tiny payload claiming a huge uncompressed
 * length (decompression bomb) would pass every other guard.
 * This guard is that single owner: one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no clock, no RNG. Options: enabled (default
 *   false), role ('client' default | 'server'),
 *   maxUncompressedBytes (default 1048576, integer in
 *   [1, 16777215] — the RFC 8879 uint24 ceiling),
 *   maxExpansionRatio (default 100, integer in [1, 1000]).
 * - Known algorithms: 'zlib' (1), 'brotli' (2), 'zstd' (3).
 * - noteOffer({direction, message, algorithms}): direction
 *   'local' | 'peer' (who offered), message 'client-hello' |
 *   'certificate-request' (where), algorithms a non-empty list
 *   of distinct known names the offerer can decompress. The
 *   client offers only in ClientHello (for the server
 *   certificate), the server only in CertificateRequest (for
 *   the client certificate). At most one offer per direction,
 *   and none after the certificate it would apply to has
 *   already been seen.
 * - noteCertificate({direction, compressed, algorithm,
 *   compressedLength, uncompressedLength}): direction
 *   'inbound' | 'outbound'. At most one certificate per sender
 *   (stricter local policy: no post-handshake second
 *   certificate). Plain: algorithm must be null and both
 *   lengths equal. Compressed: algorithm must be known and
 *   present in the receiver's offer, compressedLength must be
 *   strictly smaller than uncompressedLength, the uncompressed
 *   length must fit maxUncompressedBytes, and the expansion
 *   ratio uncompressed/compressed must not exceed
 *   maxExpansionRatio (decompression-bomb bound).
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never an algorithm name or a length.
 *
 * Caller contract: report each offer and each certificate
 * honestly, in wire order, and abort on any denial. The guard
 * parses no wire, decompresses nothing, sends no alert;
 * fictional reports give a fictional verdict.
 *
 * Non-claims: not extension presence (night80), not signature
 * algorithms (night78), not CertificateRequest discipline
 * (night82), not OCSP (night84), no WAN/NAT claim (evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const ALGORITHMS = new Set(['zlib', 'brotli', 'zstd']);
const ROLES = new Set(['client', 'server']);
const DIRECTIONS = new Set(['local', 'peer']);
const MESSAGES = new Set(['client-hello', 'certificate-request']);
const CERT_DIRECTIONS = new Set(['inbound', 'outbound']);
const MAX_UINT24 = 16777215;
const OPTION_KEYS = [
  'enabled',
  'role',
  'maxUncompressedBytes',
  'maxExpansionRatio',
];
const OFFER_KEYS = ['direction', 'message', 'algorithms'];
const CERT_KEYS = [
  'direction',
  'compressed',
  'algorithm',
  'compressedLength',
  'uncompressedLength',
];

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

class EpochCertificateCompressionGuard {
  constructor(options = {}) {
    exactKeys(
      {
        enabled: false,
        role: 'client',
        maxUncompressedBytes: 1048576,
        maxExpansionRatio: 100,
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
      options.maxUncompressedBytes !== undefined &&
      (!Number.isInteger(options.maxUncompressedBytes) ||
        options.maxUncompressedBytes < 1 ||
        options.maxUncompressedBytes > MAX_UINT24)
    ) {
      throw new TypeError(
        `options.maxUncompressedBytes must be an integer in [1, ${MAX_UINT24}]`,
      );
    }
    if (
      options.maxExpansionRatio !== undefined &&
      (!Number.isInteger(options.maxExpansionRatio) ||
        options.maxExpansionRatio < 1 ||
        options.maxExpansionRatio > 1000)
    ) {
      throw new TypeError(
        'options.maxExpansionRatio must be an integer in [1, 1000]',
      );
    }
    this.enabled = options.enabled === true;
    this.role = options.role === undefined ? 'client' : options.role;
    this.maxUncompressedBytes =
      options.maxUncompressedBytes === undefined
        ? 1048576
        : options.maxUncompressedBytes;
    this.maxExpansionRatio =
      options.maxExpansionRatio === undefined
        ? 100
        : options.maxExpansionRatio;
    this._init();
  }

  _init() {
    this.admissions = 0;
    this.denials = 0;
    this.localOffer = null; // Set of algorithm names, or null
    this.peerOffer = null;
    this.clientOffered = false;
    this.serverOffered = false;
    this.clientCertificateSeen = false;
    this.serverCertificateSeen = false;
    this.offers = 0;
    this.plainCertificates = 0;
    this.compressedCertificates = 0;
  }

  reset() {
    if (!this.enabled) {
      throw new Error(
        'reset() on a disabled EpochCertificateCompressionGuard',
      );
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

  // Who offered: 'client' | 'server', from role + direction.
  _offerer(direction) {
    if (direction === 'local') return this.role;
    return this.role === 'client' ? 'server' : 'client';
  }

  // Who sent a certificate: 'client' | 'server'.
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
      !Array.isArray(event.algorithms) ||
      event.algorithms.some((a) => typeof a !== 'string')
    ) {
      throw new TypeError('event.algorithms must be an array of strings');
    }
    const e = event;

    // Fixed denial order: unknown enums, message/role match,
    // duplicate, too-late, then list discipline.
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
    // A client offer applies to the server certificate and vice
    // versa; once that certificate has been seen it is too late.
    const tooLate =
      offerer === 'client'
        ? this.serverCertificateSeen
        : this.clientCertificateSeen;
    if (tooLate) return this._deny('offer-too-late');
    if (e.algorithms.length === 0) return this._deny('empty-algorithm-list');
    if (new Set(e.algorithms).size !== e.algorithms.length) {
      return this._deny('duplicate-algorithm');
    }
    if (e.algorithms.some((a) => !ALGORITHMS.has(a))) {
      return this._deny('unknown-algorithm');
    }

    if (e.direction === 'local') this.localOffer = new Set(e.algorithms);
    else this.peerOffer = new Set(e.algorithms);
    if (offerer === 'client') this.clientOffered = true;
    else this.serverOffered = true;
    this.offers += 1;
    return this._admit();
  }

  noteCertificate(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    exactKeys(event, CERT_KEYS, 'event');
    if (typeof event.direction !== 'string') {
      throw new TypeError('event.direction must be a string');
    }
    if (typeof event.compressed !== 'boolean') {
      throw new TypeError('event.compressed must be a boolean');
    }
    if (event.algorithm !== null && typeof event.algorithm !== 'string') {
      throw new TypeError('event.algorithm must be a string or null');
    }
    if (!Number.isInteger(event.compressedLength)) {
      throw new TypeError('event.compressedLength must be an integer');
    }
    if (!Number.isInteger(event.uncompressedLength)) {
      throw new TypeError('event.uncompressedLength must be an integer');
    }
    const e = event;

    // Fixed denial order: unknown enum, duplicate sender,
    // length sanity, then plain/compressed discipline.
    if (!CERT_DIRECTIONS.has(e.direction)) {
      return this._deny('unknown-certificate-direction');
    }
    const sender = this._sender(e.direction);
    const alreadySeen =
      sender === 'client'
        ? this.clientCertificateSeen
        : this.serverCertificateSeen;
    if (alreadySeen) return this._deny('duplicate-certificate');
    if (e.compressedLength < 1 || e.uncompressedLength < 1) {
      return this._deny('non-positive-length');
    }
    if (e.uncompressedLength > this.maxUncompressedBytes) {
      return this._deny('uncompressed-too-large');
    }

    if (!e.compressed) {
      if (e.algorithm !== null) {
        return this._deny('algorithm-on-plain-certificate');
      }
      if (e.compressedLength !== e.uncompressedLength) {
        return this._deny('plain-length-mismatch');
      }
    } else {
      if (e.algorithm === null) {
        return this._deny('missing-algorithm');
      }
      if (!ALGORITHMS.has(e.algorithm)) {
        return this._deny('unknown-algorithm');
      }
      // The receiver is the side that did not send; its offer
      // is the local offer for inbound, the peer offer outbound.
      const receiverOffer =
        e.direction === 'inbound' ? this.localOffer : this.peerOffer;
      if (receiverOffer === null) {
        return this._deny('compressed-without-offer');
      }
      if (!receiverOffer.has(e.algorithm)) {
        return this._deny('algorithm-not-offered');
      }
      if (e.compressedLength >= e.uncompressedLength) {
        return this._deny('compressed-not-smaller');
      }
      if (
        e.uncompressedLength >
        e.compressedLength * this.maxExpansionRatio
      ) {
        return this._deny('expansion-ratio-exceeded');
      }
    }

    if (sender === 'client') this.clientCertificateSeen = true;
    else this.serverCertificateSeen = true;
    if (e.compressed) this.compressedCertificates += 1;
    else this.plainCertificates += 1;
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
      clientCertificateSeen: this.clientCertificateSeen,
      serverCertificateSeen: this.serverCertificateSeen,
      plainCertificates: this.plainCertificates,
      compressedCertificates: this.compressedCertificates,
    };
  }
}

export { EpochCertificateCompressionGuard };
