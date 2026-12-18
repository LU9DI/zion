
/**
 * EpochTlsLegacyHelloGuard — opt-in, unwired, default off.
 *
 * TLS 1.3 legacy hello-field discipline for the epoch plane,
 * in the spirit of RFC 8446 sections 4.1.2 (ClientHello),
 * 4.1.3 (ServerHello), 4.1.4 (HelloRetryRequest) and
 * Appendix D.4 (middlebox compatibility). Queued neighbours
 * own adjacent layers — negotiation/version agreement
 * (night42, a custom capability profile), HelloRetryRequest
 * group/cookie/cipher pinning (night75), extension presence
 * (night80), the record header incl. legacy_record_version
 * (night87) — but none owns the legacy fields inside the
 * hello messages themselves, so a hello whose legacy_version
 * is not 0x0303, a ServerHello/HelloRetryRequest whose
 * legacy_session_id_echo does not match the ClientHello, a
 * second ClientHello that changes the session id, a
 * compression method other than null (0), a HelloRetryRequest
 * whose random is not the fixed SHA-256("HelloRetryRequest")
 * constant, a ServerHello carrying that constant (a retry in
 * disguise), or a ServerHello whose random ends in a
 * downgrade sentinel (DOWNGRD\x01 / DOWNGRD\x00) after
 * TLS 1.3 was offered would pass every other guard. This
 * guard is that single owner: one instance per handshake.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no clock, no RNG. The caller reports each
 *   hello in wire order: noteHello({kind, legacyVersion,
 *   sessionIdHex, compressionMethods, compressionMethod,
 *   randomClass, negotiatedVersion}).
 *   kind = 'client-hello' | 'server-hello' |
 *   'hello-retry-request'; legacyVersion = numeric
 *   legacy_version; sessionIdHex = legacy_session_id (CH) or
 *   legacy_session_id_echo (SH/HRR) as lowercase hex, at
 *   most 32 bytes; compressionMethods = the CH list (null
 *   for SH/HRR); compressionMethod = the single SH/HRR byte
 *   (null for CH); randomClass = caller classification of
 *   the SH/HRR random: 'normal' | 'hello-retry-constant' |
 *   'downgrade-sentinel-tls12' |
 *   'downgrade-sentinel-tls11-or-below' (null for CH, whose
 *   random carries no class); negotiatedVersion = 'tls13' |
 *   'tls12' | 'tls11-or-below' (null for CH).
 * - Order: CH first; at most one HRR, only after the first
 *   CH; a second CH only after an HRR; SH only after the
 *   (second, if retried) CH; nothing after the SH.
 * - legacy_version must be 0x0303 on every hello.
 * - The first CH pins the session id; the second CH must
 *   repeat it and SH/HRR must echo it exactly.
 *   requireNonEmptySessionId (default false) additionally
 *   denies an empty CH session id (middlebox-compat shape).
 * - Compression must be null-only: CH list exactly [0],
 *   SH/HRR byte exactly 0.
 * - HRR must negotiate TLS 1.3 and carry the fixed retry
 *   random constant. SH must not carry that constant, and
 *   must not carry either downgrade sentinel (TLS 1.3 was
 *   offered, so a sentinel means a downgrade attempt).
 *   SH negotiating below TLS 1.3 is denied unless
 *   allowTls12Fallback (default false) admits a sentinel-
 *   free TLS 1.2; TLS 1.1-or-below is always denied.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never a session id, version
 *   or random class.
 *
 * Caller contract: report the real hello fields from the
 * wire (classifying the server random honestly) and abort
 * on any denial. The guard parses no wire, computes no
 * hash, sends no alert; fictional reports give a fictional
 * verdict.
 *
 * Non-claims: not negotiation (night42), not HRR
 * group/cookie pinning (night75), not extensions (night80),
 * not the record layer (night87), no WAN/NAT claim
 * (evidence is local/synthetic until the external 72h
 * canary gate, which stays Lucas's call).
 */

const LEGACY_VERSION = 0x0303;
const MAX_SESSION_ID_HEX = 64; // 32 bytes
const KINDS = new Set([
  'client-hello',
  'server-hello',
  'hello-retry-request',
]);
const RANDOM_CLASSES = new Set([
  'normal',
  'hello-retry-constant',
  'downgrade-sentinel-tls12',
  'downgrade-sentinel-tls11-or-below',
]);
const NEGOTIATED = new Set(['tls13', 'tls12', 'tls11-or-below']);
const EVENT_KEYS = [
  'kind',
  'legacyVersion',
  'sessionIdHex',
  'compressionMethods',
  'compressionMethod',
  'randomClass',
  'negotiatedVersion',
];
const OPTION_KEYS = [
  'enabled',
  'requireNonEmptySessionId',
  'allowTls12Fallback',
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

function isIntIn(v, lo, hi) {
  return Number.isInteger(v) && v >= lo && v <= hi;
}

class EpochTlsLegacyHelloGuard {
  constructor(options = {}) {
    exactKeys(
      { enabled: false, requireNonEmptySessionId: false,
        allowTls12Fallback: false, ...options },
      OPTION_KEYS,
      'options',
    );
    for (const k of OPTION_KEYS) {
      if (options[k] !== undefined && typeof options[k] !== 'boolean') {
        throw new TypeError(`options.${k} must be a boolean`);
      }
    }
    this.enabled = options.enabled === true;
    this.requireNonEmptySessionId =
      options.requireNonEmptySessionId === true;
    this.allowTls12Fallback = options.allowTls12Fallback === true;
    this._init();
  }

  _init() {
    this.admissions = 0;
    this.denials = 0;
    this.clientHellos = 0;
    this.helloRetrySeen = false;
    this.serverHelloSeen = false;
    this.tls12FallbackSeen = false;
    this.pinnedSessionIdHex = null;
  }

  reset() {
    if (!this.enabled) {
      throw new Error('reset() on a disabled EpochTlsLegacyHelloGuard');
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

  _validateShape(e) {
    exactKeys(e, EVENT_KEYS, 'event');
    if (typeof e.kind !== 'string') {
      throw new TypeError('event.kind must be a string');
    }
    if (!isIntIn(e.legacyVersion, 0, 0xffff)) {
      throw new TypeError('event.legacyVersion must be an integer 0..65535');
    }
    if (
      typeof e.sessionIdHex !== 'string' ||
      e.sessionIdHex.length % 2 !== 0 ||
      !/^[0-9a-f]*$/.test(e.sessionIdHex)
    ) {
      throw new TypeError(
        'event.sessionIdHex must be even-length lowercase hex',
      );
    }
    if (
      e.compressionMethods !== null &&
      (!Array.isArray(e.compressionMethods) ||
        e.compressionMethods.some((m) => !isIntIn(m, 0, 0xff)))
    ) {
      throw new TypeError(
        'event.compressionMethods must be null or an array of bytes',
      );
    }
    if (
      e.compressionMethod !== null &&
      !isIntIn(e.compressionMethod, 0, 0xff)
    ) {
      throw new TypeError('event.compressionMethod must be null or a byte');
    }
    if (e.randomClass !== null && typeof e.randomClass !== 'string') {
      throw new TypeError('event.randomClass must be null or a string');
    }
    if (
      e.negotiatedVersion !== null &&
      typeof e.negotiatedVersion !== 'string'
    ) {
      throw new TypeError(
        'event.negotiatedVersion must be null or a string',
      );
    }
  }

  noteHello(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    this._validateShape(event);
    const e = event;

    // Fixed denial order: kind, field applicability, unknown
    // enum values, handshake order, legacy version, session
    // id, compression, random/negotiated binding.
    if (!KINDS.has(e.kind)) return this._deny('unknown-kind');
    const isClient = e.kind === 'client-hello';
    if (isClient) {
      if (
        e.compressionMethods === null ||
        e.compressionMethod !== null ||
        e.randomClass !== null ||
        e.negotiatedVersion !== null
      ) {
        return this._deny('field-not-applicable');
      }
    } else if (
      e.compressionMethods !== null ||
      e.compressionMethod === null ||
      e.randomClass === null ||
      e.negotiatedVersion === null
    ) {
      return this._deny('field-not-applicable');
    }
    if (!isClient && !RANDOM_CLASSES.has(e.randomClass)) {
      return this._deny('unknown-random-class');
    }
    if (!isClient && !NEGOTIATED.has(e.negotiatedVersion)) {
      return this._deny('unknown-negotiated-version');
    }

    if (this.serverHelloSeen) {
      return this._deny('handshake-already-complete');
    }
    if (isClient) {
      if (this.clientHellos >= 2) return this._deny('duplicate-client-hello');
      if (this.clientHellos === 1 && !this.helloRetrySeen) {
        return this._deny('duplicate-client-hello');
      }
    } else if (e.kind === 'hello-retry-request') {
      if (this.clientHellos === 0) {
        return this._deny('hello-retry-before-client-hello');
      }
      if (this.helloRetrySeen) return this._deny('duplicate-hello-retry');
    } else {
      if (this.clientHellos === 0) {
        return this._deny('server-hello-before-client-hello');
      }
      if (this.helloRetrySeen && this.clientHellos < 2) {
        return this._deny('server-hello-before-second-client-hello');
      }
    }

    if (e.legacyVersion !== LEGACY_VERSION) {
      return this._deny('legacy-version-invalid');
    }
    if (e.sessionIdHex.length > MAX_SESSION_ID_HEX) {
      return this._deny('session-id-too-long');
    }
    if (isClient) {
      if (this.requireNonEmptySessionId && e.sessionIdHex.length === 0) {
        return this._deny('empty-session-id');
      }
      if (
        this.clientHellos === 1 &&
        e.sessionIdHex !== this.pinnedSessionIdHex
      ) {
        return this._deny('session-id-changed');
      }
    } else if (e.sessionIdHex !== this.pinnedSessionIdHex) {
      return this._deny('session-id-echo-mismatch');
    }

    if (isClient) {
      if (e.compressionMethods.length === 0) {
        return this._deny('compression-methods-empty');
      }
      if (
        e.compressionMethods.length !== 1 ||
        e.compressionMethods[0] !== 0
      ) {
        return this._deny('compression-not-null-only');
      }
    } else if (e.compressionMethod !== 0) {
      return this._deny('compression-not-null');
    }

    if (e.kind === 'hello-retry-request') {
      if (e.negotiatedVersion !== 'tls13') {
        return this._deny('hello-retry-not-tls13');
      }
      if (e.randomClass !== 'hello-retry-constant') {
        return this._deny('hello-retry-random-invalid');
      }
    } else if (e.kind === 'server-hello') {
      if (e.randomClass === 'hello-retry-constant') {
        return this._deny('server-hello-random-is-hello-retry');
      }
      if (e.randomClass !== 'normal') {
        return this._deny('downgrade-sentinel-present');
      }
      if (e.negotiatedVersion === 'tls11-or-below') {
        return this._deny('negotiated-version-too-old');
      }
      if (e.negotiatedVersion === 'tls12' && !this.allowTls12Fallback) {
        return this._deny('negotiated-version-not-tls13');
      }
    }

    if (isClient) {
      if (this.clientHellos === 0) {
        this.pinnedSessionIdHex = e.sessionIdHex;
      }
      this.clientHellos += 1;
    } else if (e.kind === 'hello-retry-request') {
      this.helloRetrySeen = true;
    } else {
      this.serverHelloSeen = true;
      if (e.negotiatedVersion === 'tls12') this.tls12FallbackSeen = true;
    }
    return this._admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admissions: this.admissions,
      denials: this.denials,
      clientHellos: this.clientHellos,
      helloRetrySeen: this.helloRetrySeen,
      serverHelloSeen: this.serverHelloSeen,
      complete: this.serverHelloSeen,
      tls12FallbackSeen: this.tls12FallbackSeen,
      sessionIdPinned: this.pinnedSessionIdHex !== null,
    };
  }
}

export { EpochTlsLegacyHelloGuard };
