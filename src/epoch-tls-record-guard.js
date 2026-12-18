
/**
 * EpochTlsRecordGuard — opt-in, unwired, default off.
 *
 * TLS 1.3 record-layer discipline for the epoch plane, in
 * the spirit of RFC 8446 section 5 (record protocol) and
 * Appendix D.4 (middlebox compatibility). Queued neighbours
 * own adjacent layers — alerts (night86), Finished
 * (night85), extensions (night80), key schedule (night79),
 * QUIC packet coalescing / padding / reserved bits — but
 * none owns the TLS record header itself (night86 expressly
 * disclaims record-layer detail), so an encrypted record
 * whose outer type is not application_data, a plaintext
 * application_data record, legacy_record_version other than
 * 0x0303 (or 0x0301 on an initial ClientHello only), a
 * fragment over 2^14 plaintext / 2^14+256 ciphertext, a
 * zero-length handshake/alert fragment, application data
 * under handshake keys (or handshake/alert under early
 * keys), records under retired keys after handshake
 * completion, or a malformed / duplicated / premature
 * middlebox change_cipher_spec would pass every other
 * guard. This guard is that single owner: one instance per
 * connection, state kept per direction.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no clock, no RNG. The caller reports each
 *   record in wire order: noteRecord({direction,
 *   contentType, innerContentType, legacyVersion,
 *   fragmentLength, protectionLevel, handshakeComplete,
 *   initialClientHello, ccsValue}). direction =
 *   'sent' | 'received'; contentType = outer type
 *   (20 change_cipher_spec, 21 alert, 22 handshake,
 *   23 application_data); innerContentType = decrypted
 *   inner type for encrypted records, null for plaintext;
 *   legacyVersion = numeric legacy_record_version;
 *   fragmentLength = fragment byte count; protectionLevel =
 *   'plaintext' | 'early' | 'handshake' | 'application';
 *   handshakeComplete = whether the handshake had completed
 *   in that direction when the record crossed;
 *   initialClientHello = this record carries an initial
 *   (not post-HelloRetryRequest) ClientHello; ccsValue =
 *   the single CCS byte for type 20, else null.
 * - Outer/inner binding: encrypted records (early /
 *   handshake / application keys) must carry outer type 23
 *   with a known inner type; plaintext records carry no
 *   inner type and are never application_data. Inner type
 *   is bound to keys: early keys carry only application
 *   data, handshake keys only alert/handshake, application
 *   keys any of alert/handshake/application_data
 *   (post-handshake messages included).
 * - Phase binding, per direction: plaintext, early and
 *   handshake records only before completion; application
 *   records only after; completion may not regress.
 * - Version: 0x0303 everywhere, except an initial
 *   ClientHello may use 0x0301 (allowLegacyInitialVersion,
 *   default true). An initial ClientHello must be a
 *   plaintext handshake record and the first record in its
 *   direction.
 * - Length: plaintext fragment <= 2^14, ciphertext
 *   fragment <= 2^14 + 256. Zero-length handshake/alert
 *   fragments are denied; zero-length application data is
 *   gated by allowZeroLengthAppData (default true, the
 *   traffic-analysis countermeasure shape).
 * - Middlebox CCS (allowMiddleboxCcs, default true): type
 *   20, plaintext, exactly one byte of value 1, at most
 *   once per direction, only after a plaintext handshake
 *   record in that direction (the first hello) and before
 *   handshake completion. A ccsValue on any other type is
 *   denied.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never a type or version.
 *
 * Caller contract: report the real record header fields
 * (and the decrypted inner type) from the wire and abort
 * on any denial. The guard parses no wire, decrypts
 * nothing, sends no alert; fictional reports give a
 * fictional verdict.
 *
 * Non-claims: not the alert protocol (night86), not
 * Finished (night85), not QUIC packet protection, no
 * WAN/NAT claim (evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call).
 */

const DEFAULTS = {
  allowMiddleboxCcs: true,
  allowLegacyInitialVersion: true,
  allowZeroLengthAppData: true,
};
const BOOLS = Object.keys(DEFAULTS);
const DIRECTIONS = new Set(['sent', 'received']);
const PROTECTION = new Set(
  ['plaintext', 'early', 'handshake', 'application']);
const CCS = 20;
const ALERT = 21;
const HANDSHAKE = 22;
const APP_DATA = 23;
const OUTER_TYPES = new Set([CCS, ALERT, HANDSHAKE, APP_DATA]);
const INNER_TYPES = new Set([ALERT, HANDSHAKE, APP_DATA]);
const VERSION_TLS12 = 0x0303;
const VERSION_TLS10 = 0x0301;
const MAX_PLAINTEXT = 16384; // 2^14
const MAX_CIPHERTEXT = 16384 + 256; // 2^14 + 256

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be an object`);
  }
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly keys: ${want.join(',')}`);
  }
}

function freshDirection() {
  return {
    records: 0,
    bytes: 0,
    ccsSeen: false,
    plaintextHandshakeSeen: false,
    initialHelloSeen: false,
    completeSeen: false,
  };
}

class EpochTlsRecordGuard {
  constructor(options = {}) {
    exactKeys(options, Object.keys(options), 'options');
    for (const k of Object.keys(options)) {
      if (k !== 'enabled' && !BOOLS.includes(k)) {
        throw new TypeError(`unknown option: ${k}`);
      }
      if (typeof options[k] !== 'boolean') {
        throw new TypeError(`option ${k} must be boolean`);
      }
    }
    this.enabled = options.enabled === true;
    for (const k of BOOLS) {
      this[k] = options[k] === undefined ? DEFAULTS[k] : options[k];
    }
    this._init();
  }

  _init() {
    this.admissions = 0;
    this.denials = 0;
    this.plaintextRecords = 0;
    this.encryptedRecords = 0;
    this.ccsRecords = 0;
    this.zeroLengthAppData = 0;
    this.dir = { sent: freshDirection(), received: freshDirection() };
  }

  reset() {
    if (!this.enabled) throw new Error('reset() on disabled guard');
    this._init();
  }

  _deny(reason) {
    this.denials += 1;
    return { admitted: false, reason };
  }

  _admit() {
    this.admissions += 1;
    return { admitted: true, reason: null };
  }

  noteRecord(input) {
    exactKeys(input, ['direction', 'contentType', 'innerContentType',
      'legacyVersion', 'fragmentLength', 'protectionLevel',
      'handshakeComplete', 'initialClientHello', 'ccsValue'],
    'noteRecord input');
    const { direction, contentType, innerContentType, legacyVersion,
      fragmentLength, protectionLevel, handshakeComplete,
      initialClientHello, ccsValue } = input;
    const nullableInt = (v) => v === null || Number.isInteger(v);
    if (typeof direction !== 'string' ||
        typeof protectionLevel !== 'string' ||
        !Number.isInteger(contentType) ||
        !nullableInt(innerContentType) ||
        !Number.isInteger(legacyVersion) ||
        !Number.isInteger(fragmentLength) || fragmentLength < 0 ||
        typeof handshakeComplete !== 'boolean' ||
        typeof initialClientHello !== 'boolean' ||
        !nullableInt(ccsValue)) {
      throw new TypeError('noteRecord fields have invalid types');
    }
    if (!this.enabled) return { admitted: true, reason: null };

    if (!DIRECTIONS.has(direction)) return this._deny('unknown-direction');
    if (!OUTER_TYPES.has(contentType)) {
      return this._deny('unknown-content-type');
    }
    if (!PROTECTION.has(protectionLevel)) {
      return this._deny('unknown-protection-level');
    }
    const st = this.dir[direction];
    const encrypted = protectionLevel !== 'plaintext';

    if (contentType === CCS) {
      if (!this.allowMiddleboxCcs) return this._deny('ccs-not-allowed');
      if (encrypted) return this._deny('ccs-encrypted');
      if (innerContentType !== null) {
        return this._deny('inner-type-on-plaintext');
      }
      if (initialClientHello) return this._deny('initial-hello-invalid');
      if (legacyVersion !== VERSION_TLS12) {
        return this._deny('version-invalid');
      }
      if (fragmentLength !== 1) return this._deny('ccs-length-invalid');
      if (ccsValue !== 1) return this._deny('ccs-value-invalid');
      if (st.completeSeen && !handshakeComplete) {
        return this._deny('phase-regressed');
      }
      if (handshakeComplete) {
        return this._deny('ccs-after-handshake-complete');
      }
      if (st.ccsSeen) return this._deny('ccs-duplicate');
      if (!st.plaintextHandshakeSeen) {
        return this._deny('ccs-before-first-hello');
      }
      st.records += 1;
      st.bytes += fragmentLength;
      st.ccsSeen = true;
      this.plaintextRecords += 1;
      this.ccsRecords += 1;
      return this._admit();
    }

    if (ccsValue !== null) return this._deny('non-ccs-with-ccs-value');
    if (encrypted) {
      if (contentType !== APP_DATA) {
        return this._deny('outer-not-application-data');
      }
      if (innerContentType === null) {
        return this._deny('missing-inner-type');
      }
      if (!INNER_TYPES.has(innerContentType)) {
        return this._deny('unknown-inner-content-type');
      }
    } else {
      if (innerContentType !== null) {
        return this._deny('inner-type-on-plaintext');
      }
      if (contentType === APP_DATA) {
        return this._deny('plaintext-application-data');
      }
    }
    if (initialClientHello &&
        (encrypted || contentType !== HANDSHAKE)) {
      return this._deny('initial-hello-invalid');
    }
    if (legacyVersion === VERSION_TLS10) {
      if (!initialClientHello) return this._deny('version-invalid');
      if (!this.allowLegacyInitialVersion) {
        return this._deny('legacy-version-not-allowed');
      }
    } else if (legacyVersion !== VERSION_TLS12) {
      return this._deny('version-invalid');
    }
    if (st.completeSeen && !handshakeComplete) {
      return this._deny('phase-regressed');
    }
    if (handshakeComplete) {
      if (protectionLevel !== 'application') {
        return this._deny('protection-phase-invalid');
      }
    } else if (protectionLevel === 'application') {
      return this._deny('protection-phase-invalid');
    }
    if (protectionLevel === 'early' && innerContentType !== APP_DATA) {
      return this._deny('inner-protection-mismatch');
    }
    if (protectionLevel === 'handshake' &&
        innerContentType === APP_DATA) {
      return this._deny('inner-protection-mismatch');
    }
    const limit = encrypted ? MAX_CIPHERTEXT : MAX_PLAINTEXT;
    if (fragmentLength > limit) return this._deny('fragment-too-large');
    const effective = encrypted ? innerContentType : contentType;
    if (fragmentLength === 0) {
      if (effective !== APP_DATA) {
        return this._deny('zero-length-fragment');
      }
      if (!this.allowZeroLengthAppData) {
        return this._deny('zero-length-app-data-not-allowed');
      }
    }
    if (initialClientHello && st.records > 0) {
      return this._deny('initial-hello-not-first');
    }

    st.records += 1;
    st.bytes += fragmentLength;
    if (handshakeComplete) st.completeSeen = true;
    if (!encrypted && contentType === HANDSHAKE) {
      st.plaintextHandshakeSeen = true;
    }
    if (initialClientHello) st.initialHelloSeen = true;
    if (encrypted) this.encryptedRecords += 1;
    else this.plaintextRecords += 1;
    if (fragmentLength === 0 && effective === APP_DATA) {
      this.zeroLengthAppData += 1;
    }
    return this._admit();
  }

  snapshot() {
    const s = this.dir.sent;
    const r = this.dir.received;
    return {
      enabled: this.enabled,
      admissions: this.admissions,
      denials: this.denials,
      recordsSent: s.records,
      recordsReceived: r.records,
      bytesSent: s.bytes,
      bytesReceived: r.bytes,
      plaintextRecords: this.plaintextRecords,
      encryptedRecords: this.encryptedRecords,
      ccsRecords: this.ccsRecords,
      zeroLengthAppData: this.zeroLengthAppData,
      ccsSent: s.ccsSeen,
      ccsReceived: r.ccsSeen,
      initialHelloSent: s.initialHelloSeen,
      initialHelloReceived: r.initialHelloSeen,
      handshakeCompleteSent: s.completeSeen,
      handshakeCompleteReceived: r.completeSeen,
    };
  }
}

export { EpochTlsRecordGuard };
