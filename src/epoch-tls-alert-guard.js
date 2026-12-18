
/**
 * EpochTlsAlertGuard — opt-in, unwired, default off.
 *
 * TLS 1.3 alert discipline for the epoch plane, in the spirit
 * of RFC 8446 section 6 (alert protocol) and section 6.1
 * (closure alerts). Queued neighbours own adjacent layers —
 * Finished (night85), key schedule (night79), QUIC
 * CONNECTION_CLOSE (EpochConnectionCloseGuard), stateless
 * reset, handshake-done (night70) — but none owns the TLS
 * alert itself, so a warning-level fatal error, a fatal
 * close_notify, an unknown or legacy/reserved description
 * code, application data after close_notify in the same
 * direction, a second alert after a fatal one, an alert
 * under the wrong protection level for the handshake phase,
 * user_canceled not followed by close_notify, or a "clean"
 * transport close with no close_notify ever received (the
 * truncation shape) would pass every other guard. This
 * guard is that single owner: one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no clock, no RNG. The caller reports, in wire
 *   order: noteAlert({direction, level, description,
 *   protectionLevel, handshakeComplete}), noteData({direction,
 *   bytes}) for application-data records, and finally
 *   noteTransportClose({clean}). direction = 'sent' |
 *   'received'; level = 1 (warning) | 2 (fatal); description
 *   = numeric AlertDescription code; protectionLevel =
 *   'plaintext' | 'handshake' | 'early' | 'application';
 *   handshakeComplete = whether the handshake had completed
 *   when the alert crossed; clean = caller claims an orderly
 *   (non-truncated) close.
 * - Level binding (RFC 8446 s6): close_notify (0) and
 *   user_canceled (90) are warning; every other description
 *   is fatal. Unknown codes are denied, as are legacy /
 *   reserved codes (21 decryption_failed, 30
 *   decompression_failure, 60 export_restriction, 100
 *   no_renegotiation) unless allowLegacyDescriptions.
 *   allowUserCanceled (default true) can forbid code 90.
 * - Protection binding: before handshake completion an alert
 *   may be 'plaintext' (e.g. handshake_failure answering a
 *   ClientHello) or 'handshake', never 'early'/'application';
 *   after completion only 'application'.
 *   requireEncryptedAlerts (default false) additionally
 *   forbids 'plaintext' pre-completion. Once completion has
 *   been reported it may not regress.
 * - Terminal discipline: a fatal alert in either direction
 *   ends everything — no further alert or data. After
 *   close_notify in one direction, the only further alert
 *   admitted is the peer's answering close_notify in the
 *   other direction (half-close: data may still arrive from
 *   the peer until its own close_notify, but no data may
 *   follow close_notify in the same direction).
 *   user_canceled must be followed, in the same direction,
 *   by close_notify before any other alert, and no data may
 *   follow it in that direction.
 * - Closure: noteTransportClose({clean:true}) is admitted
 *   only if a close_notify was received (otherwise the
 *   stream may have been truncated); an abrupt close is
 *   always recordable. After transport close, alerts and
 *   data are denied. Exactly one transport close.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a description code.
 *
 * Caller contract: report the real alert fields and data /
 * close events from the wire and abort on any denial. The
 * guard parses no wire, decrypts nothing, sends no alert;
 * fictional reports give a fictional verdict.
 *
 * Non-claims: not QUIC CONNECTION_CLOSE, not Finished
 * (night85), not key schedule (night79), no WAN/NAT claim
 * (evidence is local/synthetic until the external 72h
 * canary gate, which stays Lucas's call).
 */

const DEFAULTS = {
  allowLegacyDescriptions: false,
  allowUserCanceled: true,
  requireEncryptedAlerts: false,
};
const BOOLS = Object.keys(DEFAULTS);
const DIRECTIONS = new Set(['sent', 'received']);
const PROTECTION = new Set(['plaintext', 'handshake', 'early', 'application']);
const CLOSE_NOTIFY = 0;
const USER_CANCELED = 90;
const WARNING_CODES = new Set([CLOSE_NOTIFY, USER_CANCELED]);
const LEGACY_CODES = new Set([21, 30, 60, 100]);
// RFC 8446 s6.2 AlertDescription registry (incl. legacy codes,
// which are recognised here and then gated separately).
const KNOWN_CODES = new Set([
  0, 10, 20, 21, 22, 30, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50,
  51, 60, 70, 71, 80, 86, 90, 100, 109, 110, 111, 112, 113, 114,
  115, 116, 120,
]);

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

class EpochTlsAlertGuard {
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
    this.alertsSent = 0;
    this.alertsReceived = 0;
    this.dataEvents = 0;
    this.dataBytes = 0;
    this.sentCloseNotify = false;
    this.receivedCloseNotify = false;
    this.sentUserCanceled = false;
    this.receivedUserCanceled = false;
    this.fatalSeen = false;
    this.handshakeCompleteSeen = false;
    this.transportClosed = false;
    this.cleanClose = false;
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

  noteAlert(input) {
    exactKeys(input, ['direction', 'level', 'description',
      'protectionLevel', 'handshakeComplete'], 'noteAlert input');
    const { direction, level, description, protectionLevel,
      handshakeComplete } = input;
    if (typeof direction !== 'string' ||
        typeof protectionLevel !== 'string' ||
        !Number.isInteger(level) ||
        !Number.isInteger(description) ||
        typeof handshakeComplete !== 'boolean') {
      throw new TypeError('noteAlert fields have invalid types');
    }
    if (!this.enabled) return { admitted: true, reason: null };

    if (this.transportClosed) return this._deny('transport-closed');
    if (!DIRECTIONS.has(direction)) return this._deny('unknown-direction');
    if (level !== 1 && level !== 2) return this._deny('unknown-level');
    if (!KNOWN_CODES.has(description)) {
      return this._deny('unknown-description');
    }
    if (LEGACY_CODES.has(description) && !this.allowLegacyDescriptions) {
      return this._deny('legacy-description');
    }
    if (description === USER_CANCELED && !this.allowUserCanceled) {
      return this._deny('user-canceled-not-allowed');
    }
    const wantLevel = WARNING_CODES.has(description) ? 1 : 2;
    if (level !== wantLevel) return this._deny('level-mismatch');
    if (!PROTECTION.has(protectionLevel)) {
      return this._deny('unknown-protection-level');
    }
    if (this.handshakeCompleteSeen && !handshakeComplete) {
      return this._deny('phase-regressed');
    }
    if (handshakeComplete) {
      if (protectionLevel !== 'application') {
        return this._deny('protection-level-invalid');
      }
    } else if (protectionLevel === 'early' ||
               protectionLevel === 'application' ||
               (protectionLevel === 'plaintext' &&
                this.requireEncryptedAlerts)) {
      return this._deny('protection-level-invalid');
    }
    if (this.fatalSeen) return this._deny('alert-after-fatal');
    const sameClose = direction === 'sent'
      ? this.sentCloseNotify : this.receivedCloseNotify;
    const otherClose = direction === 'sent'
      ? this.receivedCloseNotify : this.sentCloseNotify;
    if (sameClose) return this._deny('duplicate-close-notify');
    if (otherClose && description !== CLOSE_NOTIFY) {
      return this._deny('alert-after-close-notify');
    }
    const sameCanceled = direction === 'sent'
      ? this.sentUserCanceled : this.receivedUserCanceled;
    if (description === USER_CANCELED && sameCanceled) {
      return this._deny('duplicate-user-canceled');
    }
    if (sameCanceled && description !== CLOSE_NOTIFY) {
      return this._deny('close-notify-required-after-cancel');
    }

    if (handshakeComplete) this.handshakeCompleteSeen = true;
    if (direction === 'sent') this.alertsSent += 1;
    else this.alertsReceived += 1;
    if (description === CLOSE_NOTIFY) {
      if (direction === 'sent') this.sentCloseNotify = true;
      else this.receivedCloseNotify = true;
    } else if (description === USER_CANCELED) {
      if (direction === 'sent') this.sentUserCanceled = true;
      else this.receivedUserCanceled = true;
    } else {
      this.fatalSeen = true;
    }
    return this._admit();
  }

  noteData(input) {
    exactKeys(input, ['direction', 'bytes'], 'noteData input');
    const { direction, bytes } = input;
    if (typeof direction !== 'string' ||
        !Number.isInteger(bytes) || bytes <= 0) {
      throw new TypeError('noteData fields have invalid types');
    }
    if (!this.enabled) return { admitted: true, reason: null };

    if (this.transportClosed) return this._deny('transport-closed');
    if (!DIRECTIONS.has(direction)) return this._deny('unknown-direction');
    if (this.fatalSeen) return this._deny('data-after-fatal');
    const sameClose = direction === 'sent'
      ? this.sentCloseNotify : this.receivedCloseNotify;
    if (sameClose) return this._deny('data-after-close-notify');
    const sameCanceled = direction === 'sent'
      ? this.sentUserCanceled : this.receivedUserCanceled;
    if (sameCanceled) return this._deny('data-after-user-canceled');

    this.dataEvents += 1;
    this.dataBytes += bytes;
    return this._admit();
  }

  noteTransportClose(input) {
    exactKeys(input, ['clean'], 'noteTransportClose input');
    if (typeof input.clean !== 'boolean') {
      throw new TypeError('clean must be boolean');
    }
    if (!this.enabled) return { admitted: true, reason: null };

    if (this.transportClosed) return this._deny('duplicate-transport-close');
    if (input.clean && !this.receivedCloseNotify) {
      return this._deny('clean-close-without-close-notify');
    }
    this.transportClosed = true;
    this.cleanClose = input.clean;
    return this._admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admissions: this.admissions,
      denials: this.denials,
      alertsSent: this.alertsSent,
      alertsReceived: this.alertsReceived,
      dataEvents: this.dataEvents,
      dataBytes: this.dataBytes,
      sentCloseNotify: this.sentCloseNotify,
      receivedCloseNotify: this.receivedCloseNotify,
      sentUserCanceled: this.sentUserCanceled,
      receivedUserCanceled: this.receivedUserCanceled,
      fatalSeen: this.fatalSeen,
      handshakeCompleteSeen: this.handshakeCompleteSeen,
      transportClosed: this.transportClosed,
      cleanClose: this.cleanClose,
      fullyClosed: this.sentCloseNotify && this.receivedCloseNotify,
    };
  }
}

export { EpochTlsAlertGuard };
