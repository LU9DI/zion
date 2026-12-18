
/**
 * EpochRecordSizeLimitGuard — opt-in, unwired, default off.
 *
 * TLS record_size_limit discipline for the epoch plane, in
 * the spirit of RFC 8449. Queued neighbours own adjacent
 * layers — the record header and its absolute 2^14 /
 * 2^14+256 fragment caps (night87), extension presence by
 * name (night80), path-MTU/datagram size (night34), padding
 * (night50) — but none owns the negotiated per-direction
 * record-size limit, so a peer announcing a limit below the
 * RFC 8449 floor of 64 or above the TLS 1.3 ceiling of
 * 2^14+1, a server announcing in EncryptedExtensions when
 * the client never offered the extension, an announcement
 * in the wrong message for the role/direction, a second
 * announcement silently renegotiating the cap mid-
 * connection, an announcement arriving after protected
 * records already flowed, or either side then sending a
 * record larger than the cap the receiver announced would
 * pass every other guard. This guard is that single owner:
 * one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no clock, no RNG. Options: enabled (default
 *   false), role ('client' default | 'server').
 * - noteAnnouncement({direction, message, limit}):
 *   direction 'local' | 'peer' (who announced), message
 *   'client-hello' | 'encrypted-extensions' (where), limit
 *   the announced maximum record length in octets (the
 *   receiver's cap on records sent TO the announcer).
 *   The client announces only in ClientHello, the server
 *   only in EncryptedExtensions, so message must match
 *   role+direction. A server announcement is admitted only
 *   after a client announcement (no unsolicited server
 *   extension). At most one announcement per direction;
 *   none after any protected record in either direction
 *   (plaintext hello records may precede it, since the
 *   ClientHello record itself carries the offer).
 *   limit must be an integer in [64, 16385]; outside that
 *   range is denied fail-closed (a stricter local policy
 *   than clamping an over-large value).
 * - noteRecord({direction, recordLength, protectedRecord}):
 *   direction 'inbound' | 'outbound', recordLength the
 *   fragment length in octets, protectedRecord boolean.
 *   Inbound records are capped by the local announcement
 *   (default 16385 when none), outbound records by the
 *   peer announcement (default 16385 when none): we never
 *   send past the peer's announced cap, and a peer record
 *   past our announced cap is denied. The cap applies to
 *   plaintext and protected records alike once announced;
 *   before any announcement the absolute ceiling applies.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never a limit value.
 *
 * Caller contract: report each announcement and each record
 * length honestly, in wire order, and abort on any denial.
 * The guard parses no wire, fragments nothing, sends no
 * alert; fictional reports give a fictional verdict.
 *
 * Non-claims: not the record layer (night87), not extension
 * presence (night80), not MTU (night34), not padding
 * (night50), no WAN/NAT claim (evidence is local/synthetic
 * until the external 72h canary gate, which stays Lucas's
 * call).
 */

const MIN_LIMIT = 64;
const MAX_LIMIT = 16385; // 2^14 + 1, TLS 1.3 ceiling
const ROLES = new Set(['client', 'server']);
const DIRECTIONS = new Set(['local', 'peer']);
const MESSAGES = new Set(['client-hello', 'encrypted-extensions']);
const RECORD_DIRECTIONS = new Set(['inbound', 'outbound']);
const OPTION_KEYS = ['enabled', 'role'];
const ANNOUNCE_KEYS = ['direction', 'message', 'limit'];
const RECORD_KEYS = ['direction', 'recordLength', 'protectedRecord'];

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

class EpochRecordSizeLimitGuard {
  constructor(options = {}) {
    exactKeys({ enabled: false, role: 'client', ...options }, OPTION_KEYS, 'options');
    if (options.enabled !== undefined && typeof options.enabled !== 'boolean') {
      throw new TypeError('options.enabled must be a boolean');
    }
    if (options.role !== undefined && !ROLES.has(options.role)) {
      throw new TypeError("options.role must be 'client' or 'server'");
    }
    this.enabled = options.enabled === true;
    this.role = options.role === undefined ? 'client' : options.role;
    this._init();
  }

  _init() {
    this.admissions = 0;
    this.denials = 0;
    this.localLimit = null;
    this.peerLimit = null;
    this.clientAnnounced = false;
    this.serverAnnounced = false;
    this.protectedSeen = false;
    this.inboundRecords = 0;
    this.outboundRecords = 0;
    this.maxInboundLength = 0;
    this.maxOutboundLength = 0;
  }

  reset() {
    if (!this.enabled) {
      throw new Error('reset() on a disabled EpochRecordSizeLimitGuard');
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

  // Who announced: 'client' | 'server', from role + direction.
  _announcer(direction) {
    if (direction === 'local') return this.role;
    return this.role === 'client' ? 'server' : 'client';
  }

  noteAnnouncement(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    exactKeys(event, ANNOUNCE_KEYS, 'event');
    if (typeof event.direction !== 'string') {
      throw new TypeError('event.direction must be a string');
    }
    if (typeof event.message !== 'string') {
      throw new TypeError('event.message must be a string');
    }
    if (!Number.isInteger(event.limit)) {
      throw new TypeError('event.limit must be an integer');
    }
    const e = event;

    // Fixed denial order: unknown enums, message/role match,
    // duplicate, too-late, unsolicited server, limit range.
    if (!DIRECTIONS.has(e.direction)) return this._deny('unknown-direction');
    if (!MESSAGES.has(e.message)) return this._deny('unknown-message');
    const announcer = this._announcer(e.direction);
    const wantMessage =
      announcer === 'client' ? 'client-hello' : 'encrypted-extensions';
    if (e.message !== wantMessage) {
      return this._deny('announcement-message-mismatch');
    }
    if (e.direction === 'local' && this.localLimit !== null) {
      return this._deny('duplicate-local-announcement');
    }
    if (e.direction === 'peer' && this.peerLimit !== null) {
      return this._deny('duplicate-peer-announcement');
    }
    if (this.protectedSeen) return this._deny('announcement-too-late');
    if (announcer === 'server' && !this.clientAnnounced) {
      return this._deny('unsolicited-server-announcement');
    }
    if (e.limit < MIN_LIMIT) return this._deny('limit-below-minimum');
    if (e.limit > MAX_LIMIT) return this._deny('limit-above-maximum');

    if (e.direction === 'local') this.localLimit = e.limit;
    else this.peerLimit = e.limit;
    if (announcer === 'client') this.clientAnnounced = true;
    else this.serverAnnounced = true;
    return this._admit();
  }

  noteRecord(event) {
    if (!this.enabled) return { admitted: true, reason: null };
    exactKeys(event, RECORD_KEYS, 'event');
    if (typeof event.direction !== 'string') {
      throw new TypeError('event.direction must be a string');
    }
    if (!Number.isInteger(event.recordLength)) {
      throw new TypeError('event.recordLength must be an integer');
    }
    if (typeof event.protectedRecord !== 'boolean') {
      throw new TypeError('event.protectedRecord must be a boolean');
    }
    const e = event;

    if (!RECORD_DIRECTIONS.has(e.direction)) {
      return this._deny('unknown-record-direction');
    }
    if (e.recordLength < 0) return this._deny('negative-record-length');
    const cap =
      e.direction === 'inbound'
        ? this.localLimit === null
          ? MAX_LIMIT
          : this.localLimit
        : this.peerLimit === null
          ? MAX_LIMIT
          : this.peerLimit;
    if (e.recordLength > cap) {
      return this._deny(
        e.direction === 'inbound'
          ? 'inbound-record-too-large'
          : 'outbound-record-too-large',
      );
    }

    if (e.protectedRecord) this.protectedSeen = true;
    if (e.direction === 'inbound') {
      this.inboundRecords += 1;
      if (e.recordLength > this.maxInboundLength) {
        this.maxInboundLength = e.recordLength;
      }
    } else {
      this.outboundRecords += 1;
      if (e.recordLength > this.maxOutboundLength) {
        this.maxOutboundLength = e.recordLength;
      }
    }
    return this._admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admissions: this.admissions,
      denials: this.denials,
      localAnnounced: this.localLimit !== null,
      peerAnnounced: this.peerLimit !== null,
      clientAnnounced: this.clientAnnounced,
      serverAnnounced: this.serverAnnounced,
      protectedSeen: this.protectedSeen,
      inboundRecords: this.inboundRecords,
      outboundRecords: this.outboundRecords,
      maxInboundLength: this.maxInboundLength,
      maxOutboundLength: this.maxOutboundLength,
    };
  }
}

export { EpochRecordSizeLimitGuard };
