
/**
 * EpochOcspStaplingGuard — opt-in, unwired, default off.
 *
 * OCSP stapling request/response discipline for the epoch plane,
 * in the spirit of RFC 8446 section 4.2.8 (status_request),
 * RFC 6066 section 8 / RFC 6961 (status_request_v2, ocsp_multi)
 * and RFC 6960 (OCSP response status and freshness). Queued
 * neighbours own adjacent layers — extension placement
 * (night80, which only positions status_request by name),
 * certificate request (night82, asking the peer for a cert),
 * signature algorithms (night78), session tickets (nights
 * 39/64), PSK binder (night83) — but none owns the
 * request/staple binding, so a server stapling a response that
 * was never requested, stapling a type that was not offered, a
 * revoked/unknown status accepted as good, a bad signature, a
 * responder the client never listed, a stale or expired
 * response, a nonce mismatch, or a retry request that silently
 * changes the offered types/responder list would sail through
 * every other guard. This guard is that single owner: one
 * instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. Ages are caller-reported
 *   second counts. The caller reports, in wire order:
 *   noteRequest({phase, types, responderIds, extensionTypes,
 *   nonceRequested}) per ClientHello carrying status_request
 *   (phase 'initial' | 'retry' after HelloRetryRequest;
 *   types = offered CertificateStatusType values, 'ocsp' |
 *   'ocsp_multi'; responderIds = ResponderID hashes as hex,
 *   empty = any authorized responder; extensionTypes = OCSP
 *   request extension type numbers; nonceRequested = a nonce
 *   extension was included), and noteResponse({stapled,
 *   statusType, responseCount, responseBytes, certStatus,
 *   signatureValid, responderAuthorized, thisUpdateAgeSec,
 *   nextUpdateInSec, nonceMatches}) once for the server's
 *   CertificateEntry outcome (stapled false = no status
 *   extension returned; certStatus = caller's parsed OCSP
 *   cert status or null; signatureValid / responderAuthorized
 *   = caller's cryptographic checks; thisUpdateAgeSec = now
 *   minus thisUpdate, nextUpdateInSec = nextUpdate minus now
 *   or null when absent; nonceMatches = true/false, or null
 *   when no nonce is in play).
 * - Request discipline: allowStapling (default true) gates any
 *   request. One initial request, at most one retry, and the
 *   retry must carry the identical type set and identical
 *   responder-id list (same order, case-insensitive) — the
 *   offer does not change across HelloRetryRequest. 1..2
 *   unique known types; 'ocsp_multi' additionally requires
 *   allowMulti (default false). At most maxResponderIds
 *   (default 8) unique non-empty even-length hex responder
 *   ids of at most maxResponderIdBytes (default 64) each. At
 *   most maxExtensions (default 8) unique extension types,
 *   each in [0,65535].
 * - Response discipline: at most one response. Stapling
 *   without a request is unsolicited and denied; no request
 *   and no staple is the plain legacy outcome and admitted.
 *   requireStapling (default false) makes a requested staple
 *   mandatory. A staple must use an offered type, carry
 *   1..maxResponseBytes (default 65536) bytes, and a response
 *   count of exactly 1 for 'ocsp' or 1..maxResponses
 *   (default 8) for 'ocsp_multi'. certStatus 'revoked' is
 *   always denied; 'unknown' is denied when requireGood
 *   (default true). Signature must verify and the responder
 *   must be authorized (and, when the client listed responder
 *   ids, be one of them — that match is folded into
 *   responderAuthorized by the caller). Freshness:
 *   thisUpdateAgeSec must not exceed maxAgeSec (default
 *   86400); a present nextUpdate must still be in the future.
 *   A requested nonce must match; an unrequested nonce match
 *   claim is spurious. A non-stapled outcome must report the
 *   canonical empty fields (null type/status, zero counts,
 *   false flags, null ages/nonce) so nothing half-stapled
 *   slips through.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a responder id.
 *
 * Caller contract: report the real offered types, responder
 * ids and parsed response fields from the wire, verify the
 * OCSP signature and responder authorization cryptographically
 * yourself, and abort on any denial. The guard parses no
 * wire, fetches no OCSP response, validates no certificate
 * chain, sends no alert; fictional reports give a fictional
 * verdict.
 *
 * Non-claims: not extension placement (night80), not
 * certificate request (night82), not revocation-list
 * management, not ticket/PSK resumption (nights 39/64/83),
 * no WAN/NAT/public-network claim (all evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const DEFAULTS = {
  allowStapling: true,
  allowMulti: false,
  requireStapling: false,
  requireGood: true,
  maxResponderIds: 8,
  maxResponderIdBytes: 64,
  maxExtensions: 8,
  maxResponseBytes: 65536,
  maxResponses: 8,
  maxAgeSec: 86400,
};
const LIMITS = {
  maxResponderIds: [0, 64],
  maxResponderIdBytes: [1, 512],
  maxExtensions: [0, 64],
  maxResponseBytes: [1, 1048576],
  maxResponses: [1, 64],
  maxAgeSec: [0, 2592000],
};
const BOOLS = ['allowStapling', 'allowMulti', 'requireStapling', 'requireGood'];
const TYPES = new Set(['ocsp', 'ocsp_multi']);
const STATUSES = new Set(['good', 'revoked', 'unknown']);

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

function isHex(s) {
  return typeof s === 'string' && s.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(s);
}

class EpochOcspStaplingGuard {
  #enabled;
  #opts;
  #request = null; // { types:Set, responderIds:string[], nonceRequested }
  #retryRequested = false;
  #response = null; // { stapled:boolean }
  #admissions = 0;
  #denials = 0;

  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!['enabled', ...BOOLS, ...Object.keys(LIMITS)].includes(k)) {
        throw new TypeError(`unknown option: ${k}`);
      }
    }
    this.#enabled = options.enabled === undefined ? false : options.enabled;
    if (typeof this.#enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.#opts = { ...DEFAULTS };
    for (const k of BOOLS) {
      if (options[k] !== undefined) {
        if (typeof options[k] !== 'boolean') throw new TypeError(`${k} must be a boolean`);
        this.#opts[k] = options[k];
      }
    }
    for (const [k, [lo, hi]] of Object.entries(LIMITS)) {
      if (options[k] !== undefined) {
        if (!Number.isInteger(options[k]) || options[k] < lo || options[k] > hi) {
          throw new TypeError(`${k} must be an integer in [${lo},${hi}]`);
        }
        this.#opts[k] = options[k];
      }
    }
  }

  #deny(reason) {
    this.#denials += 1;
    return { admitted: false, reason };
  }

  #admit() {
    this.#admissions += 1;
    return { admitted: true, reason: null };
  }

  noteRequest(input) {
    exactKeys(input, ['phase', 'types', 'responderIds', 'extensionTypes', 'nonceRequested'], 'request');
    const { phase, types, responderIds, extensionTypes, nonceRequested } = input;
    if (phase !== 'initial' && phase !== 'retry') {
      throw new TypeError("phase must be 'initial' or 'retry'");
    }
    if (!Array.isArray(types) || types.some((t) => typeof t !== 'string')) {
      throw new TypeError('types must be an array of strings');
    }
    if (!Array.isArray(responderIds) || responderIds.some((r) => typeof r !== 'string')) {
      throw new TypeError('responderIds must be an array of strings');
    }
    if (!Array.isArray(extensionTypes)
      || extensionTypes.some((n) => !Number.isInteger(n))) {
      throw new TypeError('extensionTypes must be an array of integers');
    }
    if (typeof nonceRequested !== 'boolean') {
      throw new TypeError('nonceRequested must be a boolean');
    }
    if (!this.#enabled) return { admitted: true, reason: null };

    // Fixed denial order.
    if (!this.#opts.allowStapling) return this.#deny('stapling-not-allowed');
    if (this.#response !== null) return this.#deny('request-after-response');
    if (phase === 'initial' && this.#request !== null) return this.#deny('duplicate-request');
    if (phase === 'retry' && this.#request === null) return this.#deny('retry-without-request');
    if (phase === 'retry' && this.#retryRequested) return this.#deny('duplicate-retry-request');
    if (types.length === 0) return this.#deny('types-empty');
    if (new Set(types).size !== types.length) return this.#deny('duplicate-type');
    if (types.some((t) => !TYPES.has(t))) return this.#deny('unknown-type');
    if (!this.#opts.allowMulti && types.includes('ocsp_multi')) {
      return this.#deny('multi-not-allowed');
    }
    if (responderIds.length > this.#opts.maxResponderIds) {
      return this.#deny('too-many-responder-ids');
    }
    const lowered = responderIds.map((r) => r.toLowerCase());
    for (const id of responderIds) {
      if (id.length === 0 || !isHex(id)) return this.#deny('invalid-responder-id');
      if (id.length / 2 > this.#opts.maxResponderIdBytes) {
        return this.#deny('responder-id-too-long');
      }
    }
    if (new Set(lowered).size !== lowered.length) return this.#deny('duplicate-responder-id');
    if (extensionTypes.length > this.#opts.maxExtensions) {
      return this.#deny('too-many-extensions');
    }
    if (extensionTypes.some((n) => n < 0 || n > 65535)) {
      return this.#deny('invalid-extension-type');
    }
    if (new Set(extensionTypes).size !== extensionTypes.length) {
      return this.#deny('duplicate-extension');
    }
    if (phase === 'retry') {
      const prev = this.#request;
      if (types.length !== prev.types.size || types.some((t) => !prev.types.has(t))) {
        return this.#deny('retry-type-mismatch');
      }
      if (lowered.length !== prev.responderIds.length
        || lowered.some((id, i) => id !== prev.responderIds[i])) {
        return this.#deny('retry-responder-mismatch');
      }
      if (nonceRequested !== prev.nonceRequested) return this.#deny('retry-nonce-mismatch');
      this.#retryRequested = true;
    } else {
      this.#request = { types: new Set(types), responderIds: lowered, nonceRequested };
    }
    return this.#admit();
  }

  noteResponse(input) {
    exactKeys(input, ['stapled', 'statusType', 'responseCount', 'responseBytes',
      'certStatus', 'signatureValid', 'responderAuthorized', 'thisUpdateAgeSec',
      'nextUpdateInSec', 'nonceMatches'], 'response');
    const { stapled, statusType, responseCount, responseBytes, certStatus,
      signatureValid, responderAuthorized, thisUpdateAgeSec, nextUpdateInSec,
      nonceMatches } = input;
    if (typeof stapled !== 'boolean') throw new TypeError('stapled must be a boolean');
    if (statusType !== null && typeof statusType !== 'string') {
      throw new TypeError('statusType must be a string or null');
    }
    if (!Number.isInteger(responseCount) || responseCount < 0) {
      throw new TypeError('responseCount must be a non-negative integer');
    }
    if (!Number.isInteger(responseBytes) || responseBytes < 0) {
      throw new TypeError('responseBytes must be a non-negative integer');
    }
    if (certStatus !== null && typeof certStatus !== 'string') {
      throw new TypeError('certStatus must be a string or null');
    }
    if (typeof signatureValid !== 'boolean') throw new TypeError('signatureValid must be a boolean');
    if (typeof responderAuthorized !== 'boolean') {
      throw new TypeError('responderAuthorized must be a boolean');
    }
    if (thisUpdateAgeSec !== null
      && (!Number.isInteger(thisUpdateAgeSec) || thisUpdateAgeSec < 0)) {
      throw new TypeError('thisUpdateAgeSec must be a non-negative integer or null');
    }
    if (nextUpdateInSec !== null && !Number.isInteger(nextUpdateInSec)) {
      throw new TypeError('nextUpdateInSec must be an integer or null');
    }
    if (nonceMatches !== null && typeof nonceMatches !== 'boolean') {
      throw new TypeError('nonceMatches must be a boolean or null');
    }
    if (!this.#enabled) return { admitted: true, reason: null };

    // Fixed denial order.
    if (this.#response !== null) return this.#deny('duplicate-response');
    if (stapled && this.#request === null) return this.#deny('unsolicited-staple');
    if (!stapled) {
      if (this.#request !== null && this.#opts.requireStapling) {
        return this.#deny('staple-required');
      }
      if (statusType !== null || responseCount !== 0 || responseBytes !== 0
        || certStatus !== null || signatureValid || responderAuthorized
        || thisUpdateAgeSec !== null || nextUpdateInSec !== null
        || nonceMatches !== null) {
        return this.#deny('spurious-staple-fields');
      }
    } else {
      if (statusType === null || !TYPES.has(statusType)) return this.#deny('unknown-type');
      if (!this.#request.types.has(statusType)) return this.#deny('type-not-requested');
      if (responseBytes === 0) return this.#deny('response-empty');
      if (responseBytes > this.#opts.maxResponseBytes) return this.#deny('response-too-large');
      if (responseCount === 0) return this.#deny('response-count-empty');
      if (statusType === 'ocsp' && responseCount !== 1) {
        return this.#deny('response-count-mismatch');
      }
      if (responseCount > this.#opts.maxResponses) return this.#deny('too-many-responses');
      if (certStatus === null || !STATUSES.has(certStatus)) {
        return this.#deny('unknown-cert-status');
      }
      if (certStatus === 'revoked') return this.#deny('cert-revoked');
      if (certStatus === 'unknown' && this.#opts.requireGood) {
        return this.#deny('cert-status-unknown');
      }
      if (!signatureValid) return this.#deny('signature-invalid');
      if (!responderAuthorized) return this.#deny('responder-unauthorized');
      if (thisUpdateAgeSec === null) return this.#deny('this-update-missing');
      if (thisUpdateAgeSec > this.#opts.maxAgeSec) return this.#deny('stale-response');
      if (nextUpdateInSec !== null && nextUpdateInSec <= 0) {
        return this.#deny('expired-response');
      }
      if (this.#request.nonceRequested && nonceMatches !== true) {
        return this.#deny('nonce-mismatch');
      }
      if (!this.#request.nonceRequested && nonceMatches === true) {
        return this.#deny('spurious-nonce');
      }
    }
    this.#response = { stapled };
    return this.#admit();
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#request = null;
    this.#retryRequested = false;
    this.#response = null;
    this.#admissions = 0;
    this.#denials = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      requested: this.#request !== null,
      retryRequested: this.#retryRequested,
      ocspRequested: this.#request !== null && this.#request.types.has('ocsp'),
      ocspMultiRequested: this.#request !== null && this.#request.types.has('ocsp_multi'),
      responderIdCount: this.#request === null ? 0 : this.#request.responderIds.length,
      nonceRequested: this.#request !== null && this.#request.nonceRequested,
      responseMade: this.#response !== null,
      stapled: this.#response !== null && this.#response.stapled,
      admissions: this.#admissions,
      denials: this.#denials,
    };
  }
}

export { EpochOcspStaplingGuard };
