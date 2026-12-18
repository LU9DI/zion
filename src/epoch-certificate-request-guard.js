
/**
 * EpochCertificateRequestGuard — opt-in, unwired, default off.
 *
 * Client-authentication (CertificateRequest) discipline for the
 * epoch plane, in the spirit of RFC 8446 section 4.3.2 (and
 * post-handshake authentication, section 4.6.2). Queued
 * neighbours own adjacent layers — extension placement
 * (night80, which only positions a certificate-request message
 * by name), signature schemes for the server's Certificate /
 * CertificateVerify (night78, whose manifest explicitly leaves
 * client-certificate / CertificateRequest unowned), key
 * schedule (night79) — but none owns the request/response
 * binding, so a second handshake CertificateRequest, a
 * handshake request with a non-empty context, a post-handshake
 * request before the handshake finished or reusing a context,
 * a request without the mandatory signature_algorithms
 * extension, an authority list claimed but empty (or counted
 * without its extension), a response to a context never
 * requested or out of order, a certificate without
 * CertificateVerify (or the reverse), or a certificate whose
 * issuer matches none of the requested authorities would sail
 * through every other guard. This guard is that single owner:
 * one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in wire
 *   order: noteRequest({phase, context, extensions,
 *   authorityCount, oidFilterCount}) per CertificateRequest
 *   (phase 'handshake' | 'post-handshake'; context = the
 *   certificate_request_context as hex, '' when empty;
 *   extensions = extension names present; counts = entries in
 *   certificate_authorities / oid_filters, 0 when absent),
 *   noteResponse({context, certificatePresent,
 *   certificateVerifyPresent, authorityMatched}) per client
 *   Certificate flight answering a request, and
 *   noteHandshakeComplete() once the handshake finished.
 * - Request discipline: at most one handshake request, only
 *   before completion, with an empty context (RFC 8446);
 *   post-handshake requests only after completion, only when
 *   allowPostHandshake (default true), with a non-empty,
 *   even-length hex context of at most maxContextBytes
 *   (default 255), unique across the connection (compared
 *   case-insensitively). At most maxRequests requests total
 *   (default 8) and maxOutstanding unanswered (default 2).
 * - Extension discipline: only signature_algorithms
 *   (mandatory), signature_algorithms_cert,
 *   certificate_authorities and oid_filters are admitted, no
 *   duplicates, unknown names denied fail-closed. Counts must
 *   agree with presence: a present authorities/oid_filters
 *   extension carries 1..maxAuthorities (default 32) /
 *   1..maxOidFilters (default 16) entries; an absent one
 *   carries exactly 0.
 * - Response discipline: answers the oldest outstanding
 *   request (FIFO); unknown or out-of-order contexts denied.
 *   CertificateVerify is present exactly when a certificate
 *   is; requireCertificate (default false) makes an empty
 *   Certificate a denial. When the request listed authorities
 *   and a certificate is presented, authorityMatched must be
 *   true; claiming a match with no certificate or no
 *   authority list is denied as spurious.
 * - noteHandshakeComplete is admitted once, and not while a
 *   handshake request is still unanswered.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a context.
 *
 * Caller contract: report the real CertificateRequest fields,
 * the real client flight and whether the presented chain's
 * issuer matched the requested authorities, and abort on any
 * denial. The guard parses no wire, validates no chain,
 * signature or OID, sends no alert; fictional reports give a
 * fictional verdict.
 *
 * Non-claims: not extension placement (night80), not server
 * signature selection (night78), not chain/SAN validation,
 * no WAN/NAT/public-network claim (all evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const DEFAULTS = {
  requireCertificate: false,
  allowPostHandshake: true,
  maxRequests: 8,
  maxOutstanding: 2,
  maxContextBytes: 255,
  maxAuthorities: 32,
  maxOidFilters: 16,
};
const LIMITS = {
  maxRequests: [1, 64],
  maxOutstanding: [1, 16],
  maxContextBytes: [1, 255],
  maxAuthorities: [1, 256],
  maxOidFilters: [1, 64],
};
const BOOLS = ['requireCertificate', 'allowPostHandshake'];
const ALLOWED_EXTENSIONS = new Set([
  'signature_algorithms',
  'signature_algorithms_cert',
  'certificate_authorities',
  'oid_filters',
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

class EpochCertificateRequestGuard {
  constructor(options = {}) {
    exactKeys(options, Object.keys(options).filter(
      (k) => k in DEFAULTS || k === 'enabled'), 'options');
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS) && k !== 'enabled') {
        throw new TypeError(`unknown option: ${k}`);
      }
    }
    if ('enabled' in options && typeof options.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.enabled = options.enabled === true;
    this.cfg = {};
    for (const k of BOOLS) {
      const v = k in options ? options[k] : DEFAULTS[k];
      if (typeof v !== 'boolean') throw new TypeError(`${k} must be a boolean`);
      this.cfg[k] = v;
    }
    for (const [k, [lo, hi]] of Object.entries(LIMITS)) {
      const v = k in options ? options[k] : DEFAULTS[k];
      if (!Number.isInteger(v) || v < lo || v > hi) {
        throw new TypeError(`${k} must be an integer in [${lo},${hi}]`);
      }
      this.cfg[k] = v;
    }
    if (this.cfg.maxOutstanding > this.cfg.maxRequests) {
      throw new TypeError('maxOutstanding must not exceed maxRequests');
    }
    this._resetState();
  }

  _resetState() {
    this.handshakeComplete = false;
    this.handshakeRequested = false;
    this.seenContexts = new Set(); // normalized post-handshake hex
    this.outstanding = []; // FIFO {phase, context, authorityCount}
    this.counters = {
      requests: 0, handshakeRequests: 0, postHandshakeRequests: 0,
      responses: 0, certificates: 0, emptyResponses: 0,
      handshakeCompletions: 0, denials: 0,
    };
  }

  reset() {
    if (!this.enabled) throw new Error('reset on disabled guard');
    this._resetState();
  }

  _deny(reason) {
    this.counters.denials += 1;
    return { admitted: false, reason };
  }

  noteRequest(input) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, ['phase', 'context', 'extensions',
      'authorityCount', 'oidFilterCount'], 'noteRequest input');
    if (typeof input.phase !== 'string' ||
        typeof input.context !== 'string' ||
        !Array.isArray(input.extensions) ||
        input.extensions.some((e) => typeof e !== 'string') ||
        !Number.isInteger(input.authorityCount) || input.authorityCount < 0 ||
        !Number.isInteger(input.oidFilterCount) || input.oidFilterCount < 0) {
      throw new TypeError('noteRequest fields have invalid types');
    }
    const { phase } = input;
    const context = input.context.toLowerCase();
    if (phase !== 'handshake' && phase !== 'post-handshake') {
      return this._deny('unknown-phase');
    }
    if (phase === 'handshake') {
      if (this.handshakeComplete) {
        return this._deny('handshake-request-after-complete');
      }
      if (this.handshakeRequested) {
        return this._deny('duplicate-handshake-request');
      }
      if (context !== '') return this._deny('handshake-context-not-empty');
    } else {
      if (!this.handshakeComplete) {
        return this._deny('post-handshake-before-complete');
      }
      if (!this.cfg.allowPostHandshake) {
        return this._deny('post-handshake-not-allowed');
      }
      if (context === '') return this._deny('post-handshake-context-empty');
      if (context.length % 2 !== 0 || !/^[0-9a-f]+$/.test(context)) {
        return this._deny('invalid-context');
      }
      if (context.length / 2 > this.cfg.maxContextBytes) {
        return this._deny('context-too-long');
      }
      if (this.seenContexts.has(context)) {
        return this._deny('duplicate-context');
      }
    }
    if (this.counters.requests >= this.cfg.maxRequests) {
      return this._deny('request-limit');
    }
    if (this.outstanding.length >= this.cfg.maxOutstanding) {
      return this._deny('too-many-outstanding');
    }
    const exts = input.extensions;
    if (new Set(exts).size !== exts.length) {
      return this._deny('duplicate-extension');
    }
    for (const e of exts) {
      if (!ALLOWED_EXTENSIONS.has(e)) return this._deny('unknown-extension');
    }
    if (!exts.includes('signature_algorithms')) {
      return this._deny('signature-algorithms-required');
    }
    const hasAuth = exts.includes('certificate_authorities');
    if (hasAuth && input.authorityCount === 0) {
      return this._deny('authorities-empty');
    }
    if (hasAuth && input.authorityCount > this.cfg.maxAuthorities) {
      return this._deny('too-many-authorities');
    }
    if (!hasAuth && input.authorityCount > 0) {
      return this._deny('authorities-without-extension');
    }
    const hasOid = exts.includes('oid_filters');
    if (hasOid && input.oidFilterCount === 0) {
      return this._deny('oid-filters-empty');
    }
    if (hasOid && input.oidFilterCount > this.cfg.maxOidFilters) {
      return this._deny('too-many-oid-filters');
    }
    if (!hasOid && input.oidFilterCount > 0) {
      return this._deny('oid-filters-without-extension');
    }
    // Admit: mutate only now.
    if (phase === 'handshake') {
      this.handshakeRequested = true;
      this.counters.handshakeRequests += 1;
    } else {
      this.seenContexts.add(context);
      this.counters.postHandshakeRequests += 1;
    }
    this.outstanding.push({
      phase, context, authorityCount: input.authorityCount,
    });
    this.counters.requests += 1;
    return { admitted: true, phase, outstanding: this.outstanding.length };
  }

  noteResponse(input) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, ['context', 'certificatePresent',
      'certificateVerifyPresent', 'authorityMatched'],
    'noteResponse input');
    if (typeof input.context !== 'string' ||
        typeof input.certificatePresent !== 'boolean' ||
        typeof input.certificateVerifyPresent !== 'boolean' ||
        typeof input.authorityMatched !== 'boolean') {
      throw new TypeError('noteResponse fields have invalid types');
    }
    if (this.outstanding.length === 0) {
      return this._deny('unsolicited-response');
    }
    const context = input.context.toLowerCase();
    const head = this.outstanding[0];
    if (context !== head.context) {
      return this._deny(this.outstanding.some((o) => o.context === context)
        ? 'response-out-of-order' : 'unknown-context');
    }
    const cert = input.certificatePresent;
    if (cert && !input.certificateVerifyPresent) {
      return this._deny('certificate-without-verify');
    }
    if (!cert && input.certificateVerifyPresent) {
      return this._deny('verify-without-certificate');
    }
    if (!cert && this.cfg.requireCertificate) {
      return this._deny('certificate-required');
    }
    if (cert && head.authorityCount > 0 && !input.authorityMatched) {
      return this._deny('authority-mismatch');
    }
    if (input.authorityMatched && (!cert || head.authorityCount === 0)) {
      return this._deny('spurious-authority-match');
    }
    this.outstanding.shift();
    this.counters.responses += 1;
    if (cert) this.counters.certificates += 1;
    else this.counters.emptyResponses += 1;
    return {
      admitted: true, certificatePresent: cert,
      outstanding: this.outstanding.length,
    };
  }

  noteHandshakeComplete(input = {}) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, [], 'noteHandshakeComplete input');
    if (this.handshakeComplete) {
      return this._deny('duplicate-handshake-complete');
    }
    if (this.outstanding.some((o) => o.phase === 'handshake')) {
      return this._deny('handshake-request-pending');
    }
    this.handshakeComplete = true;
    this.counters.handshakeCompletions += 1;
    return { admitted: true };
  }

  snapshot() {
    return {
      enabled: this.enabled,
      handshakeComplete: this.handshakeComplete,
      handshakeRequested: this.handshakeRequested,
      outstanding: this.outstanding.length,
      requireCertificate: this.cfg.requireCertificate,
      allowPostHandshake: this.cfg.allowPostHandshake,
      maxRequests: this.cfg.maxRequests,
      maxOutstanding: this.cfg.maxOutstanding,
      maxContextBytes: this.cfg.maxContextBytes,
      maxAuthorities: this.cfg.maxAuthorities,
      maxOidFilters: this.cfg.maxOidFilters,
      counters: { ...this.counters },
    };
  }
}

export { EpochCertificateRequestGuard };
