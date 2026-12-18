
/**
 * EpochTlsExtensionGuard — opt-in, unwired, default off.
 *
 * TLS 1.3 extension discipline for the epoch plane, in the
 * spirit of RFC 8446 section 4.2 (and RFC 9001 for
 * quic_transport_parameters). Queued neighbours own the
 * *values* of individual extensions — ALPN selection
 * (night77), signature algorithms (night78), transport
 * parameters (night61), hello-retry group/cookie echo
 * (night75), early-data and session-ticket admission — but
 * none owns the extension layer itself, so a duplicated
 * extension, an extension in a message where it is not
 * defined, a server selecting an extension the client never
 * offered (unsolicited, RFC 8446 4.2: abort), GREASE being
 * selected back, pre_shared_key not in last position in the
 * ClientHello (4.2.11), a PSK offer without
 * psk_key_exchange_modes (4.2.9), early_data without a PSK,
 * or a second ClientHello quietly changing its extension
 * set beyond the changes RFC 8446 4.1.2 allows would sail
 * through every other guard. This guard is that single
 * owner: one instance per connection attempt. Only
 * extension *names* cross the API — never values.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports each
 *   handshake message's complete extension list, in order:
 *   noteMessage({message, extensions}) with message one of
 *   client-hello, hello-retry-request, server-hello,
 *   encrypted-extensions, certificate-request, certificate,
 *   new-session-ticket. Extension names come from the fixed
 *   registry below; the caller maps every GREASE value
 *   (RFC 8701) to the single name 'grease'.
 * - Sequence: ClientHello first; at most one
 *   HelloRetryRequest (before ServerHello) and then exactly
 *   one second ClientHello; ServerHello once;
 *   EncryptedExtensions once after ServerHello;
 *   CertificateRequest once after EncryptedExtensions and
 *   before Certificate; Certificate once after
 *   EncryptedExtensions; NewSessionTicket repeatable (capped)
 *   after EncryptedExtensions.
 * - Placement: each registry extension is allowed only in
 *   the messages RFC 8446 table 3 defines for it (grease
 *   only in ClientHello — it must never be selected back).
 *   Unknown names are denied fail-closed: this is an
 *   allowlist for the epoch plane, stricter than RFC 8446
 *   for unknown ClientHello extensions, which a general
 *   server would ignore.
 * - No duplicates within a message (grease excepted, capped
 *   per message); per-message extension count capped.
 * - Solicitedness: extensions in ServerHello,
 *   HelloRetryRequest, EncryptedExtensions and Certificate
 *   must have been offered in the latest ClientHello (cookie
 *   in HelloRetryRequest excepted: the server introduces
 *   it). CertificateRequest is exempt — it carries server
 *   requirements, not selections — and so is
 *   NewSessionTicket, whose early_data signals future 0-RTT
 *   use of the ticket, not acceptance of this offer.
 * - Coherence: supported_versions required in ClientHello,
 *   ServerHello and HelloRetryRequest; pre_shared_key last
 *   in ClientHello and accompanied by
 *   psk_key_exchange_modes; early_data in ClientHello only
 *   with pre_shared_key, and never in the second
 *   ClientHello; cookie never in the first ClientHello;
 *   ServerHello carries key_share and/or pre_shared_key;
 *   HelloRetryRequest carries key_share and/or cookie;
 *   CertificateRequest carries signature_algorithms.
 * - Second ClientHello: its extension set (grease aside)
 *   may differ from the first only by cookie, key_share and
 *   early_data (RFC 8446 4.1.2); anything else is denied.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never extension values
 *   (none are ever received) and not even offered names.
 *
 * Caller contract: report the real, complete extension list
 * of each real handshake message and abort the handshake on
 * any denial. The guard parses no wire, inspects no
 * extension value, sends no alert; fictional reports give a
 * fictional verdict.
 *
 * Non-claims: not ALPN/signature/transport-parameter value
 * judgement, not hello-retry group or cookie echo, not
 * early-data or ticket admission, no WAN/NAT/public-network
 * claim (all evidence is local/synthetic until the external
 * 72h canary gate, which stays Lucas's call).
 */

const DEFAULTS = {
  maxExtensionsPerMessage: 32,
  maxGreasePerMessage: 4,
  maxSessionTickets: 8,
};
const LIMITS = {
  maxExtensionsPerMessage: [4, 64],
  maxGreasePerMessage: [0, 16],
  maxSessionTickets: [1, 64],
};

const MESSAGES = [
  'client-hello', 'hello-retry-request', 'server-hello',
  'encrypted-extensions', 'certificate-request', 'certificate',
  'new-session-ticket',
];

// RFC 8446 section 4.2 table 3 (+ RFC 9001), simplified to
// the extensions the epoch plane speaks. 'grease' stands for
// any RFC 8701 GREASE value.
const PLACEMENT = {
  server_name: ['client-hello', 'encrypted-extensions'],
  supported_versions: ['client-hello', 'server-hello', 'hello-retry-request'],
  supported_groups: ['client-hello', 'encrypted-extensions'],
  key_share: ['client-hello', 'server-hello', 'hello-retry-request'],
  signature_algorithms: ['client-hello', 'certificate-request'],
  signature_algorithms_cert: ['client-hello', 'certificate-request'],
  alpn: ['client-hello', 'encrypted-extensions'],
  early_data: ['client-hello', 'encrypted-extensions', 'new-session-ticket'],
  pre_shared_key: ['client-hello', 'server-hello'],
  psk_key_exchange_modes: ['client-hello'],
  cookie: ['client-hello', 'hello-retry-request'],
  certificate_authorities: ['client-hello', 'certificate-request'],
  oid_filters: ['certificate-request'],
  post_handshake_auth: ['client-hello'],
  status_request: ['client-hello', 'certificate-request', 'certificate'],
  signed_certificate_timestamp: ['client-hello', 'certificate'],
  record_size_limit: ['client-hello', 'encrypted-extensions'],
  quic_transport_parameters: ['client-hello', 'encrypted-extensions'],
  grease: ['client-hello'],
};

// Messages whose extensions are selections of ClientHello
// offers and therefore must have been solicited.
// NewSessionTicket is exempt too: its early_data extension
// signals the ticket may be used for 0-RTT later, it is not a
// selection of this connection's offer (which a
// HelloRetryRequest may have rejected and dropped).
const SOLICITED = new Set([
  'server-hello', 'hello-retry-request', 'encrypted-extensions',
  'certificate',
]);
// Extensions a second ClientHello may add/drop (RFC 8446 4.1.2).
const SECOND_HELLO_MUTABLE = new Set(['cookie', 'key_share', 'early_data']);
const NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;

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

class EpochTlsExtensionGuard {
  #enabled;
  #cfg;
  #clientHellos;
  #seen; // {hrr, serverHello, ee, cr, certificate} booleans
  #tickets;
  #offered; // Set from latest ClientHello, grease excluded
  #firstOffered; // Set from first ClientHello, grease excluded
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
    for (const k of Object.keys(DEFAULTS)) {
      if (options[k] !== undefined) {
        const [lo, hi] = LIMITS[k];
        this.#cfg[k] = intIn(options[k], k, lo, hi);
      }
    }
    this.#clear();
  }

  #clear() {
    this.#clientHellos = 0;
    this.#seen = {
      hrr: false, serverHello: false, ee: false, cr: false, certificate: false,
    };
    this.#tickets = 0;
    this.#offered = new Set();
    this.#firstOffered = new Set();
    this.#counters = { messages: 0, extensions: 0, grease: 0, denials: 0 };
  }

  #deny(reason) {
    this.#counters.denials += 1;
    return { admitted: false, reason };
  }

  // Returns a denial reason for out-of-sequence messages, else null.
  #sequenceDenial(message) {
    if (message !== 'client-hello' && this.#clientHellos === 0) {
      return 'client-hello-pending';
    }
    switch (message) {
      case 'client-hello':
        if (this.#clientHellos === 0) return null;
        if (this.#clientHellos === 1 && this.#seen.hrr && !this.#seen.serverHello) {
          return null;
        }
        return 'message-out-of-order';
      case 'hello-retry-request':
        return (!this.#seen.hrr && !this.#seen.serverHello
          && this.#clientHellos === 1) ? null : 'message-out-of-order';
      case 'server-hello':
        if (this.#seen.serverHello || this.#seen.ee) return 'message-out-of-order';
        if (this.#seen.hrr && this.#clientHellos < 2) return 'message-out-of-order';
        return null;
      case 'encrypted-extensions':
        return (this.#seen.serverHello && !this.#seen.ee)
          ? null : 'message-out-of-order';
      case 'certificate-request':
        return (this.#seen.ee && !this.#seen.cr && !this.#seen.certificate)
          ? null : 'message-out-of-order';
      case 'certificate':
        return (this.#seen.ee && !this.#seen.certificate)
          ? null : 'message-out-of-order';
      case 'new-session-ticket':
        if (!this.#seen.ee) return 'message-out-of-order';
        if (this.#tickets >= this.#cfg.maxSessionTickets) {
          return 'session-ticket-limit';
        }
        return null;
      default:
        return 'message-out-of-order'; // unreachable: enum checked earlier
    }
  }

  noteMessage(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteMessage input must be an object');
    exactKeys(input, ['message', 'extensions'], 'noteMessage input');
    const { message, extensions } = input;
    if (!MESSAGES.includes(message)) {
      throw new TypeError(`message must be one of: ${MESSAGES.join(', ')}`);
    }
    if (!Array.isArray(extensions) || extensions.length > 128
        || extensions.some((e) => typeof e !== 'string' || !NAME_RE.test(e))) {
      throw new TypeError('extensions must be an array of <=128 extension names');
    }

    const seq = this.#sequenceDenial(message);
    if (seq) return this.#deny(seq);
    if (extensions.length > this.#cfg.maxExtensionsPerMessage) {
      return this.#deny('too-many-extensions');
    }
    for (const e of extensions) {
      if (!Object.prototype.hasOwnProperty.call(PLACEMENT, e)) {
        return this.#deny('unknown-extension');
      }
    }
    for (const e of extensions) {
      if (!PLACEMENT[e].includes(message)) {
        return this.#deny('extension-not-allowed-in-message');
      }
    }
    const set = new Set(extensions.filter((e) => e !== 'grease'));
    if (set.size !== extensions.filter((e) => e !== 'grease').length) {
      return this.#deny('duplicate-extension');
    }
    const grease = extensions.length - extensions.filter((e) => e !== 'grease').length;
    if (grease > this.#cfg.maxGreasePerMessage) return this.#deny('grease-limit');
    if (SOLICITED.has(message)) {
      for (const e of set) {
        if (message === 'hello-retry-request' && e === 'cookie') continue;
        if (!this.#offered.has(e)) return this.#deny('unsolicited-extension');
      }
    }
    if (message === 'client-hello' && set.has('pre_shared_key')
        && extensions[extensions.length - 1] !== 'pre_shared_key') {
      return this.#deny('pre-shared-key-not-last');
    }
    if (['client-hello', 'server-hello', 'hello-retry-request'].includes(message)
        && !set.has('supported_versions')) {
      return this.#deny('supported-versions-missing');
    }
    if (message === 'client-hello' && set.has('pre_shared_key')
        && !set.has('psk_key_exchange_modes')) {
      return this.#deny('psk-modes-missing');
    }
    if (message === 'client-hello' && set.has('early_data')
        && !set.has('pre_shared_key')) {
      return this.#deny('early-data-without-psk');
    }
    if (message === 'client-hello' && this.#clientHellos === 1
        && set.has('early_data')) {
      return this.#deny('early-data-in-second-hello');
    }
    if (message === 'client-hello' && this.#clientHellos === 0 && set.has('cookie')) {
      return this.#deny('cookie-in-first-hello');
    }
    if (message === 'client-hello' && this.#clientHellos === 1) {
      for (const e of new Set([...set, ...this.#firstOffered])) {
        if (set.has(e) !== this.#firstOffered.has(e)
            && !SECOND_HELLO_MUTABLE.has(e)) {
          return this.#deny('second-hello-extension-changed');
        }
      }
    }
    if (message === 'server-hello' && !set.has('key_share')
        && !set.has('pre_shared_key')) {
      return this.#deny('server-hello-key-exchange-missing');
    }
    if (message === 'hello-retry-request' && !set.has('key_share')
        && !set.has('cookie')) {
      return this.#deny('hello-retry-empty');
    }
    if (message === 'certificate-request' && !set.has('signature_algorithms')) {
      return this.#deny('signature-algorithms-missing');
    }

    // Admit: mutate state.
    if (message === 'client-hello') {
      this.#clientHellos += 1;
      if (this.#clientHellos === 1) this.#firstOffered = new Set(set);
      this.#offered = new Set(set);
    } else if (message === 'hello-retry-request') this.#seen.hrr = true;
    else if (message === 'server-hello') this.#seen.serverHello = true;
    else if (message === 'encrypted-extensions') this.#seen.ee = true;
    else if (message === 'certificate-request') this.#seen.cr = true;
    else if (message === 'certificate') this.#seen.certificate = true;
    else if (message === 'new-session-ticket') this.#tickets += 1;
    this.#counters.messages += 1;
    this.#counters.extensions += extensions.length;
    this.#counters.grease += grease;
    return { admitted: true, message, extensions: extensions.length };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#clear();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      maxExtensionsPerMessage: this.#cfg.maxExtensionsPerMessage,
      maxGreasePerMessage: this.#cfg.maxGreasePerMessage,
      maxSessionTickets: this.#cfg.maxSessionTickets,
      clientHellos: this.#clientHellos,
      helloRetryRequest: this.#seen.hrr,
      serverHello: this.#seen.serverHello,
      encryptedExtensions: this.#seen.ee,
      certificateRequest: this.#seen.cr,
      certificate: this.#seen.certificate,
      sessionTickets: this.#tickets,
      offeredCount: this.#offered.size,
      pskOffered: this.#offered.has('pre_shared_key'),
      earlyDataOffered: this.#offered.has('early_data'),
      complete: this.#seen.ee,
      counters: { ...this.#counters },
    };
  }
}

export { EpochTlsExtensionGuard };
