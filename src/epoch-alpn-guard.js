
/**
 * EpochAlpnGuard — opt-in, unwired, default off.
 *
 * Client-side ALPN negotiation discipline for the epoch plane,
 * in the spirit of RFC 7301 (ALPN), RFC 8446 section 4.2.1 /
 * 9.2 (extension rules) and RFC 9001 section 8.1 (ALPN is
 * mandatory for QUIC-style transports and the selected
 * protocol must be one the client offered). Queued neighbours
 * own adjacent disciplines — negotiation (night42) pins
 * version/capability agreement against downgrade,
 * transport-parameter (night61) admits the advertised
 * parameter set, early-data and session-ticket own 0-RTT /
 * resumption state, hello-retry (night75) owns the retry
 * sequence — but none owns the ALPN offer/select sequence
 * itself, so a server selecting a protocol the client never
 * offered, selecting twice (duplicate extension), selecting
 * an empty or over-long name, omitting the selection where
 * the transport requires one, or resuming a session under a
 * different protocol than the one originally negotiated
 * would sail through every other guard. This guard is that
 * single owner: one instance per connection attempt.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in
 *   order: noteOffer({protocols}) with the client's offered
 *   protocol names in preference order, then exactly one of
 *   noteSelection({protocol}) for the server's selected
 *   name or noteNoSelection() when the server sent no ALPN
 *   extension (or the no_application_protocol alert), and
 *   optionally checkResumption({protocol}) with the
 *   protocol bound to a resumption ticket / early-data
 *   context (null when none was bound).
 * - Protocol names are opaque, case-sensitive byte strings
 *   (RFC 7301: comparison is exact); the guard stores the
 *   offered set and the selected name only to compare, and
 *   snapshot() exposes counts/flags only — never names.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order per call (see
 *   code): a second offer, an empty / over-large /
 *   duplicate / empty-named / over-long-named offer, a
 *   selection before any offer, a second selection (even
 *   repeating the same name — a duplicate extension is
 *   fatal in TLS), a selection after a noted absence, an
 *   empty / over-long (>255 bytes) / non-printable /
 *   never-offered selection, an absence where
 *   requireSelection (default true) demands a selection, a
 *   resumption check before the outcome is known, and a
 *   resumption protocol that differs from (or appears
 *   without / vanishes against) the negotiated outcome are
 *   all denied and change no state, so the caller aborts
 *   the handshake instead of improvising. Server preference
 *   is legal: selecting any offered name, not only the
 *   client's first choice, is admitted and the verdict
 *   carries its preference rank (0-based index).
 * - Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. Offered names containing
 *   non-printable or space characters are a caller bug and
 *   throw; the same bytes arriving as a server selection
 *   are a peer violation and are denied, not thrown.
 *   reset() restores the initial state (throws when
 *   disabled).
 *
 * Caller contract: report the real, authenticated offered
 * list and selected name from the handshake transcript and
 * abort on any denial. The guard parses no wire, sends no
 * alert, and verifies no transcript hash; fictional reports
 * give a fictional verdict.
 *
 * Non-claims: not version/capability negotiation, not
 * transport-parameter admission, not early-data replay or
 * ticket validation, no WAN/NAT/public-network claim (all
 * evidence is local/synthetic until the external 72h canary
 * gate, which stays Lucas's call).
 */

const DEFAULTS = { maxOffered: 8, requireSelection: true };
const LIMITS = { maxOffered: [1, 32] };
const MAX_NAME_BYTES = 255; // RFC 7301: opaque<1..255>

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
// Printable ASCII excluding space: a conservative token shape
// for locally configured names. Peer names failing this are
// denied by the caller of this helper, not thrown.
function isTokenName(s) {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

class EpochAlpnGuard {
  #enabled;
  #cfg;
  #offered; // null | string[] in preference order
  #selected; // null | string
  #noSelection;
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
    if (options.requireSelection !== undefined) {
      if (typeof options.requireSelection !== 'boolean') {
        throw new TypeError('requireSelection must be a boolean');
      }
      this.#cfg.requireSelection = options.requireSelection;
    }
    this.#clear();
  }

  #clear() {
    this.#offered = null;
    this.#selected = null;
    this.#noSelection = false;
    this.#counters = {
      offers: 0, selections: 0, noSelections: 0,
      resumptionChecks: 0, denials: 0,
    };
  }

  #deny(reason) {
    this.#counters.denials += 1;
    return { admitted: false, reason };
  }

  noteOffer(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteOffer input must be an object');
    exactKeys(input, ['protocols'], 'noteOffer input');
    if (!Array.isArray(input.protocols)) {
      throw new TypeError('protocols must be an array');
    }
    for (const p of input.protocols) {
      if (typeof p !== 'string') throw new TypeError('protocols entries must be strings');
      if (p.length > 0 && p.length <= MAX_NAME_BYTES && !isTokenName(p)) {
        throw new TypeError('protocols entries must be printable ASCII without spaces');
      }
    }
    const protocols = input.protocols;
    if (this.#offered !== null) return this.#deny('already-offered');
    if (protocols.length === 0) return this.#deny('offer-empty');
    if (protocols.length > this.#cfg.maxOffered) return this.#deny('offer-too-large');
    if (protocols.some((p) => p.length === 0)) return this.#deny('offer-name-empty');
    if (protocols.some((p) => p.length > MAX_NAME_BYTES)) {
      return this.#deny('offer-name-too-long');
    }
    if (new Set(protocols).size !== protocols.length) {
      return this.#deny('duplicate-offer');
    }
    this.#offered = [...protocols];
    this.#counters.offers += 1;
    return { admitted: true, offeredCount: protocols.length };
  }

  noteSelection(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteSelection input must be an object');
    exactKeys(input, ['protocol'], 'noteSelection input');
    if (typeof input.protocol !== 'string') {
      throw new TypeError('protocol must be a string');
    }
    const protocol = input.protocol;
    if (this.#offered === null) return this.#deny('no-offer');
    if (this.#selected !== null) return this.#deny('already-selected');
    if (this.#noSelection) return this.#deny('already-no-selection');
    if (protocol.length === 0) return this.#deny('empty-selection');
    if (protocol.length > MAX_NAME_BYTES) return this.#deny('selection-too-long');
    if (!isTokenName(protocol)) return this.#deny('selection-invalid-characters');
    const rank = this.#offered.indexOf(protocol);
    if (rank === -1) return this.#deny('selection-not-offered');
    this.#selected = protocol;
    this.#counters.selections += 1;
    return { admitted: true, preferenceRank: rank };
  }

  noteNoSelection(input = {}) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteNoSelection input must be an object');
    exactKeys(input, [], 'noteNoSelection input');
    if (this.#offered === null) return this.#deny('no-offer');
    if (this.#selected !== null) return this.#deny('already-selected');
    if (this.#noSelection) return this.#deny('already-no-selection');
    if (this.#cfg.requireSelection) return this.#deny('selection-required');
    this.#noSelection = true;
    this.#counters.noSelections += 1;
    return { admitted: true };
  }

  checkResumption(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('checkResumption input must be an object');
    exactKeys(input, ['protocol'], 'checkResumption input');
    if (input.protocol !== null && typeof input.protocol !== 'string') {
      throw new TypeError('protocol must be a string or null');
    }
    const protocol = input.protocol;
    if (this.#offered === null) return this.#deny('no-offer');
    if (this.#selected === null && !this.#noSelection) {
      return this.#deny('selection-pending');
    }
    if (this.#selected !== null) {
      if (protocol === null) return this.#deny('resumption-missing-protocol');
      if (protocol !== this.#selected) return this.#deny('resumption-mismatch');
    } else if (protocol !== null) {
      return this.#deny('resumption-unexpected-protocol');
    }
    this.#counters.resumptionChecks += 1;
    return { admitted: true };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#clear();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      requireSelection: this.#cfg.requireSelection,
      offered: this.#offered !== null,
      offeredCount: this.#offered === null ? 0 : this.#offered.length,
      selected: this.#selected !== null,
      noSelection: this.#noSelection,
      counters: { ...this.#counters },
    };
  }
}

export { EpochAlpnGuard };
