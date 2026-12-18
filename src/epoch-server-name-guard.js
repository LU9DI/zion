
/**
 * EpochServerNameGuard — opt-in, unwired, default off.
 *
 * SNI (server_name) discipline for the epoch plane, in the
 * spirit of RFC 6066 section 3 and RFC 8446 (the extension is
 * offered in ClientHello and acknowledged, empty, in
 * EncryptedExtensions). Queued neighbours own adjacent
 * layers — extension placement/solicitedness (night80, which
 * only positions the server_name extension by name), ALPN
 * offer/select (night77), signature algorithms (night78),
 * hello-retry echo (night75) — but none owns the SNI value
 * or its routing binding, so an IP literal, a wildcard, an
 * underscore/empty-label/trailing-dot name, two host_name
 * entries, an unknown name type, a second ClientHello
 * quietly switching the requested host after HelloRetry, an
 * EncryptedExtensions acknowledgement for a name never
 * offered, or the server routing to a different virtual
 * host than the one requested would sail through every
 * other guard. Night78's manifest explicitly left
 * SNI/server_name as an unowned adjacent gap; this guard is
 * that single owner: one instance per connection attempt.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in
 *   order: noteOffer({entries}) for each ClientHello
 *   (entries = the ServerNameList as [{type, value}]; an
 *   empty list means no SNI was offered),
 *   noteHelloRetryRequest() if the server sends one (the
 *   only thing that permits a second offer),
 *   noteServerAck({present}) for EncryptedExtensions, and
 *   noteServedName({hostName}) with the virtual host the
 *   server actually routed to (hostName null = default
 *   host). Each step at most once, in that order; the ack
 *   may be skipped (present=false is the explicit skip).
 * - Offer discipline: at most maxEntries entries (default
 *   4); only type 'host_name' is admitted (unknown name
 *   types denied fail-closed — an allowlist stricter than
 *   RFC 6066, which defines no other type); at most one
 *   host_name entry; no duplicate entries. requireOffer
 *   (default false) makes an empty offer a denial.
 * - Name discipline (peer-controlled, so denials, never
 *   throws): 1..maxNameLength chars (default 253, the DNS
 *   limit without root dot); no trailing dot; labels
 *   1..63 chars, at most maxLabels (default 32), LDH only
 *   ([A-Za-z0-9-], so no underscore, wildcard, space,
 *   colon or non-ASCII — IDN must arrive as A-labels);
 *   labels neither start nor end with a hyphen; not an IP
 *   literal (dotted-quad or any all-numeric-label name, or
 *   a bracketed/colon form); single-label names denied
 *   unless allowSingleLabel. Uppercase is admitted and
 *   normalized to lowercase for every comparison (DNS is
 *   case-insensitive); the snapshot counts that it happened
 *   but never exposes the name.
 * - Optional allowlist: allowedSuffixes (constructor,
 *   validated and normalized, copied defensively). When
 *   non-empty, an offered name must equal a suffix or be a
 *   subdomain of one (label-boundary match, so
 *   'evilexample.com' does not match 'example.com').
 * - Binding: the second offer (after HelloRetryRequest)
 *   must carry the identical normalized name as the first
 *   (absent stays absent); the server ack is admitted only
 *   if a name was offered (requireAck, default false, makes
 *   a missing ack after an offer a denial); the served
 *   name must equal the offered normalized name, and
 *   serving a named host when nothing was offered is
 *   denied unless allowDefaultHostWhenAbsent (default
 *   false) — with no offer, hostName must be null.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never the offered or
 *   served name, nor the allowlist contents.
 *
 * Caller contract: report the real ServerNameList, the real
 * EncryptedExtensions ack presence and the real routed
 * virtual host, and abort the handshake on any denial. The
 * guard parses no wire, resolves no DNS, checks no
 * certificate SAN, sends no alert; fictional reports give a
 * fictional verdict.
 *
 * Non-claims: not extension placement (night80), not ALPN
 * or signature selection, not certificate/SAN validation,
 * not ECH, no WAN/NAT/public-network claim (all evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const DEFAULTS = {
  requireOffer: false,
  requireAck: false,
  allowSingleLabel: false,
  allowDefaultHostWhenAbsent: false,
  maxEntries: 4,
  maxNameLength: 253,
  maxLabels: 32,
  allowedSuffixes: [],
};
const LIMITS = {
  maxEntries: [1, 16],
  maxNameLength: [1, 253],
  maxLabels: [1, 127],
};
const BOOLS = ['requireOffer', 'requireAck', 'allowSingleLabel',
  'allowDefaultHostWhenAbsent'];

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

// Returns a denial reason string, or null when `name` is a
// legal SNI host_name under these limits. Pure; shared by
// offer and served-name checks (served names are local, but
// a malformed one is still a routing bug worth denying).
function nameProblem(name, cfg) {
  if (name.length === 0) return 'empty-name';
  if (name.length > cfg.maxNameLength) return 'name-too-long';
  if (name.endsWith('.')) return 'trailing-dot';
  if (name.startsWith('[') || name.includes(':')) return 'ip-literal';
  const labels = name.split('.');
  if (labels.length > cfg.maxLabels) return 'too-many-labels';
  for (const label of labels) {
    if (label.length === 0) return 'empty-label';
    if (label.length > 63) return 'label-too-long';
    if (!/^[A-Za-z0-9-]+$/.test(label)) return 'invalid-character';
    if (label.startsWith('-')) return 'label-leading-hyphen';
    if (label.endsWith('-')) return 'label-trailing-hyphen';
  }
  if (labels.every((l) => /^[0-9]+$/.test(l))) return 'ip-literal';
  if (labels.length === 1 && !cfg.allowSingleLabel) return 'single-label';
  return null;
}

class EpochServerNameGuard {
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
    const suffixes = 'allowedSuffixes' in options
      ? options.allowedSuffixes : DEFAULTS.allowedSuffixes;
    if (!Array.isArray(suffixes) || suffixes.length > 64) {
      throw new TypeError('allowedSuffixes must be an array of at most 64 names');
    }
    // Suffixes are local configuration: malformed ones are a
    // caller bug and throw. A suffix may be single-label.
    this.suffixes = suffixes.map((s) => {
      if (typeof s !== 'string') {
        throw new TypeError('allowedSuffixes entries must be strings');
      }
      const problem = nameProblem(s, {
        maxNameLength: 253, maxLabels: 127, allowSingleLabel: true,
      });
      if (problem) throw new TypeError(`invalid allowed suffix: ${problem}`);
      return s.toLowerCase();
    });
    if (new Set(this.suffixes).size !== this.suffixes.length) {
      throw new TypeError('allowedSuffixes must not contain duplicates');
    }
    this._resetState();
  }

  _resetState() {
    this.phase = 'start'; // start|offered|retry|reoffered|acked|served
    this.offeredName = null; // normalized, or null = absent
    this.offerSeen = false;
    this.counters = {
      offers: 0, helloRetries: 0, acks: 0, served: 0, denials: 0,
      normalizedCase: 0,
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

  _allowed(name) {
    if (this.suffixes.length === 0) return true;
    return this.suffixes.some((s) => name === s || name.endsWith(`.${s}`));
  }

  noteOffer(input) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, ['entries'], 'noteOffer input');
    if (!Array.isArray(input.entries)) {
      throw new TypeError('entries must be an array');
    }
    for (const e of input.entries) {
      exactKeys(e, ['type', 'value'], 'entry');
      if (typeof e.type !== 'string' || typeof e.value !== 'string') {
        throw new TypeError('entry type and value must be strings');
      }
    }
    const second = this.phase === 'retry';
    if (this.phase !== 'start' && !second) return this._deny('offer-out-of-order');
    const entries = input.entries;
    if (entries.length > this.cfg.maxEntries) return this._deny('too-many-entries');
    const seen = new Set();
    for (const e of entries) {
      const key = `${e.type}\0${e.value.toLowerCase()}`;
      if (seen.has(key)) return this._deny('duplicate-entry');
      seen.add(key);
    }
    for (const e of entries) {
      if (e.type !== 'host_name') return this._deny('unknown-name-type');
    }
    const hosts = entries.filter((e) => e.type === 'host_name');
    if (hosts.length > 1) return this._deny('multiple-host-names');
    let name = null;
    let normalized = false;
    if (hosts.length === 1) {
      const problem = nameProblem(hosts[0].value, this.cfg);
      if (problem) return this._deny(problem);
      name = hosts[0].value.toLowerCase();
      normalized = name !== hosts[0].value;
      if (!this._allowed(name)) return this._deny('name-not-allowed');
    } else if (this.cfg.requireOffer) {
      return this._deny('server-name-required');
    }
    if (second && name !== this.offeredName) {
      return this._deny('second-hello-name-changed');
    }
    // Admit: mutate only now.
    if (!second) this.offeredName = name;
    this.offerSeen = true;
    this.phase = second ? 'reoffered' : 'offered';
    this.counters.offers += 1;
    if (normalized) this.counters.normalizedCase += 1;
    return { admitted: true, present: name !== null, secondHello: second };
  }

  noteHelloRetryRequest(input = {}) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, [], 'noteHelloRetryRequest input');
    if (this.phase !== 'offered') return this._deny('hello-retry-out-of-order');
    this.phase = 'retry';
    this.counters.helloRetries += 1;
    return { admitted: true };
  }

  noteServerAck(input) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, ['present'], 'noteServerAck input');
    if (typeof input.present !== 'boolean') {
      throw new TypeError('present must be a boolean');
    }
    if (this.phase !== 'offered' && this.phase !== 'reoffered') {
      return this._deny('ack-out-of-order');
    }
    if (input.present && this.offeredName === null) {
      return this._deny('unsolicited-ack');
    }
    if (!input.present && this.cfg.requireAck && this.offeredName !== null) {
      return this._deny('ack-required');
    }
    this.phase = 'acked';
    this.counters.acks += 1;
    return { admitted: true, present: input.present };
  }

  noteServedName(input) {
    if (!this.enabled) return { admitted: true, disabled: true };
    exactKeys(input, ['hostName'], 'noteServedName input');
    if (input.hostName !== null && typeof input.hostName !== 'string') {
      throw new TypeError('hostName must be a string or null');
    }
    if (!['offered', 'reoffered', 'acked'].includes(this.phase)) {
      return this._deny('served-out-of-order');
    }
    let served = null;
    let normalized = false;
    if (input.hostName !== null) {
      const problem = nameProblem(input.hostName, this.cfg);
      if (problem) return this._deny(problem);
      served = input.hostName.toLowerCase();
      normalized = served !== input.hostName;
    }
    if (this.offeredName === null) {
      if (served !== null && !this.cfg.allowDefaultHostWhenAbsent) {
        return this._deny('unsolicited-served-name');
      }
    } else if (served !== this.offeredName) {
      return this._deny('served-name-mismatch');
    }
    this.phase = 'served';
    this.counters.served += 1;
    if (normalized) this.counters.normalizedCase += 1;
    return { admitted: true, present: served !== null };
  }

  snapshot() {
    return {
      enabled: this.enabled,
      phase: this.phase,
      offerSeen: this.offerSeen,
      namePresent: this.offeredName !== null,
      requireOffer: this.cfg.requireOffer,
      requireAck: this.cfg.requireAck,
      allowSingleLabel: this.cfg.allowSingleLabel,
      allowDefaultHostWhenAbsent: this.cfg.allowDefaultHostWhenAbsent,
      maxEntries: this.cfg.maxEntries,
      maxNameLength: this.cfg.maxNameLength,
      maxLabels: this.cfg.maxLabels,
      allowedSuffixCount: this.suffixes.length,
      counters: { ...this.counters },
    };
  }
}

export { EpochServerNameGuard };
