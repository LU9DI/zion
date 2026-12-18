
/**
 * EpochPskBinderGuard — opt-in, unwired, default off.
 *
 * Pre-shared-key offer/selection discipline for the epoch plane,
 * in the spirit of RFC 8446 section 4.2.11 (pre_shared_key,
 * identities and binders), section 4.2.9 (psk_key_exchange_modes)
 * and section 4.3.1 (selected_identity in ServerHello). Queued
 * neighbours own adjacent layers — extension placement (night80,
 * which only positions pre_shared_key last and checks that
 * psk_key_exchange_modes is present, by name), session tickets
 * (nights 39/64, the resumption credential itself), early data
 * (night57, the 0-RTT window), key schedule (night79) — but
 * none owns the identity/binder/selection binding, so an offer
 * with no identities, duplicate identities, a binder count that
 * disagrees with the identity count, a binder whose length is
 * not the hash length, an unknown or duplicated key-exchange
 * mode, a retry offer that silently swaps the identity set, a
 * server selecting an index never offered, selecting twice, or
 * selecting a PSK whose binder did not verify, or a psk_dhe_ke
 * selection with no (EC)DHE share would sail through every
 * other guard. This guard is that single owner: one instance
 * per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in wire
 *   order: noteOffer({phase, modes, identities, binderLengths,
 *   hash}) per ClientHello carrying pre_shared_key (phase
 *   'initial' | 'retry' for the second ClientHello after a
 *   HelloRetryRequest; modes = psk_key_exchange_modes values;
 *   identities = PskIdentity identities as hex; binderLengths =
 *   one byte length per binder, in identity order; hash =
 *   'sha256' | 'sha384' | 'sha512', the hash associated with
 *   the offered PSKs), and noteSelection({selectedIndex,
 *   binderValid, mode, dheSharePresent}) once for the
 *   ServerHello outcome (selectedIndex -1 = no PSK selected;
 *   binderValid = the caller's binder verification result for
 *   the selected identity; mode = negotiated
 *   psk_key_exchange_mode or null; dheSharePresent = a key_share
 *   was negotiated alongside).
 * - Offer discipline: allowPsk (default true) gates any offer.
 *   One initial offer, then at most one retry offer, and the
 *   retry must carry the identical identity list (same order,
 *   case-insensitive) and the identical mode set as the
 *   initial offer — binders are recomputed, the offer itself
 *   does not change. 1..maxIdentities (default 8) identities,
 *   each non-empty even-length hex of at most
 *   maxIdentityBytes (default 1024), unique case-insensitively.
 *   Exactly one binder per identity, each binder length equal
 *   to the hash length (32/48/64).
 * - Mode discipline: 1..2 modes, only 'psk_ke' and
 *   'psk_dhe_ke', no duplicates; requireDhe (default false)
 *   additionally demands 'psk_dhe_ke' be offered, so a
 *   PSK-only (no forward secrecy) offer is denied up front.
 * - Selection discipline: at most one selection, only after
 *   an offer. selectedIndex is -1 or an offered index. A
 *   selected PSK requires binderValid === true and a mode
 *   that was offered; 'psk_dhe_ke' requires dheSharePresent,
 *   'psk_ke' forbids claiming one. No selection (-1) requires
 *   mode === null and binderValid === false (nothing was
 *   verified); dheSharePresent is then unrestricted (a
 *   certificate handshake may still negotiate a share).
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never an identity.
 *
 * Caller contract: report the real identities, binder lengths
 * and modes from the wire, verify the selected binder
 * cryptographically yourself, and abort on any denial. The
 * guard parses no wire, derives no binder, decrypts no
 * ticket, sends no alert; fictional reports give a fictional
 * verdict.
 *
 * Non-claims: not extension placement (night80), not ticket
 * issuance/lifetime (nights 39/64), not early-data admission
 * (night57), not key derivation (night79), no WAN/NAT/public-
 * network claim (all evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call).
 */

const DEFAULTS = {
  allowPsk: true,
  requireDhe: false,
  maxIdentities: 8,
  maxIdentityBytes: 1024,
};
const LIMITS = {
  maxIdentities: [1, 64],
  maxIdentityBytes: [1, 8192],
};
const BOOLS = ['allowPsk', 'requireDhe'];
const MODES = new Set(['psk_ke', 'psk_dhe_ke']);
const HASH_LENGTHS = { sha256: 32, sha384: 48, sha512: 64 };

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

class EpochPskBinderGuard {
  #enabled;
  #opts;
  #offer = null; // { identities: string[] (lowercase), modes: Set }
  #retryOffered = false;
  #selection = null; // { selected: boolean }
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

  noteOffer(input) {
    exactKeys(input, ['phase', 'modes', 'identities', 'binderLengths', 'hash'], 'offer');
    const { phase, modes, identities, binderLengths, hash } = input;
    if (phase !== 'initial' && phase !== 'retry') {
      throw new TypeError("phase must be 'initial' or 'retry'");
    }
    if (!Array.isArray(modes) || modes.some((m) => typeof m !== 'string')) {
      throw new TypeError('modes must be an array of strings');
    }
    if (!Array.isArray(identities) || identities.some((i) => typeof i !== 'string')) {
      throw new TypeError('identities must be an array of strings');
    }
    if (!Array.isArray(binderLengths)
      || binderLengths.some((n) => !Number.isInteger(n) || n < 0)) {
      throw new TypeError('binderLengths must be an array of non-negative integers');
    }
    if (typeof hash !== 'string') throw new TypeError('hash must be a string');
    if (!this.#enabled) return { admitted: true, reason: null };

    // Fixed denial order.
    if (!this.#opts.allowPsk) return this.#deny('psk-not-allowed');
    if (this.#selection !== null) return this.#deny('offer-after-selection');
    if (phase === 'initial' && this.#offer !== null) return this.#deny('duplicate-offer');
    if (phase === 'retry' && this.#offer === null) return this.#deny('retry-without-offer');
    if (phase === 'retry' && this.#retryOffered) return this.#deny('duplicate-retry-offer');
    if (modes.length === 0) return this.#deny('modes-empty');
    if (new Set(modes).size !== modes.length) return this.#deny('duplicate-mode');
    if (modes.some((m) => !MODES.has(m))) return this.#deny('unknown-mode');
    if (this.#opts.requireDhe && !modes.includes('psk_dhe_ke')) {
      return this.#deny('dhe-mode-required');
    }
    if (identities.length === 0) return this.#deny('identities-empty');
    if (identities.length > this.#opts.maxIdentities) {
      return this.#deny('too-many-identities');
    }
    const lowered = identities.map((i) => i.toLowerCase());
    for (const id of identities) {
      if (id.length === 0 || !isHex(id)) return this.#deny('invalid-identity');
      if (id.length / 2 > this.#opts.maxIdentityBytes) {
        return this.#deny('identity-too-long');
      }
    }
    if (new Set(lowered).size !== lowered.length) return this.#deny('duplicate-identity');
    if (!Object.prototype.hasOwnProperty.call(HASH_LENGTHS, hash)) {
      return this.#deny('unknown-hash');
    }
    if (binderLengths.length !== identities.length) {
      return this.#deny('binder-count-mismatch');
    }
    if (binderLengths.some((n) => n !== HASH_LENGTHS[hash])) {
      return this.#deny('binder-length-mismatch');
    }
    if (phase === 'retry') {
      const prev = this.#offer;
      if (lowered.length !== prev.identities.length
        || lowered.some((id, i) => id !== prev.identities[i])) {
        return this.#deny('retry-identity-mismatch');
      }
      if (modes.length !== prev.modes.size || modes.some((m) => !prev.modes.has(m))) {
        return this.#deny('retry-mode-mismatch');
      }
      this.#retryOffered = true;
    } else {
      this.#offer = { identities: lowered, modes: new Set(modes) };
    }
    return this.#admit();
  }

  noteSelection(input) {
    exactKeys(input, ['selectedIndex', 'binderValid', 'mode', 'dheSharePresent'], 'selection');
    const { selectedIndex, binderValid, mode, dheSharePresent } = input;
    if (!Number.isInteger(selectedIndex) || selectedIndex < -1) {
      throw new TypeError('selectedIndex must be an integer >= -1');
    }
    if (typeof binderValid !== 'boolean') throw new TypeError('binderValid must be a boolean');
    if (mode !== null && typeof mode !== 'string') {
      throw new TypeError('mode must be a string or null');
    }
    if (typeof dheSharePresent !== 'boolean') {
      throw new TypeError('dheSharePresent must be a boolean');
    }
    if (!this.#enabled) return { admitted: true, reason: null };

    // Fixed denial order.
    if (this.#offer === null) return this.#deny('selection-without-offer');
    if (this.#selection !== null) return this.#deny('duplicate-selection');
    if (selectedIndex >= this.#offer.identities.length) {
      return this.#deny('selected-index-out-of-range');
    }
    if (selectedIndex === -1) {
      if (mode !== null) return this.#deny('mode-without-selection');
      if (binderValid) return this.#deny('binder-valid-without-selection');
    } else {
      if (!binderValid) return this.#deny('binder-invalid');
      if (mode === null) return this.#deny('mode-required');
      if (!this.#offer.modes.has(mode)) return this.#deny('mode-not-offered');
      if (mode === 'psk_dhe_ke' && !dheSharePresent) return this.#deny('dhe-share-required');
      if (mode === 'psk_ke' && dheSharePresent) return this.#deny('spurious-dhe-share');
    }
    this.#selection = { selected: selectedIndex >= 0 };
    return this.#admit();
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#offer = null;
    this.#retryOffered = false;
    this.#selection = null;
    this.#admissions = 0;
    this.#denials = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      offered: this.#offer !== null,
      retryOffered: this.#retryOffered,
      identityCount: this.#offer === null ? 0 : this.#offer.identities.length,
      pskKeOffered: this.#offer !== null && this.#offer.modes.has('psk_ke'),
      pskDheKeOffered: this.#offer !== null && this.#offer.modes.has('psk_dhe_ke'),
      selectionMade: this.#selection !== null,
      pskSelected: this.#selection !== null && this.#selection.selected,
      admissions: this.#admissions,
      denials: this.#denials,
    };
  }
}

export { EpochPskBinderGuard };
