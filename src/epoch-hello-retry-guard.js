
/**
 * EpochHelloRetryGuard — opt-in, unwired, default off.
 *
 * Client-side HelloRetryRequest discipline for the epoch
 * plane, in the spirit of RFC 8446 section 4.1.4 (as carried
 * into the QUIC handshake by RFC 9001): a server may answer
 * the first ClientHello with a HelloRetryRequest (HRR) asking
 * for a key share in a different group and/or echoing a
 * cookie, but the retry is tightly constrained — at most one
 * HRR per handshake, the selected group must have been
 * offered in supported_groups yet must NOT be one the client
 * already sent a key share for, the cipher suite is pinned
 * from the HRR onward, the second ClientHello may change
 * only what the HRR asked for (key share, cookie echo), and
 * the final ServerHello must honour the HRR's group/cipher.
 * Queued neighbours own adjacent disciplines — negotiation
 * (night42) agrees version/capabilities with anti-downgrade
 * pinning, pending-handshake (night40) binds an attempt to
 * peer+epoch, retry (night65) validates QUIC Retry packets,
 * session-ticket/early-data own resumption — but none owns
 * the HRR state machine, so a second HRR, a group the client
 * never offered, or a cipher swapped after the retry would
 * sail through every other guard. This guard is that single
 * owner: one instance per handshake attempt.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in
 *   order: begin({offeredGroups, keyShareGroups,
 *   cipherSuites}) for the first ClientHello,
 *   noteHelloRetry({selectedGroup, cookieBytes, cipherSuite})
 *   (selectedGroup null = cookie-only retry),
 *   noteSecondClientHello({offeredGroups, keyShareGroups,
 *   cookieBytes}), and noteServerHello({selectedGroup,
 *   cipherSuite}).
 * - Denials are fail-closed and unmutated, checked in a fixed
 *   order per call (see code): a second HRR, an HRR after
 *   the ServerHello, an empty HRR (no group, no cookie — it
 *   would loop the handshake unchanged), a group/cipher the
 *   client never offered, a group already key-shared, an
 *   oversized cookie (above maxCookieBytes, default 4096),
 *   a second ClientHello that changes offeredGroups, sends
 *   a key share other than exactly the selected group, or
 *   echoes a cookie of the wrong length, a ServerHello
 *   before the retry hello is sent, or a final group/cipher
 *   that differs from the HRR's pin (or, without an HRR, a
 *   group with no key share) are all denied and change no
 *   state, so the caller aborts the handshake instead of
 *   improvising.
 * - Inputs are exact-keys validated; invalid shape/range
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — no group or cipher identifiers.
 *
 * Caller contract: report the real, authenticated handshake
 * transcript values (offered groups/ciphers from the actual
 * first ClientHello, the HRR fields as received, cookie
 * length only — never the cookie bytes), and abort on any
 * denial. The guard parses no wire, holds no keys, and
 * verifies no MAC/signature; fictional reports give a
 * fictional verdict.
 *
 * Non-claims: not negotiation, not Retry-packet validation,
 * not resumption, no WAN/NAT/public-network claim (all
 * evidence is local/synthetic until the external 72h canary
 * gate, which stays Lucas's call).
 */

const DEFAULTS = {
  maxGroups: 16,
  maxCipherSuites: 16,
  maxCookieBytes: 4096,
};
const LIMITS = {
  maxGroups: [1, 64],
  maxCipherSuites: [1, 64],
  maxCookieBytes: [0, 65535],
};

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
function id16(v, what) {
  if (!Number.isSafeInteger(v) || v < 1 || v > 65535) {
    throw new TypeError(`${what} must be an integer in 1..65535`);
  }
  return v;
}
function idList(v, what, maxLen, allowEmpty) {
  if (!Array.isArray(v) || v.length > maxLen || (!allowEmpty && v.length === 0)) {
    throw new TypeError(`${what} must be an array of ${allowEmpty ? 0 : 1}..${maxLen} ids`);
  }
  const seen = new Set();
  for (const x of v) {
    id16(x, what);
    if (seen.has(x)) throw new TypeError(`${what} must not contain duplicates`);
    seen.add(x);
  }
  return [...v];
}
function cookieLen(v) {
  if (!Number.isSafeInteger(v) || v < 0 || v > 65535) {
    throw new TypeError('cookieBytes must be an integer in 0..65535');
  }
  return v;
}
function sameSet(a, b) {
  return a.length === b.length && a.every((x) => b.includes(x));
}

class EpochHelloRetryGuard {
  #enabled;
  #cfg;
  #offeredGroups;
  #keyShareGroups;
  #cipherSuites;
  #retry; // null | {selectedGroup, cookieBytes, cipherSuite}
  #retryPending;
  #secondHelloSent;
  #completed;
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
        if (!Number.isSafeInteger(options[k]) || options[k] < lo || options[k] > hi) {
          throw new TypeError(`${k} must be an integer in ${lo}..${hi}`);
        }
        this.#cfg[k] = options[k];
      }
    }
    this.#clear();
  }

  #clear() {
    this.#offeredGroups = null;
    this.#keyShareGroups = null;
    this.#cipherSuites = null;
    this.#retry = null;
    this.#retryPending = false;
    this.#secondHelloSent = false;
    this.#completed = false;
    this.#counters = { begun: 0, retries: 0, secondHellos: 0, completed: 0, denials: 0 };
  }

  #deny(reason) {
    this.#counters.denials += 1;
    return { admitted: false, reason };
  }

  begin(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('begin input must be an object');
    exactKeys(input, ['offeredGroups', 'keyShareGroups', 'cipherSuites'], 'begin input');
    const offered = idList(input.offeredGroups, 'offeredGroups', this.#cfg.maxGroups, false);
    const shares = idList(input.keyShareGroups, 'keyShareGroups', this.#cfg.maxGroups, true);
    const ciphers = idList(input.cipherSuites, 'cipherSuites', this.#cfg.maxCipherSuites, false);
    if (!shares.every((g) => offered.includes(g))) {
      throw new TypeError('keyShareGroups must be a subset of offeredGroups');
    }
    if (this.#offeredGroups !== null) return this.#deny('already-begun');
    this.#offeredGroups = offered;
    this.#keyShareGroups = shares;
    this.#cipherSuites = ciphers;
    this.#counters.begun += 1;
    return { admitted: true };
  }

  noteHelloRetry(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteHelloRetry input must be an object');
    exactKeys(input, ['selectedGroup', 'cookieBytes', 'cipherSuite'], 'noteHelloRetry input');
    const group = input.selectedGroup === null ? null : id16(input.selectedGroup, 'selectedGroup');
    const cookie = cookieLen(input.cookieBytes);
    const cipher = id16(input.cipherSuite, 'cipherSuite');
    if (this.#offeredGroups === null) return this.#deny('not-begun');
    if (this.#completed) return this.#deny('hello-retry-after-server-hello');
    if (this.#retry !== null) return this.#deny('second-hello-retry');
    if (group === null && cookie === 0) return this.#deny('empty-hello-retry');
    if (!this.#cipherSuites.includes(cipher)) return this.#deny('cipher-not-offered');
    if (group !== null && !this.#offeredGroups.includes(group)) {
      return this.#deny('group-not-offered');
    }
    if (group !== null && this.#keyShareGroups.includes(group)) {
      return this.#deny('group-already-shared');
    }
    if (cookie > this.#cfg.maxCookieBytes) return this.#deny('cookie-too-large');
    this.#retry = { selectedGroup: group, cookieBytes: cookie, cipherSuite: cipher };
    this.#retryPending = true;
    this.#counters.retries += 1;
    return {
      admitted: true,
      mustEchoCookie: cookie > 0,
      mustSendKeyShare: group !== null,
    };
  }

  noteSecondClientHello(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteSecondClientHello input must be an object');
    exactKeys(input, ['offeredGroups', 'keyShareGroups', 'cookieBytes'], 'noteSecondClientHello input');
    const offered = idList(input.offeredGroups, 'offeredGroups', this.#cfg.maxGroups, false);
    const shares = idList(input.keyShareGroups, 'keyShareGroups', this.#cfg.maxGroups, true);
    const cookie = cookieLen(input.cookieBytes);
    if (!this.#retryPending) return this.#deny('no-retry-pending');
    if (!sameSet(offered, this.#offeredGroups)) return this.#deny('offered-groups-changed');
    // Cookie-only retry: key shares must be resent unchanged.
    const wantShares =
      this.#retry.selectedGroup === null ? this.#keyShareGroups : [this.#retry.selectedGroup];
    if (!sameSet(shares, wantShares)) return this.#deny('key-share-mismatch');
    if (cookie !== this.#retry.cookieBytes) return this.#deny('cookie-mismatch');
    this.#retryPending = false;
    this.#secondHelloSent = true;
    this.#counters.secondHellos += 1;
    return { admitted: true };
  }

  noteServerHello(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteServerHello input must be an object');
    exactKeys(input, ['selectedGroup', 'cipherSuite'], 'noteServerHello input');
    const group = id16(input.selectedGroup, 'selectedGroup');
    const cipher = id16(input.cipherSuite, 'cipherSuite');
    if (this.#offeredGroups === null) return this.#deny('not-begun');
    if (this.#completed) return this.#deny('already-completed');
    if (this.#retryPending) return this.#deny('server-hello-before-retry-hello');
    if (!this.#cipherSuites.includes(cipher)) return this.#deny('cipher-not-offered');
    if (!this.#offeredGroups.includes(group)) return this.#deny('group-not-offered');
    if (this.#retry !== null) {
      if (cipher !== this.#retry.cipherSuite) return this.#deny('cipher-changed-after-retry');
      if (this.#retry.selectedGroup !== null && group !== this.#retry.selectedGroup) {
        return this.#deny('group-changed-after-retry');
      }
      if (this.#retry.selectedGroup === null && !this.#keyShareGroups.includes(group)) {
        return this.#deny('group-without-key-share');
      }
    } else if (!this.#keyShareGroups.includes(group)) {
      return this.#deny('group-without-key-share');
    }
    this.#completed = true;
    this.#counters.completed += 1;
    return { admitted: true, retried: this.#retry !== null };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#clear();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      begun: this.#offeredGroups !== null,
      retried: this.#retry !== null,
      retryPending: this.#retryPending,
      secondHelloSent: this.#secondHelloSent,
      completed: this.#completed,
      counters: { ...this.#counters },
    };
  }
}

export { EpochHelloRetryGuard };
