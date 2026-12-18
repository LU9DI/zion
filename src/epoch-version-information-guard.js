
/**
 * EpochVersionInformationGuard — opt-in, unwired, default off.
 *
 * QUIC version_information / compatible version negotiation
 * discipline for the epoch plane, in the spirit of RFC 9368
 * (version_information transport parameter) and RFC 9369
 * (compatible version negotiation), client-side observer.
 * Queued neighbours own adjacent layers — generic epoch
 * version/capability negotiation with anti-downgrade pinning
 * (night42), transport-parameter presence/length rules
 * (night61), handshake CID binding (night92) — but none binds
 * the version actually used on the wire to the
 * version_information each side declares, so a peer (or an
 * off-path attacker forging a Version Negotiation packet)
 * that strips the client's chosen version from the server's
 * available list, switches to a version the client never
 * offered or that is not declared compatible, answers with a
 * VN packet listing the very version the client already used,
 * or quietly picks a less-preferred common version while a
 * better one sits in both available lists passes every other
 * guard — the silent downgrade compatible VN exists to catch.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG, no clock. One instance per connection,
 *   observing from the client's side. Versions are uint32;
 *   0 and reserved versions (0x?a?a?a?a pattern, RFC 9000
 *   section 15) are never a chosen/available version, though
 *   a VN packet may list reserved versions (greasing).
 * - Config: supportedVersions (1..16 unique, non-zero,
 *   non-reserved; default [1]) is what this client supports;
 *   compatibleVersions maps a version to the versions it may
 *   compatibly switch to (each 1..16 unique, non-zero,
 *   non-reserved, never containing its own key). Copied
 *   defensively; exact-keys validation.
 * - noteClientInitial({version}): once; version must be
 *   locally supported.
 * - noteVersionNegotiation({versions}): optional, once,
 *   after the client Initial and before the client
 *   version_information; 1..32 unique versions, must not
 *   contain the version the client already used (RFC 9000
 *   section 6: such a packet is not a valid VN response).
 * - noteClientInitialAfterVersionNegotiation({version}):
 *   required after a VN packet before anything else is
 *   admitted; version must be offered by the VN packet,
 *   locally supported, and different from the first Initial.
 * - noteClientVersionInformation({chosenVersion,
 *   availableVersions}): once, after the final client
 *   Initial; chosen must equal the version actually used,
 *   be present in availableVersions (1..32 unique, non-zero,
 *   non-reserved, in client preference order).
 * - noteServerInitial({version}): once, after the client
 *   version_information; version must be in the client's
 *   available list and either equal the final client version
 *   or be a declared compatible switch from it.
 * - noteServerVersionInformation({chosenVersion,
 *   availableVersions}): once, after the server Initial;
 *   chosen must equal the server Initial's version and be in
 *   the server's available list; that list must still contain
 *   the client's chosen version (anti-stripping), and no
 *   version the client prefers over the chosen one may sit
 *   in both available lists (no silent downgrade to a
 *   less-preferred common version).
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a version number.
 *
 * Caller contract: report the wire version of each Initial,
 * any VN packet's version list, and each side's
 * version_information honestly, in wire order, and abort on
 * any denial. The guard parses no wire, verifies no
 * transport-parameter encoding, sends no alert; fictional
 * reports give a fictional verdict.
 *
 * Non-claims: not generic epoch negotiation (night42), not
 * transport-parameter presence (night61), not CID binding
 * (night92), no WAN/NAT claim (evidence is local/synthetic
 * until the external 72h canary gate, which stays Lucas's
 * call).
 */

const MAX_LIST = 32;
const MAX_CONFIG_LIST = 16;

function isReserved(version) {
  return (version & 0x0f0f0f0f) === 0x0a0a0a0a;
}

function isVersion(value) {
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
}

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be a plain object`);
  }
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly the keys: ${want.join(', ')}`);
  }
}

function checkVersionListShape(list, what) {
  if (!Array.isArray(list) || list.length > 64) {
    throw new TypeError(`${what} must be an array of at most 64 versions`);
  }
  for (const v of list) {
    if (!isVersion(v)) throw new TypeError(`${what} entries must be uint32 versions`);
  }
}

function checkConfigList(list, what) {
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_CONFIG_LIST) {
    throw new TypeError(`${what} must be an array of 1..${MAX_CONFIG_LIST} versions`);
  }
  const seen = new Set();
  for (const v of list) {
    if (!isVersion(v) || v === 0 || isReserved(v)) {
      throw new TypeError(`${what} entries must be non-zero, non-reserved uint32 versions`);
    }
    if (seen.has(v)) throw new TypeError(`${what} must not contain duplicates`);
    seen.add(v);
  }
  return [...list];
}

class EpochVersionInformationGuard {
  constructor(config = {}) {
    exactKeys(
      { enabled: false, supportedVersions: [1], compatibleVersions: {}, ...config },
      ['enabled', 'supportedVersions', 'compatibleVersions'],
      'config',
    );
    const { enabled = false, supportedVersions = [1], compatibleVersions = {} } = config;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    this.enabled = enabled;
    this.supported = new Set(checkConfigList(supportedVersions, 'supportedVersions'));
    if (
      compatibleVersions === null ||
      typeof compatibleVersions !== 'object' ||
      Array.isArray(compatibleVersions)
    ) {
      throw new TypeError('compatibleVersions must be a plain object');
    }
    this.compatible = new Map();
    for (const [key, list] of Object.entries(compatibleVersions)) {
      const from = Number(key);
      if (!isVersion(from) || from === 0 || isReserved(from) || String(from) !== key) {
        throw new TypeError('compatibleVersions keys must be non-zero, non-reserved versions');
      }
      const copy = checkConfigList(list, `compatibleVersions[${key}]`);
      if (copy.includes(from)) {
        throw new TypeError('compatibleVersions must not list a version as compatible with itself');
      }
      this.compatible.set(from, new Set(copy));
    }
    this.resetState();
  }

  resetState() {
    this.clientInitialVersion = null;
    this.vnOffered = null;
    this.finalClientVersion = null;
    this.clientChosen = null;
    this.clientAvailable = null;
    this.serverInitialVersion = null;
    this.serverVersionInformationSeen = false;
    this.admitted = 0;
    this.denied = 0;
  }

  reset() {
    if (!this.enabled) throw new Error('reset() on a disabled guard');
    this.resetState();
  }

  admit() {
    this.admitted += 1;
    return { admitted: true, reason: null };
  }

  deny(reason) {
    this.denied += 1;
    return { admitted: false, reason };
  }

  // Returns a denial reason for a declared available-versions
  // list, or null when the list itself is well-formed.
  availableListProblem(list) {
    if (list.length === 0) return 'empty-available-versions';
    if (list.length > MAX_LIST) return 'too-many-available-versions';
    const seen = new Set();
    for (const v of list) {
      if (v === 0) return 'zero-version';
      if (isReserved(v)) return 'reserved-version';
      if (seen.has(v)) return 'duplicate-version-in-list';
      seen.add(v);
    }
    return null;
  }

  noteClientInitial(input) {
    exactKeys(input, ['version'], 'noteClientInitial input');
    if (!isVersion(input.version)) throw new TypeError('version must be a uint32');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.clientInitialVersion !== null) return this.deny('duplicate-client-initial');
    if (input.version === 0) return this.deny('zero-version');
    if (isReserved(input.version)) return this.deny('reserved-version');
    if (!this.supported.has(input.version)) return this.deny('unsupported-client-version');
    this.clientInitialVersion = input.version;
    this.finalClientVersion = input.version;
    return this.admit();
  }

  noteVersionNegotiation(input) {
    exactKeys(input, ['versions'], 'noteVersionNegotiation input');
    checkVersionListShape(input.versions, 'versions');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.clientInitialVersion === null) return this.deny('version-negotiation-before-client-initial');
    if (this.vnOffered !== null) return this.deny('duplicate-version-negotiation');
    if (this.clientChosen !== null) return this.deny('version-negotiation-after-client-version-information');
    const list = input.versions;
    if (list.length === 0) return this.deny('empty-version-negotiation');
    if (list.length > MAX_LIST) return this.deny('too-many-available-versions');
    const seen = new Set();
    for (const v of list) {
      if (v === 0) return this.deny('zero-version');
      if (seen.has(v)) return this.deny('duplicate-version-in-list');
      seen.add(v);
    }
    if (seen.has(this.clientInitialVersion)) {
      return this.deny('version-negotiation-lists-client-version');
    }
    this.vnOffered = seen;
    this.finalClientVersion = null; // pending the second Initial
    return this.admit();
  }

  noteClientInitialAfterVersionNegotiation(input) {
    exactKeys(input, ['version'], 'noteClientInitialAfterVersionNegotiation input');
    if (!isVersion(input.version)) throw new TypeError('version must be a uint32');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.vnOffered === null) return this.deny('second-initial-without-version-negotiation');
    if (this.finalClientVersion !== null) return this.deny('duplicate-client-initial-after-version-negotiation');
    if (input.version === 0) return this.deny('zero-version');
    if (isReserved(input.version)) return this.deny('reserved-version');
    if (input.version === this.clientInitialVersion) return this.deny('second-initial-repeats-version');
    if (!this.vnOffered.has(input.version)) return this.deny('second-initial-version-not-offered');
    if (!this.supported.has(input.version)) return this.deny('unsupported-client-version');
    this.finalClientVersion = input.version;
    return this.admit();
  }

  noteClientVersionInformation(input) {
    exactKeys(input, ['chosenVersion', 'availableVersions'], 'noteClientVersionInformation input');
    if (!isVersion(input.chosenVersion)) throw new TypeError('chosenVersion must be a uint32');
    checkVersionListShape(input.availableVersions, 'availableVersions');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.clientInitialVersion === null) return this.deny('client-version-information-before-initial');
    if (this.finalClientVersion === null) return this.deny('client-version-information-before-second-initial');
    if (this.clientChosen !== null) return this.deny('duplicate-client-version-information');
    const problem = this.availableListProblem(input.availableVersions);
    if (problem) return this.deny(problem);
    if (input.chosenVersion !== this.finalClientVersion) {
      return this.deny('client-chosen-differs-from-wire-version');
    }
    if (!input.availableVersions.includes(input.chosenVersion)) {
      return this.deny('client-chosen-not-in-available');
    }
    this.clientChosen = input.chosenVersion;
    this.clientAvailable = [...input.availableVersions];
    return this.admit();
  }

  noteServerInitial(input) {
    exactKeys(input, ['version'], 'noteServerInitial input');
    if (!isVersion(input.version)) throw new TypeError('version must be a uint32');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.clientChosen === null) return this.deny('server-initial-before-client-version-information');
    if (this.serverInitialVersion !== null) return this.deny('duplicate-server-initial');
    if (input.version === 0) return this.deny('zero-version');
    if (isReserved(input.version)) return this.deny('reserved-version');
    if (!this.clientAvailable.includes(input.version)) {
      return this.deny('server-version-not-offered-by-client');
    }
    if (input.version !== this.finalClientVersion) {
      const allowed = this.compatible.get(this.finalClientVersion);
      if (!allowed || !allowed.has(input.version)) {
        return this.deny('incompatible-version-switch');
      }
    }
    this.serverInitialVersion = input.version;
    return this.admit();
  }

  noteServerVersionInformation(input) {
    exactKeys(input, ['chosenVersion', 'availableVersions'], 'noteServerVersionInformation input');
    if (!isVersion(input.chosenVersion)) throw new TypeError('chosenVersion must be a uint32');
    checkVersionListShape(input.availableVersions, 'availableVersions');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.serverInitialVersion === null) return this.deny('server-version-information-before-server-initial');
    if (this.serverVersionInformationSeen) return this.deny('duplicate-server-version-information');
    const problem = this.availableListProblem(input.availableVersions);
    if (problem) return this.deny(problem);
    if (input.chosenVersion !== this.serverInitialVersion) {
      return this.deny('server-chosen-differs-from-wire-version');
    }
    if (!input.availableVersions.includes(input.chosenVersion)) {
      return this.deny('server-chosen-not-in-available');
    }
    if (!input.availableVersions.includes(this.clientChosen)) {
      return this.deny('client-chosen-omitted-by-server');
    }
    const serverAvailable = new Set(input.availableVersions);
    const chosenIndex = this.clientAvailable.indexOf(input.chosenVersion);
    for (let i = 0; i < chosenIndex; i += 1) {
      if (serverAvailable.has(this.clientAvailable[i])) {
        return this.deny('preferred-common-version-skipped');
      }
    }
    this.serverVersionInformationSeen = true;
    return this.admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admitted: this.admitted,
      denied: this.denied,
      clientInitialSeen: this.clientInitialVersion !== null,
      versionNegotiationSeen: this.vnOffered !== null,
      secondClientInitialSeen:
        this.vnOffered !== null && this.finalClientVersion !== null,
      clientVersionInformationSeen: this.clientChosen !== null,
      serverInitialSeen: this.serverInitialVersion !== null,
      serverVersionInformationSeen: this.serverVersionInformationSeen,
      complete: this.serverVersionInformationSeen,
    };
  }
}

export { EpochVersionInformationGuard };
