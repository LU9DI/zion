
import crypto from 'node:crypto';

/**
 * EpochNegotiationGuard — opt-in, unwired, default off, no timers.
 *
 * Version/capability negotiation with anti-downgrade pinning for the
 * epoch plane. Every queued slice adds an optional, opt-in feature
 * (SACK blocks, delayed ACK, session tickets, return-routability
 * cookies, path validation, ...), and the epoch-cell wire pins
 * magic/version v1 — but nothing owns how two peers agree on a
 * version and a capability set, or notices when that agreement gets
 * weaker. Without this, a peer (or a middlebox stripping hello
 * fields) can silently force the weakest common denominator: an old
 * version, or a session without the capabilities both sides actually
 * support, and every other guard then runs in its degraded mode
 * without anyone deciding that. The pending-handshake guard
 * (night40) binds an attempt to peer+epoch but negotiates nothing;
 * the epoch-acceptance guard (night31) decides which epochs a
 * receiver accepts, not which features a session runs; key-usage
 * (night35) takes the negotiated parameters as a caller contract.
 *
 * Semantics:
 * - Disabled (default) never withholds: negotiate() returns status
 *   'disabled' and holds no state, so default behavior and wire are
 *   unchanged. State calls (forgetPeer, prune) throw while disabled.
 * - Enabled is configured with the local profile: localVersions
 *   (1..16 unique integers 1..255), minVersion (selection floor;
 *   local versions below it are implemented but never selected, and
 *   a floor above the highest local version is contradictory and
 *   throws at construction),
 *   localCapabilities and requiredCapabilities (subset of local;
 *   a session without a required capability is refused, never
 *   silently degraded). Capability names are
 *   [a-z0-9][a-z0-9-]{0,31}, at most 64. The profile is copied
 *   defensively; later caller mutation cannot reconfigure the guard.
 * - negotiate(peerId, epoch, offer, nowMs) validates the offer
 *   strictly (exact keys; versions 1..16 unique integers 1..255;
 *   capabilities 0..64 unique names; criticalCapabilities, if
 *   present, a duplicate-free subset of capabilities;
 *   transcriptHash a lowercase sha256 hex of the caller's handshake
 *   transcript). Invalid input throws, mutating nothing. Denials, in
 *   checked order: 'unknown-critical-capability' (peer marked a
 *   capability must-understand that we do not implement — ignoring
 *   it would be a silent semantic downgrade), 'no-common-version',
 *   'below-min-version' (a common version exists but under the
 *   floor), 'missing-required-capability', 'epoch-regression'
 *   (epoch below the pinned epoch for this peer: replaying an old
 *   hello must not reset the pin), 'downgrade-version' (selected
 *   version below the pinned version), 'capability-stripped'
 *   (a capability selected in the pinned session is no longer
 *   selected), 'pin-table-full'. Selection is deterministic: the
 *   highest common version, and the sorted capability intersection.
 * - Pinning: a successful negotiation pins {version, selected
 *   capabilities, epoch} per peerId until nowMs + pinTtlMs
 *   (default 7 days). Equal-or-better selections refresh/upgrade
 *   the pin; denials never mutate, refresh or lower it. Expired
 *   pins are swept before bounds are checked, and only then may a
 *   peer legitimately come back weaker (old software, feature
 *   disabled) — or earlier via explicit forgetPeer() (operator
 *   reset). The pin table is bounded (maxPinnedPeers, default
 *   1024) and fails closed: a new peer at capacity is denied
 *   rather than evicting someone else's pin, because eviction
 *   would reopen exactly the downgrade window pinning closes.
 *   Existing pinned peers can always renegotiate.
 * - Binding: success returns `binding`, a sha256 over a
 *   length-prefixed canonical encoding of peerId, epoch, both
 *   profiles, the offer, the selection and the caller's
 *   transcriptHash (offer field order does not matter; any change
 *   to inputs or selection changes the binding). The caller MUST
 *   authenticate this binding inside the handshake (finished MAC /
 *   signature over it, alongside the transcript) — that is what
 *   makes first-contact stripping detectable; pinning covers
 *   subsequent contacts even if a caller skips it.
 * - Clock regression throws, mutating nothing. snapshot() is
 *   counts only: no peer IDs, no capability names, no bindings.
 *
 * Non-claims: this guard authenticates nobody — peerId must already
 * be an authenticated identity (genesis session / mTLS) or pinning
 * is per-claimed-name only. It parses no wire frames, generates no
 * randomness, and persists nothing: pins die with the process, so
 * after a restart the first contact is unpinned (the transcript
 * binding still applies). A peer that legitimately disables an
 * optional capability is denied until pin expiry or forgetPeer —
 * that friction is the fail-closed point, not a bug.
 */

const DEFAULTS = {
  enabled: false,
  localVersions: [1],
  minVersion: 1,
  localCapabilities: [],
  requiredCapabilities: [],
  maxPinnedPeers: 1024,
  pinTtlMs: 604800000, // 7 days
};

const CAP_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const OFFER_KEYS = ['versions', 'capabilities', 'criticalCapabilities', 'transcriptHash'];

function checkPeerId(peerId) {
  if (
    typeof peerId !== 'string' ||
    peerId.length === 0 ||
    peerId.length > 128 ||
    /[\u0000-\u001f\u007f]/.test(peerId)
  ) {
    throw new TypeError('peerId must be a string of 1..128 chars, no control chars');
  }
}
function checkEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new TypeError('epoch must be a non-negative safe integer');
  }
}
function checkNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

function checkVersions(versions, name) {
  if (!Array.isArray(versions) || versions.length < 1 || versions.length > 16) {
    throw new TypeError(`${name} must be an array of 1..16 versions`);
  }
  const seen = new Set();
  for (const v of versions) {
    if (!Number.isInteger(v) || v < 1 || v > 255) {
      throw new TypeError(`${name} entries must be integers in [1, 255]`);
    }
    if (seen.has(v)) throw new TypeError(`${name} must not contain duplicates`);
    seen.add(v);
  }
  return [...versions].sort((a, b) => a - b);
}

function checkCapabilities(caps, name) {
  if (!Array.isArray(caps) || caps.length > 64) {
    throw new TypeError(`${name} must be an array of at most 64 capabilities`);
  }
  const seen = new Set();
  for (const c of caps) {
    if (typeof c !== 'string' || !CAP_RE.test(c)) {
      throw new TypeError(`${name} entries must match [a-z0-9][a-z0-9-]{0,31}`);
    }
    if (seen.has(c)) throw new TypeError(`${name} must not contain duplicates`);
    seen.add(c);
  }
  return [...caps].sort();
}

function validateProfile(o) {
  if (typeof o.enabled !== 'boolean') throw new TypeError('enabled must be boolean');
  const localVersions = checkVersions(o.localVersions, 'localVersions');
  if (!Number.isInteger(o.minVersion) || o.minVersion < 1 || o.minVersion > 255) {
    throw new RangeError('minVersion must be an integer in [1, 255]');
  }
  if (Math.max(...localVersions) < o.minVersion) {
    throw new RangeError('minVersion must be <= the highest localVersion');
  }
  const localCapabilities = checkCapabilities(o.localCapabilities, 'localCapabilities');
  const requiredCapabilities =
    checkCapabilities(o.requiredCapabilities, 'requiredCapabilities');
  const localSet = new Set(localCapabilities);
  for (const c of requiredCapabilities) {
    if (!localSet.has(c)) {
      throw new RangeError('requiredCapabilities must be a subset of localCapabilities');
    }
  }
  if (!Number.isInteger(o.maxPinnedPeers) || o.maxPinnedPeers < 1 || o.maxPinnedPeers > 65536) {
    throw new RangeError('maxPinnedPeers must be an integer in [1, 65536]');
  }
  if (!Number.isInteger(o.pinTtlMs) || o.pinTtlMs < 60000 || o.pinTtlMs > 2592000000) {
    throw new RangeError('pinTtlMs must be an integer in [60000, 2592000000]');
  }
  return { localVersions, localCapabilities, requiredCapabilities };
}

function checkOffer(offer) {
  if (offer === null || typeof offer !== 'object' || Array.isArray(offer)) {
    throw new TypeError('offer must be an object');
  }
  for (const k of Object.keys(offer)) {
    if (!OFFER_KEYS.includes(k)) throw new TypeError(`unknown offer key: ${k}`);
  }
  if (!('versions' in offer) || !('capabilities' in offer) || !('transcriptHash' in offer)) {
    throw new TypeError('offer requires versions, capabilities and transcriptHash');
  }
  const versions = checkVersions(offer.versions, 'offer.versions');
  const capabilities = checkCapabilities(offer.capabilities, 'offer.capabilities');
  const criticalCapabilities = checkCapabilities(
    offer.criticalCapabilities === undefined ? [] : offer.criticalCapabilities,
    'offer.criticalCapabilities');
  const capSet = new Set(capabilities);
  for (const c of criticalCapabilities) {
    if (!capSet.has(c)) {
      throw new TypeError('offer.criticalCapabilities must be a subset of offer.capabilities');
    }
  }
  if (typeof offer.transcriptHash !== 'string' || !HASH_RE.test(offer.transcriptHash)) {
    throw new TypeError('offer.transcriptHash must be lowercase sha256 hex');
  }
  return { versions, capabilities, criticalCapabilities, transcriptHash: offer.transcriptHash };
}

function bindingHex(peerId, epoch, profile, offer, version, selected) {
  // Length-prefixed fields: no two distinct tuples share an encoding.
  const list = (xs) => xs.map((x) => `${String(x).length}:${x}`).join(',');
  const payload =
    `zion-neg1|${peerId.length}:${peerId}|${epoch}` +
    `|lv[${list(profile.localVersions)}]|lc[${list(profile.localCapabilities)}]` +
    `|ov[${list(offer.versions)}]|oc[${list(offer.capabilities)}]` +
    `|cc[${list(offer.criticalCapabilities)}]` +
    `|sel=${version}|sc[${list(selected)}]|th=${offer.transcriptHash}`;
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

class EpochNegotiationGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    this._o = { ...DEFAULTS, ...options };
    this._profile = validateProfile(this._o);
    // peerId -> {version, capabilities:Set, epoch, expiresAtMs}
    this._pins = new Map();
    this._lastNowMs = null;
    this._counts = {
      negotiated: 0, denied: 0, unknownCritical: 0, noCommonVersion: 0,
      belowMinVersion: 0, missingRequired: 0, epochRegression: 0,
      downgradeVersion: 0, capabilityStripped: 0, pinTableFull: 0,
      pinsCreated: 0, pinsUpgraded: 0, pinsExpired: 0, forgotten: 0,
    };
  }

  _advanceClock(nowMs) {
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
    this._lastNowMs = nowMs;
  }

  _sweepPins(nowMs) {
    let n = 0;
    for (const [peerId, pin] of this._pins) {
      if (nowMs >= pin.expiresAtMs) {
        this._pins.delete(peerId);
        n++;
      }
    }
    this._counts.pinsExpired += n;
    return n;
  }

  negotiate(peerId, epoch, offer, nowMs) {
    checkPeerId(peerId);
    checkEpoch(epoch);
    const checked = checkOffer(offer);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    const deny = (status, counter) => {
      this._counts[counter]++;
      this._counts.denied++;
      return { status };
    };
    this._sweepPins(nowMs);
    const localCapSet = new Set(this._profile.localCapabilities);
    if (checked.criticalCapabilities.some((c) => !localCapSet.has(c))) {
      return deny('unknown-critical-capability', 'unknownCritical');
    }
    const localVersionSet = new Set(this._profile.localVersions);
    const common = checked.versions.filter((v) => localVersionSet.has(v));
    if (common.length === 0) return deny('no-common-version', 'noCommonVersion');
    const version = Math.max(...common);
    if (version < this._o.minVersion) return deny('below-min-version', 'belowMinVersion');
    const offerCapSet = new Set(checked.capabilities);
    if (this._profile.requiredCapabilities.some((c) => !offerCapSet.has(c))) {
      return deny('missing-required-capability', 'missingRequired');
    }
    const selected = this._profile.localCapabilities.filter((c) => offerCapSet.has(c));
    const pin = this._pins.get(peerId);
    if (pin !== undefined) {
      if (epoch < pin.epoch) return deny('epoch-regression', 'epochRegression');
      if (version < pin.version) return deny('downgrade-version', 'downgradeVersion');
      const selectedSet = new Set(selected);
      for (const c of pin.capabilities) {
        if (!selectedSet.has(c)) return deny('capability-stripped', 'capabilityStripped');
      }
    } else if (this._pins.size >= this._o.maxPinnedPeers) {
      return deny('pin-table-full', 'pinTableFull');
    }
    const upgraded = pin !== undefined &&
      (version > pin.version || selected.length > pin.capabilities.size);
    this._pins.set(peerId, {
      version,
      capabilities: new Set(selected),
      epoch,
      expiresAtMs: nowMs + this._o.pinTtlMs,
    });
    if (pin === undefined) this._counts.pinsCreated++;
    else if (upgraded) this._counts.pinsUpgraded++;
    this._counts.negotiated++;
    return {
      status: 'negotiated',
      version,
      capabilities: [...selected],
      binding: bindingHex(peerId, epoch, this._profile, checked, version, selected),
      pinned: pin === undefined ? 'created' : upgraded ? 'upgraded' : 'refreshed',
    };
  }

  forgetPeer(peerId) {
    checkPeerId(peerId);
    if (!this._o.enabled) throw new Error('forgetPeer while disabled');
    const existed = this._pins.delete(peerId);
    if (existed) this._counts.forgotten++;
    return existed;
  }

  prune(nowMs) {
    checkNow(nowMs);
    if (!this._o.enabled) throw new Error('prune while disabled');
    this._advanceClock(nowMs);
    return this._sweepPins(nowMs);
  }

  snapshot() {
    return {
      enabled: this._o.enabled,
      pinnedPeers: this._pins.size,
      ...this._counts,
    };
  }
}

export { EpochNegotiationGuard };
