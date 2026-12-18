
/**
 * EpochApplicationSettingsGuard — opt-in, unwired, default off.
 *
 * TLS Application-Layer Protocol Settings (ALPS) discipline for
 * the epoch plane, in the spirit of draft-ietf-tls-alps (the
 * application_settings extension, plus its legacy codepoint
 * variant). Queued neighbours own adjacent layers — ALPN
 * offer/selection itself (night77), TLS extension placement
 * (night80), hello-retry group/cookie echo (night75) — but
 * none owns the settings binding: the client lists the ALPN
 * protocols it accepts settings for, and the server may then
 * send settings in EncryptedExtensions only for the protocol
 * actually selected, only if that protocol was in the client's
 * settings list, and only under the same extension variant the
 * client offered. Without that owner, wiring either applies
 * settings negotiated for one protocol to another (a
 * cross-protocol confusion: settings bytes are opaque and
 * protocol-defined, so the wrong consumer parses attacker- or
 * peer-shaped input), accepts settings the client never opted
 * into, or mixes the legacy and current codepoints and
 * silently disagrees about which settings were negotiated.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG, no clock. One instance per connection
 *   attempt. The caller reports, in wire order:
 *   noteClientHello({variant, offeredProtocols}),
 *   optionally noteSecondClientHello(same) after a
 *   HelloRetryRequest, noteAlpnSelection({selectedProtocol})
 *   (null = no ALPN selected), and
 *   noteEncryptedExtensions({settingsVariant, settingsProtocol,
 *   settingsBytes}) describing the server's settings extension
 *   (variant 'absent' = server sent none).
 * - variant / settingsVariant is 'current', 'legacy' or
 *   'absent'. A present variant must offer a non-empty,
 *   duplicate-free protocol list (at most maxOfferedProtocols,
 *   default 16); 'absent' must offer none. The second
 *   ClientHello must repeat variant and list exactly — a retry
 *   is not a chance to renegotiate settings scope.
 * - Server settings are admitted only when the client offered
 *   a present variant, the server variant matches it exactly,
 *   an ALPN protocol was selected, the settings are for that
 *   selected protocol, that protocol was in the client's
 *   settings list, and settingsBytes is at most
 *   maxSettingsBytes (default 16384). Omitting settings is
 *   always admissible unless the optional local policy
 *   requireSettingsWhenOffered (default false, not a draft
 *   requirement) is on and the selected protocol was offered.
 * - Each event is noted at most once and in order; denials
 *   are fail-closed and unmutated (only the denials counter
 *   moves), checked in a fixed order (see code). Inputs are
 *   exact-keys validated; invalid shape/type (caller bug)
 *   throws unmutated, even when disabled. reset() restores
 *   the initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never protocol names or
 *   settings bytes/content.
 *
 * Caller contract: report the offered list, the ALPN outcome
 * and the EncryptedExtensions settings honestly, in wire
 * order; abort the handshake on denial. The guard parses no
 * wire, reads no extension encoding, and never sees settings
 * content (length only); fictional reports give a fictional
 * verdict.
 *
 * Non-claims: not ALPN selection legality (night77 — whether
 * the selected protocol was ALPN-offered is its call; here
 * the selection is only the binding target), not extension
 * placement (night80), not hello-retry (night75), no
 * WAN/NAT claim (evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call). ALPS
 * is a draft, not an RFC; the variant labels are abstract
 * and no codepoint is asserted on the wire.
 */

const VARIANTS = new Set(['current', 'legacy', 'absent']);
const MAX_PROTOCOLS_HARD = 256;
const MAX_SETTINGS_HARD = 16 * 1024 * 1024;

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

function checkProtocolName(value, what) {
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > 255 ||
    ![...value].every((c) => c >= '!' && c <= '~')
  ) {
    throw new TypeError(`${what} must be 1..255 printable ASCII characters, no spaces`);
  }
}

function checkHelloShape(input, what) {
  exactKeys(input, ['variant', 'offeredProtocols'], `${what} input`);
  if (!VARIANTS.has(input.variant)) {
    throw new TypeError(`variant must be one of: ${[...VARIANTS].join(', ')}`);
  }
  if (!Array.isArray(input.offeredProtocols) || input.offeredProtocols.length > MAX_PROTOCOLS_HARD) {
    throw new TypeError(`offeredProtocols must be an array of at most ${MAX_PROTOCOLS_HARD} names`);
  }
  for (const p of input.offeredProtocols) checkProtocolName(p, 'offeredProtocols entry');
}

class EpochApplicationSettingsGuard {
  constructor(config = {}) {
    if (config === null || typeof config !== 'object' || Array.isArray(config)) {
      throw new TypeError('config must be a plain object');
    }
    exactKeys(
      {
        enabled: false,
        maxOfferedProtocols: 16,
        maxSettingsBytes: 16384,
        requireSettingsWhenOffered: false,
        ...config,
      },
      ['enabled', 'maxOfferedProtocols', 'maxSettingsBytes', 'requireSettingsWhenOffered'],
      'config',
    );
    const {
      enabled = false,
      maxOfferedProtocols = 16,
      maxSettingsBytes = 16384,
      requireSettingsWhenOffered = false,
    } = config;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!Number.isInteger(maxOfferedProtocols) || maxOfferedProtocols < 1 || maxOfferedProtocols > 64) {
      throw new TypeError('maxOfferedProtocols must be an integer in 1..64');
    }
    if (!Number.isInteger(maxSettingsBytes) || maxSettingsBytes < 0 || maxSettingsBytes > MAX_SETTINGS_HARD) {
      throw new TypeError(`maxSettingsBytes must be an integer in 0..${MAX_SETTINGS_HARD}`);
    }
    if (typeof requireSettingsWhenOffered !== 'boolean') {
      throw new TypeError('requireSettingsWhenOffered must be a boolean');
    }
    this.enabled = enabled;
    this.maxOfferedProtocols = maxOfferedProtocols;
    this.maxSettingsBytes = maxSettingsBytes;
    this.requireSettingsWhenOffered = requireSettingsWhenOffered;
    this.resetState();
  }

  resetState() {
    this.offer = null; // {variant, protocols: string[]}
    this.secondHelloSeen = false;
    this.selectionSeen = false;
    this.selectedProtocol = null;
    this.settingsSeen = false;
    this.settingsPresent = false;
    this.admitted = 0;
    this.denied = 0;
    this.settingsBytesTotal = 0;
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

  // Returns a denial reason for a malformed offer, else null.
  offerProblem({ variant, offeredProtocols }) {
    if (variant === 'absent' && offeredProtocols.length > 0) {
      return 'settings-offer-without-extension';
    }
    if (variant !== 'absent' && offeredProtocols.length === 0) {
      return 'empty-settings-offer';
    }
    if (offeredProtocols.length > this.maxOfferedProtocols) {
      return 'too-many-offered-protocols';
    }
    if (new Set(offeredProtocols).size !== offeredProtocols.length) {
      return 'duplicate-offered-protocol';
    }
    return null;
  }

  noteClientHello(input) {
    checkHelloShape(input, 'noteClientHello');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.offer !== null) return this.deny('duplicate-client-hello');
    const problem = this.offerProblem(input);
    if (problem) return this.deny(problem);
    this.offer = { variant: input.variant, protocols: [...input.offeredProtocols] };
    return this.admit();
  }

  noteSecondClientHello(input) {
    checkHelloShape(input, 'noteSecondClientHello');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.offer === null) return this.deny('second-client-hello-before-client-hello');
    if (this.secondHelloSeen) return this.deny('duplicate-second-client-hello');
    if (this.selectionSeen) return this.deny('second-client-hello-after-selection');
    const problem = this.offerProblem(input);
    if (problem) return this.deny(problem);
    const sameList =
      input.offeredProtocols.length === this.offer.protocols.length &&
      input.offeredProtocols.every((p, i) => p === this.offer.protocols[i]);
    if (input.variant !== this.offer.variant || !sameList) {
      return this.deny('settings-offer-changed-on-retry');
    }
    this.secondHelloSeen = true;
    return this.admit();
  }

  noteAlpnSelection(input) {
    exactKeys(input, ['selectedProtocol'], 'noteAlpnSelection input');
    if (input.selectedProtocol !== null) {
      checkProtocolName(input.selectedProtocol, 'selectedProtocol');
    }
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.offer === null) return this.deny('selection-before-client-hello');
    if (this.selectionSeen) return this.deny('duplicate-alpn-selection');
    this.selectionSeen = true;
    this.selectedProtocol = input.selectedProtocol;
    return this.admit();
  }

  noteEncryptedExtensions(input) {
    exactKeys(
      input,
      ['settingsVariant', 'settingsProtocol', 'settingsBytes'],
      'noteEncryptedExtensions input',
    );
    if (!VARIANTS.has(input.settingsVariant)) {
      throw new TypeError(`settingsVariant must be one of: ${[...VARIANTS].join(', ')}`);
    }
    if (input.settingsProtocol !== null) {
      checkProtocolName(input.settingsProtocol, 'settingsProtocol');
    }
    if (
      !Number.isInteger(input.settingsBytes) ||
      input.settingsBytes < 0 ||
      input.settingsBytes > MAX_SETTINGS_HARD
    ) {
      throw new TypeError(`settingsBytes must be an integer in 0..${MAX_SETTINGS_HARD}`);
    }
    if (!this.enabled) return { admitted: true, reason: null };
    if (!this.selectionSeen) return this.deny('settings-before-alpn-selection');
    if (this.settingsSeen) return this.deny('duplicate-server-settings');
    if (input.settingsVariant === 'absent') {
      if (input.settingsProtocol !== null || input.settingsBytes !== 0) {
        return this.deny('settings-absent-contradiction');
      }
      if (
        this.requireSettingsWhenOffered &&
        this.offer.variant !== 'absent' &&
        this.selectedProtocol !== null &&
        this.offer.protocols.includes(this.selectedProtocol)
      ) {
        return this.deny('settings-required-but-absent');
      }
      this.settingsSeen = true;
      this.settingsPresent = false;
      return this.admit();
    }
    if (this.offer.variant === 'absent') return this.deny('settings-without-client-offer');
    if (input.settingsVariant !== this.offer.variant) {
      return this.deny('settings-variant-mismatch');
    }
    if (this.selectedProtocol === null) return this.deny('settings-without-alpn-selection');
    if (input.settingsProtocol !== this.selectedProtocol) {
      return this.deny('settings-for-unselected-protocol');
    }
    if (!this.offer.protocols.includes(this.selectedProtocol)) {
      return this.deny('settings-for-unoffered-protocol');
    }
    if (input.settingsBytes > this.maxSettingsBytes) return this.deny('settings-too-large');
    this.settingsSeen = true;
    this.settingsPresent = true;
    this.settingsBytesTotal += input.settingsBytes;
    return this.admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admitted: this.admitted,
      denied: this.denied,
      clientHelloSeen: this.offer !== null,
      settingsOffered: this.offer !== null && this.offer.variant !== 'absent',
      offeredProtocolCount: this.offer === null ? 0 : this.offer.protocols.length,
      secondClientHelloSeen: this.secondHelloSeen,
      alpnSelectionSeen: this.selectionSeen,
      alpnSelected: this.selectionSeen && this.selectedProtocol !== null,
      selectedProtocolOfferedForSettings:
        this.offer !== null &&
        this.selectedProtocol !== null &&
        this.offer.protocols.includes(this.selectedProtocol),
      serverSettingsSeen: this.settingsSeen,
      serverSettingsPresent: this.settingsPresent,
      settingsBytesTotal: this.settingsBytesTotal,
    };
  }
}

export { EpochApplicationSettingsGuard };
