
/**
 * EpochEncryptedClientHelloGuard — opt-in, unwired, default off.
 *
 * Encrypted Client Hello (ECH) discipline for the epoch plane,
 * in the spirit of draft-ietf-tls-esni. Queued neighbours own
 * adjacent layers — SNI discipline (night81), TLS extension
 * placement (night80), hello-retry group/cookie echo
 * (night75), ALPN selection (night77), ALPS settings binding
 * (night95) — but none owns the ECH offer/acceptance binding:
 * the client offers an encrypted inner hello under one config
 * (outer name = the config's public name), or a GREASE offer
 * that exists only to keep the extension exercised, or no
 * offer at all; the server then either accepts (proved by a
 * valid acceptance signal, never by assertion alone), or does
 * not accept, in which case it may hand back retry configs —
 * which the client may only trust once the outer certificate
 * (for the public name) has been verified. Without that
 * owner, wiring can be talked into treating a rejected or
 * GREASE offer as accepted (the inner hello's names and
 * parameters silently exposed or misbound), trusting retry
 * configs from an unverified outer endpoint (a redirection
 * primitive), or letting a hello-retry swap the config under
 * an in-flight offer.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG, no clock. One instance per connection
 *   attempt. The caller reports, in wire order:
 *   noteClientHello({offerKind, configId, payloadBytes,
 *   outerNameIsPublicName}), optionally
 *   noteSecondClientHello(same) after a HelloRetryRequest,
 *   noteServerHello({accepted, signalValid}), and
 *   noteEncryptedExtensions({retryConfigCount,
 *   outerCertificateVerified}).
 * - offerKind is 'real', 'grease' or 'absent'. A real offer
 *   needs a configId (0..255), a non-empty payload of at most
 *   maxPayloadBytes (default 16384), and the outer name equal
 *   to the config's public name. A GREASE offer needs a
 *   (random) configId and a non-empty capped payload, and is
 *   not bound to any config public name. 'absent' must carry
 *   no configId, no payload and no public-name claim. The
 *   second ClientHello must repeat offerKind and configId
 *   exactly — a retry is not a chance to swap configs (the
 *   payload is re-encrypted, so its length may change).
 * - Acceptance is admitted only for a real offer with a valid
 *   acceptance signal: never without an offer, never for
 *   GREASE (undecryptable by construction; a claimed
 *   acceptance is confusion or attack), never on an invalid
 *   signal, and a valid signal without acceptance is a
 *   contradiction. Non-acceptance is always admissible unless
 *   the optional local policy requireEchAcceptance (default
 *   false, not a draft requirement) is on and the offer was
 *   real.
 * - Retry configs (retryConfigCount > 0, at most
 *   maxRetryConfigs, default 8) are admitted only after a
 *   non-accepted real or GREASE offer, and only once the
 *   outer certificate has been verified; never after
 *   acceptance, never without an offer.
 * - Each event is noted at most once and in order; denials
 *   are fail-closed and unmutated (only the denials counter
 *   moves), checked in a fixed order (see code). Inputs are
 *   exact-keys validated; invalid shape/type (caller bug)
 *   throws unmutated, even when disabled. reset() restores
 *   the initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never config ids, names or
 *   payload content.
 *
 * Caller contract: report the offer, the acceptance signal
 * verification result and the EncryptedExtensions retry
 * configs honestly, in wire order; abort the handshake on
 * denial. The guard parses no wire, decrypts nothing, checks
 * no HPKE suite and never sees inner-hello content (payload
 * length only); fictional reports give a fictional verdict.
 *
 * Non-claims: not SNI legality (night81), not extension
 * placement (night80), not hello-retry (night75), not config
 * fetching or DNS discovery, no WAN/NAT claim (evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call). ECH is a draft, not an RFC; the offer
 * labels are abstract and no codepoint is asserted.
 */

const OFFER_KINDS = new Set(['real', 'grease', 'absent']);
const MAX_PAYLOAD_HARD = 16 * 1024 * 1024;
const MAX_RETRY_CONFIGS_HARD = 1024;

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

function checkHelloShape(input, what) {
  exactKeys(
    input,
    ['offerKind', 'configId', 'payloadBytes', 'outerNameIsPublicName'],
    `${what} input`,
  );
  if (!OFFER_KINDS.has(input.offerKind)) {
    throw new TypeError(`offerKind must be one of: ${[...OFFER_KINDS].join(', ')}`);
  }
  if (
    input.configId !== null &&
    (!Number.isInteger(input.configId) || input.configId < 0 || input.configId > 255)
  ) {
    throw new TypeError('configId must be null or an integer in 0..255');
  }
  if (
    !Number.isInteger(input.payloadBytes) ||
    input.payloadBytes < 0 ||
    input.payloadBytes > MAX_PAYLOAD_HARD
  ) {
    throw new TypeError(`payloadBytes must be an integer in 0..${MAX_PAYLOAD_HARD}`);
  }
  if (typeof input.outerNameIsPublicName !== 'boolean') {
    throw new TypeError('outerNameIsPublicName must be a boolean');
  }
}

class EpochEncryptedClientHelloGuard {
  constructor(config = {}) {
    if (config === null || typeof config !== 'object' || Array.isArray(config)) {
      throw new TypeError('config must be a plain object');
    }
    exactKeys(
      {
        enabled: false,
        maxPayloadBytes: 16384,
        maxRetryConfigs: 8,
        requireEchAcceptance: false,
        ...config,
      },
      ['enabled', 'maxPayloadBytes', 'maxRetryConfigs', 'requireEchAcceptance'],
      'config',
    );
    const {
      enabled = false,
      maxPayloadBytes = 16384,
      maxRetryConfigs = 8,
      requireEchAcceptance = false,
    } = config;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (
      !Number.isInteger(maxPayloadBytes) ||
      maxPayloadBytes < 1 ||
      maxPayloadBytes > MAX_PAYLOAD_HARD
    ) {
      throw new TypeError(`maxPayloadBytes must be an integer in 1..${MAX_PAYLOAD_HARD}`);
    }
    if (
      !Number.isInteger(maxRetryConfigs) ||
      maxRetryConfigs < 0 ||
      maxRetryConfigs > 64
    ) {
      throw new TypeError('maxRetryConfigs must be an integer in 0..64');
    }
    if (typeof requireEchAcceptance !== 'boolean') {
      throw new TypeError('requireEchAcceptance must be a boolean');
    }
    this.enabled = enabled;
    this.maxPayloadBytes = maxPayloadBytes;
    this.maxRetryConfigs = maxRetryConfigs;
    this.requireEchAcceptance = requireEchAcceptance;
    this.resetState();
  }

  resetState() {
    this.offer = null; // {offerKind, configId}
    this.secondHelloSeen = false;
    this.serverHelloSeen = false;
    this.accepted = false;
    this.encryptedExtensionsSeen = false;
    this.retryConfigCount = 0;
    this.admitted = 0;
    this.denied = 0;
    this.payloadBytesTotal = 0;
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
  offerProblem({ offerKind, configId, payloadBytes, outerNameIsPublicName }) {
    if (offerKind === 'absent') {
      if (configId !== null || payloadBytes !== 0 || outerNameIsPublicName) {
        return 'ech-absent-contradiction';
      }
      return null;
    }
    if (configId === null) return 'ech-offer-without-config-id';
    if (payloadBytes === 0) return 'ech-payload-empty';
    if (payloadBytes > this.maxPayloadBytes) return 'ech-payload-too-large';
    if (offerKind === 'real' && !outerNameIsPublicName) {
      return 'outer-name-not-public-name';
    }
    if (offerKind === 'grease' && outerNameIsPublicName) {
      return 'grease-claims-public-name';
    }
    return null;
  }

  noteClientHello(input) {
    checkHelloShape(input, 'noteClientHello');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.offer !== null) return this.deny('duplicate-client-hello');
    const problem = this.offerProblem(input);
    if (problem) return this.deny(problem);
    this.offer = { offerKind: input.offerKind, configId: input.configId };
    this.payloadBytesTotal += input.payloadBytes;
    return this.admit();
  }

  noteSecondClientHello(input) {
    checkHelloShape(input, 'noteSecondClientHello');
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.offer === null) return this.deny('second-client-hello-before-client-hello');
    if (this.secondHelloSeen) return this.deny('duplicate-second-client-hello');
    if (this.serverHelloSeen) return this.deny('second-client-hello-after-server-hello');
    const problem = this.offerProblem(input);
    if (problem) return this.deny(problem);
    if (input.offerKind !== this.offer.offerKind || input.configId !== this.offer.configId) {
      return this.deny('ech-offer-changed-on-retry');
    }
    this.secondHelloSeen = true;
    this.payloadBytesTotal += input.payloadBytes;
    return this.admit();
  }

  noteServerHello(input) {
    exactKeys(input, ['accepted', 'signalValid'], 'noteServerHello input');
    if (typeof input.accepted !== 'boolean') {
      throw new TypeError('accepted must be a boolean');
    }
    if (typeof input.signalValid !== 'boolean') {
      throw new TypeError('signalValid must be a boolean');
    }
    if (!this.enabled) return { admitted: true, reason: null };
    if (this.offer === null) return this.deny('server-hello-before-client-hello');
    if (this.serverHelloSeen) return this.deny('duplicate-server-hello');
    if (input.accepted && this.offer.offerKind === 'absent') {
      return this.deny('acceptance-without-offer');
    }
    if (input.accepted && this.offer.offerKind === 'grease') {
      return this.deny('grease-accepted');
    }
    if (input.accepted && !input.signalValid) {
      return this.deny('acceptance-signal-invalid');
    }
    if (!input.accepted && input.signalValid) {
      return this.deny('acceptance-signal-without-acceptance');
    }
    if (
      !input.accepted &&
      this.requireEchAcceptance &&
      this.offer.offerKind === 'real'
    ) {
      return this.deny('ech-required-but-not-accepted');
    }
    this.serverHelloSeen = true;
    this.accepted = input.accepted;
    return this.admit();
  }

  noteEncryptedExtensions(input) {
    exactKeys(
      input,
      ['retryConfigCount', 'outerCertificateVerified'],
      'noteEncryptedExtensions input',
    );
    if (
      !Number.isInteger(input.retryConfigCount) ||
      input.retryConfigCount < 0 ||
      input.retryConfigCount > MAX_RETRY_CONFIGS_HARD
    ) {
      throw new TypeError(
        `retryConfigCount must be an integer in 0..${MAX_RETRY_CONFIGS_HARD}`,
      );
    }
    if (typeof input.outerCertificateVerified !== 'boolean') {
      throw new TypeError('outerCertificateVerified must be a boolean');
    }
    if (!this.enabled) return { admitted: true, reason: null };
    if (!this.serverHelloSeen) {
      return this.deny('encrypted-extensions-before-server-hello');
    }
    if (this.encryptedExtensionsSeen) {
      return this.deny('duplicate-encrypted-extensions');
    }
    if (input.retryConfigCount > 0) {
      if (this.offer.offerKind === 'absent') {
        return this.deny('retry-configs-without-offer');
      }
      if (this.accepted) return this.deny('retry-configs-after-acceptance');
      if (input.retryConfigCount > this.maxRetryConfigs) {
        return this.deny('too-many-retry-configs');
      }
      if (!input.outerCertificateVerified) {
        return this.deny('retry-configs-before-outer-cert-verification');
      }
    }
    this.encryptedExtensionsSeen = true;
    this.retryConfigCount = input.retryConfigCount;
    return this.admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admitted: this.admitted,
      denied: this.denied,
      clientHelloSeen: this.offer !== null,
      echOffered: this.offer !== null && this.offer.offerKind === 'real',
      greaseOffered: this.offer !== null && this.offer.offerKind === 'grease',
      secondClientHelloSeen: this.secondHelloSeen,
      serverHelloSeen: this.serverHelloSeen,
      echAccepted: this.serverHelloSeen && this.accepted,
      encryptedExtensionsSeen: this.encryptedExtensionsSeen,
      retryConfigCount: this.retryConfigCount,
      payloadBytesTotal: this.payloadBytesTotal,
    };
  }
}

export { EpochEncryptedClientHelloGuard };
