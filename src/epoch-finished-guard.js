
/**
 * EpochFinishedGuard — opt-in, unwired, default off.
 *
 * TLS 1.3 Finished / verify_data discipline for the epoch plane,
 * in the spirit of RFC 8446 section 4.4.4 (Finished), section
 * 4.4.1 (transcript hash), section 4.4.3 (CertificateVerify) and
 * section 7.1 (key schedule / Finished keys). Queued neighbours
 * own adjacent layers — key schedule (night79, which orders the
 * secrets around the Finished messages but explicitly verifies
 * no Finished MAC or transcript), QUIC HANDSHAKE_DONE (night70,
 * the 1-RTT confirmation frame, not the TLS Finished itself),
 * PSK binder (night83, identity/binder/selection), certificate
 * request (night82), signature algorithms (night78), early data
 * (night57) — but none owns the Finished binding itself, so a
 * client Finished before the server's, a second Finished from
 * either side, a verify_data of the wrong length for the
 * negotiated hash, a MAC that did not verify, a Finished sent
 * outside the handshake protection level, a transcript hash of
 * the wrong length or one that did not progress between the
 * server and client Finished, or a certificate/CertificateVerify
 * presence that contradicts the negotiated authentication mode
 * (certificate vs PSK, client auth none/requested/required)
 * would sail through every other guard. This guard is that
 * single owner: one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in wire
 *   order: noteBegin({hash, authMode, clientAuth}) once the
 *   cipher suite / authentication mode is negotiated (hash =
 *   'sha256' | 'sha384', the TLS 1.3 suite hashes, fixing the
 *   verify_data and transcript-hash length at 32 / 48 bytes;
 *   authMode = 'certificate' | 'psk' | 'psk_dhe', how the
 *   server authenticates; clientAuth = 'none' | 'requested' |
 *   'required'), then noteFinished({sender, verifyDataBytes,
 *   macValid, protectionLevel, transcriptHash,
 *   certificatePresent, certificateVerifyValid}) once per side
 *   (sender = 'server' | 'client'; verifyDataBytes = length of
 *   the received verify_data, never the value; macValid = the
 *   caller's HMAC verification result; protectionLevel = the
 *   record/packet protection the Finished arrived under;
 *   transcriptHash = hex of the transcript hash the Finished
 *   MAC was computed over, as reported by the caller;
 *   certificatePresent / certificateVerifyValid = whether that
 *   side sent a Certificate and whether its CertificateVerify
 *   verified).
 * - Begin discipline: exactly one begin. allowPsk (default
 *   true) gates the PSK auth modes; requireDheWithPsk (default
 *   false) additionally forbids plain 'psk' (no forward
 *   secrecy); requireMutualAuth (default false) requires
 *   clientAuth 'required'.
 * - Finished discipline: server first, then client, exactly
 *   one each. verify_data length must equal the negotiated
 *   hash length and the MAC must have verified. The Finished
 *   must arrive under 'handshake' protection (never plaintext,
 *   early or application keys). The transcript hash must be
 *   hex of exactly the hash length, and the client's must
 *   differ from the server's (the transcript includes the
 *   server Finished by then, so an identical hash means the
 *   caller MACed over a stale transcript). Certificate
 *   presence must match the negotiated mode: in 'certificate'
 *   mode the server must present a certificate with a valid
 *   CertificateVerify; in the PSK modes the server presents
 *   neither. The client presents a certificate only when
 *   client auth was requested or required, must present one
 *   when required, and a presented certificate needs a valid
 *   CertificateVerify while an absent one must not claim one.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a transcript hash.
 *
 * Caller contract: report the real negotiated hash/mode and
 * the real per-Finished fields from the wire, verify the
 * Finished MAC and CertificateVerify cryptographically
 * yourself, and abort on any denial. The guard parses no
 * wire, computes no HMAC or transcript hash, derives no keys,
 * sends no alert; fictional reports give a fictional verdict.
 *
 * Non-claims: not key-schedule ordering (night79), not QUIC
 * HANDSHAKE_DONE / key discard (night70), not PSK
 * offer/selection (night83), not certificate-request
 * discipline (night82), not early-data admission (night57),
 * no WAN/NAT/public-network claim (all evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const DEFAULTS = {
  allowPsk: true,
  requireDheWithPsk: false,
  requireMutualAuth: false,
};
const BOOLS = Object.keys(DEFAULTS);
const HASH_BYTES = { sha256: 32, sha384: 48 };
const AUTH_MODES = new Set(['certificate', 'psk', 'psk_dhe']);
const CLIENT_AUTH = new Set(['none', 'requested', 'required']);
const SENDERS = new Set(['server', 'client']);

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

class EpochFinishedGuard {
  #enabled;
  #opts;
  #begin = null; // { hashBytes, authMode, clientAuth }
  #finished = { server: null, client: null }; // { transcriptHash }
  #admissions = 0;
  #denials = 0;

  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!['enabled', ...BOOLS].includes(k)) {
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
  }

  #deny(reason) {
    this.#denials += 1;
    return { admitted: false, reason };
  }

  #admit() {
    this.#admissions += 1;
    return { admitted: true, reason: null };
  }

  noteBegin(input) {
    exactKeys(input, ['hash', 'authMode', 'clientAuth'], 'begin');
    const { hash, authMode, clientAuth } = input;
    if (typeof hash !== 'string') throw new TypeError('hash must be a string');
    if (typeof authMode !== 'string') throw new TypeError('authMode must be a string');
    if (typeof clientAuth !== 'string') throw new TypeError('clientAuth must be a string');
    if (!this.#enabled) return { admitted: true, reason: null };

    // Fixed denial order.
    if (this.#begin !== null) return this.#deny('already-begun');
    if (!Object.prototype.hasOwnProperty.call(HASH_BYTES, hash)) {
      return this.#deny('unknown-hash');
    }
    if (!AUTH_MODES.has(authMode)) return this.#deny('unknown-auth-mode');
    if (!CLIENT_AUTH.has(clientAuth)) return this.#deny('unknown-client-auth');
    if (!this.#opts.allowPsk && authMode !== 'certificate') {
      return this.#deny('psk-not-allowed');
    }
    if (this.#opts.requireDheWithPsk && authMode === 'psk') {
      return this.#deny('dhe-required-with-psk');
    }
    if (this.#opts.requireMutualAuth && clientAuth !== 'required') {
      return this.#deny('mutual-auth-required');
    }
    this.#begin = { hashBytes: HASH_BYTES[hash], authMode, clientAuth };
    return this.#admit();
  }

  noteFinished(input) {
    exactKeys(input, ['sender', 'verifyDataBytes', 'macValid', 'protectionLevel',
      'transcriptHash', 'certificatePresent', 'certificateVerifyValid'], 'finished');
    const { sender, verifyDataBytes, macValid, protectionLevel,
      transcriptHash, certificatePresent, certificateVerifyValid } = input;
    if (typeof sender !== 'string') throw new TypeError('sender must be a string');
    if (!Number.isInteger(verifyDataBytes) || verifyDataBytes < 0) {
      throw new TypeError('verifyDataBytes must be a non-negative integer');
    }
    if (typeof macValid !== 'boolean') throw new TypeError('macValid must be a boolean');
    if (typeof protectionLevel !== 'string') {
      throw new TypeError('protectionLevel must be a string');
    }
    if (typeof transcriptHash !== 'string') {
      throw new TypeError('transcriptHash must be a string');
    }
    if (typeof certificatePresent !== 'boolean') {
      throw new TypeError('certificatePresent must be a boolean');
    }
    if (typeof certificateVerifyValid !== 'boolean') {
      throw new TypeError('certificateVerifyValid must be a boolean');
    }
    if (!this.#enabled) return { admitted: true, reason: null };

    // Fixed denial order.
    if (this.#begin === null) return this.#deny('not-begun');
    if (!SENDERS.has(sender)) return this.#deny('unknown-sender');
    if (this.#finished[sender] !== null) return this.#deny('duplicate-finished');
    if (sender === 'client' && this.#finished.server === null) {
      return this.#deny('client-before-server');
    }
    if (verifyDataBytes !== this.#begin.hashBytes) {
      return this.#deny('verify-data-length-mismatch');
    }
    if (!macValid) return this.#deny('mac-invalid');
    if (protectionLevel !== 'handshake') return this.#deny('protection-level-invalid');
    const lowered = transcriptHash.toLowerCase();
    if (!isHex(transcriptHash) || transcriptHash.length / 2 !== this.#begin.hashBytes) {
      return this.#deny('transcript-hash-invalid');
    }
    if (sender === 'client' && lowered === this.#finished.server.transcriptHash) {
      return this.#deny('transcript-not-progressed');
    }
    if (sender === 'server') {
      if (this.#begin.authMode === 'certificate' && !certificatePresent) {
        return this.#deny('server-certificate-missing');
      }
      if (this.#begin.authMode !== 'certificate' && certificatePresent) {
        return this.#deny('spurious-server-certificate');
      }
    } else {
      if (this.#begin.clientAuth === 'required' && !certificatePresent) {
        return this.#deny('client-certificate-missing');
      }
      if (this.#begin.clientAuth === 'none' && certificatePresent) {
        return this.#deny('spurious-client-certificate');
      }
    }
    if (certificatePresent && !certificateVerifyValid) {
      return this.#deny('certificate-verify-invalid');
    }
    if (!certificatePresent && certificateVerifyValid) {
      return this.#deny('spurious-certificate-verify');
    }
    this.#finished[sender] = { transcriptHash: lowered };
    return this.#admit();
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#begin = null;
    this.#finished = { server: null, client: null };
    this.#admissions = 0;
    this.#denials = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      begun: this.#begin !== null,
      hashBytes: this.#begin === null ? 0 : this.#begin.hashBytes,
      certificateAuth: this.#begin !== null && this.#begin.authMode === 'certificate',
      pskAuth: this.#begin !== null && this.#begin.authMode !== 'certificate',
      clientAuthRequested: this.#begin !== null && this.#begin.clientAuth !== 'none',
      clientAuthRequired: this.#begin !== null && this.#begin.clientAuth === 'required',
      serverFinished: this.#finished.server !== null,
      clientFinished: this.#finished.client !== null,
      complete: this.#finished.server !== null && this.#finished.client !== null,
      admissions: this.#admissions,
      denials: this.#denials,
    };
  }
}

export { EpochFinishedGuard };
