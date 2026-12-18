
import crypto from 'node:crypto';

/**
 * EpochReturnRoutabilityGuard — opt-in, unwired, default off, no timers.
 *
 * Stateless return-routability cookie for the epoch plane: proof that
 * an endpoint can actually receive at the address it claims, obtained
 * BEFORE any per-peer state is allocated. The queued guards all start
 * after that point: the pending-handshake table (night40) allocates a
 * bounded slot per attempt, the session registry registers established
 * peers, session tickets (night39) credential a known returning peer,
 * and path validation (night33) bounds sends toward a candidate
 * endpoint of an already-established peer while explicitly doing "no
 * challenge crypto" (promotion is the caller's assertion). Nothing
 * owns the pre-state window, so a spoofed-source flood can force
 * pending-handshake/session allocations — and any handshake response
 * bytes — toward victims who never asked, until those tables fill and
 * honest joins are denied. This slice is the classic fix (QUIC Retry /
 * DTLS HelloVerifyRequest shape): answer the first packet with a small
 * cookie and allocate nothing; only a peer that echoes the cookie has
 * shown it receives at that endpoint.
 *
 * Semantics:
 * - Disabled (default) never withholds: issue()/verify() return status
 *   'disabled' and hold no state (no secret required), so default
 *   behavior and wire are unchanged. State calls (prune, rotate) throw
 *   while disabled.
 * - Enabled requires a caller-supplied secret of 32..1024 bytes
 *   (string = UTF-8 bytes, or Buffer). The secret is never returned,
 *   logged or snapshotted. An optional previousSecret is accepted for
 *   verification only, so rotation does not invalidate cookies already
 *   in flight; rotate(newSecret) demotes current to previous and drops
 *   the older one, so a cookie survives at most one rotation.
 * - issue(endpointId, epoch, nonce, nowMs) is stateless: it records
 *   nothing, however many cookies are issued to however many spoofed
 *   endpoints. endpointId is an opaque caller ID (1..128 chars, no
 *   control characters; the caller decides how an address maps to it)
 *   and never appears in the cookie or snapshot. nonce is caller
 *   supplied from its own CSPRNG (16..64 chars of [A-Za-z0-9_-]); this
 *   slice generates no randomness. The cookie is
 *   `rr1.<issuedAtMs>.<nonce>.<hmac-sha256 hex>` where the MAC binds
 *   endpointId, epoch, nonce and issuedAtMs under a length-prefixed
 *   canonical encoding (no field-boundary ambiguity). Issuing twice
 *   with identical inputs yields the identical cookie — nonce
 *   uniqueness is the caller's job, and single-use (below) makes a
 *   reused nonce fail closed rather than double-spend.
 * - verify(endpointId, epoch, cookie, nowMs) checks, in order: strict
 *   cookie shape ('malformed'), age ('expired' at or after
 *   issuedAtMs + cookieTtlMs, 'not-yet-valid' if issued in the
 *   future), MAC under current then previous secret with
 *   timingSafeEqual ('invalid' — wrong endpoint, wrong epoch, tampered
 *   nonce/MAC and unknown secret are indistinguishable, so verify is
 *   not an oracle for which field was wrong), single-use ('replayed'),
 *   and redeemed-cache capacity ('redeemed-full'). Success
 *   ('verified') records only sha256(cookie) until the cookie's own
 *   expiry: issuance is stateless, but redemption is remembered just
 *   long enough to refuse a second spend. Epoch binding is exact;
 *   after rollover the caller issues a fresh cookie (TTL is short).
 * - Bounds fail closed, never evict: at most maxRedeemed redeemed
 *   hashes are kept; expired ones are swept before the bound is
 *   checked, and if the cache is still full verify denies rather than
 *   accept a cookie it cannot mark spent (accepting unrecorded would
 *   silently re-enable replay exactly under flood). prune(nowMs)
 *   sweeps expired redeemed hashes on the caller's poll; no timers.
 * - Clock regression and invalid inputs throw, mutating nothing.
 *   snapshot() is counts only: no endpoint IDs, nonces, cookies or
 *   secret material.
 *
 * Non-claims: a verified cookie proves only that something at the
 * endpoint echoed it — not identity, not authorization, not NAT
 * traversal. It does not bound the size of the caller's cookie
 * response (keep it no larger than the triggering packet, or the
 * reflection problem returns), parse wire frames, or persist across
 * restarts (redeemed hashes die with the process; a restart with the
 * same secret could re-accept a still-live cookie once — rotate the
 * secret on restart if that matters).
 */

const DEFAULTS = {
  enabled: false,
  secret: null,
  previousSecret: null,
  cookieTtlMs: 30000,
  maxRedeemed: 4096,
};

const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const COOKIE_RE = /^rr1\.([0-9]{1,16})\.([A-Za-z0-9_-]{16,64})\.([0-9a-f]{64})$/;

function secretBytes(secret, name) {
  if (typeof secret === 'string') {
    const b = Buffer.from(secret, 'utf8');
    if (b.length < 32 || b.length > 1024) {
      throw new RangeError(`${name} must be 32..1024 bytes`);
    }
    return b;
  }
  if (Buffer.isBuffer(secret)) {
    if (secret.length < 32 || secret.length > 1024) {
      throw new RangeError(`${name} must be 32..1024 bytes`);
    }
    return Buffer.from(secret); // copy: caller mutation must not rekey us
  }
  throw new TypeError(`${name} must be a string or Buffer`);
}

function validateOptions(o) {
  if (typeof o.enabled !== 'boolean') throw new TypeError('enabled must be boolean');
  if (!Number.isInteger(o.cookieTtlMs) || o.cookieTtlMs < 1000 || o.cookieTtlMs > 300000) {
    throw new RangeError('cookieTtlMs must be an integer in [1000, 300000]');
  }
  if (!Number.isInteger(o.maxRedeemed) || o.maxRedeemed < 1 || o.maxRedeemed > 1048576) {
    throw new RangeError('maxRedeemed must be an integer in [1, 1048576]');
  }
  if (o.enabled && o.secret === null) {
    throw new TypeError('secret is required when enabled');
  }
  if (!o.enabled && (o.secret !== null || o.previousSecret !== null)) {
    // Fail closed on a likely wiring mistake: a secret supplied while
    // disabled would otherwise sit unused while the caller believes
    // cookies are being checked.
    throw new TypeError('secret/previousSecret require enabled: true');
  }
}

function checkEndpointId(endpointId) {
  if (
    typeof endpointId !== 'string' ||
    endpointId.length === 0 ||
    endpointId.length > 128 ||
    /[\u0000-\u001f\u007f]/.test(endpointId)
  ) {
    throw new TypeError('endpointId must be a string of 1..128 chars, no control chars');
  }
}
function checkNonce(nonce) {
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) {
    throw new TypeError('nonce must be 16..64 chars of [A-Za-z0-9_-]');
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
function checkCookie(cookie) {
  if (typeof cookie !== 'string' || cookie.length === 0 || cookie.length > 256) {
    throw new TypeError('cookie must be a string of 1..256 chars');
  }
}

function macHex(secret, endpointId, epoch, nonce, issuedAtMs) {
  // Length-prefixed fields: no two distinct tuples share an encoding.
  const payload =
    `zion-rr1|${endpointId.length}:${endpointId}` +
    `|${epoch}|${nonce.length}:${nonce}|${issuedAtMs}`;
  return crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
}

class EpochReturnRoutabilityGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    this._o = { ...DEFAULTS, ...options };
    validateOptions(this._o);
    this._secret = this._o.secret === null ? null : secretBytes(this._o.secret, 'secret');
    this._previousSecret =
      this._o.previousSecret === null
        ? null
        : secretBytes(this._o.previousSecret, 'previousSecret');
    if (
      this._secret !== null &&
      this._previousSecret !== null &&
      this._secret.equals(this._previousSecret)
    ) {
      throw new TypeError('previousSecret must differ from secret');
    }
    // sha256(cookie) hex -> cookie expiry ms. Only redeemed cookies.
    this._redeemed = new Map();
    this._lastNowMs = null;
    this._counts = {
      issued: 0, verified: 0, denied: 0, malformed: 0, expired: 0,
      notYetValid: 0, invalid: 0, replayed: 0, redeemedFull: 0, rotations: 0,
    };
  }

  _advanceClock(nowMs) {
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
    this._lastNowMs = nowMs;
  }

  _sweepRedeemed(nowMs) {
    let n = 0;
    for (const [hash, expiresAtMs] of this._redeemed) {
      if (nowMs >= expiresAtMs) {
        this._redeemed.delete(hash);
        n++;
      }
    }
    return n;
  }

  issue(endpointId, epoch, nonce, nowMs) {
    checkEndpointId(endpointId);
    checkEpoch(epoch);
    checkNonce(nonce);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    const mac = macHex(this._secret, endpointId, epoch, nonce, nowMs);
    this._counts.issued++;
    return {
      status: 'issued',
      cookie: `rr1.${nowMs}.${nonce}.${mac}`,
      expiresAtMs: nowMs + this._o.cookieTtlMs,
    };
  }

  verify(endpointId, epoch, cookie, nowMs) {
    checkEndpointId(endpointId);
    checkEpoch(epoch);
    checkCookie(cookie);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    const deny = (status, counter) => {
      this._counts[counter]++;
      this._counts.denied++;
      return { status };
    };
    const m = COOKIE_RE.exec(cookie);
    if (!m) return deny('malformed', 'malformed');
    const issuedAtMs = Number(m[1]);
    const nonce = m[2];
    const presentedMac = Buffer.from(m[3], 'hex');
    // Canonical form only: a reformatted issuedAtMs (leading zeros)
    // would hash differently in the redeemed cache and bypass
    // single-use while carrying the same valid MAC.
    if (!Number.isSafeInteger(issuedAtMs) || String(issuedAtMs) !== m[1]) {
      return deny('malformed', 'malformed');
    }
    if (issuedAtMs > nowMs) return deny('not-yet-valid', 'notYetValid');
    if (nowMs >= issuedAtMs + this._o.cookieTtlMs) return deny('expired', 'expired');
    const secrets = this._previousSecret
      ? [this._secret, this._previousSecret]
      : [this._secret];
    let macOk = false;
    for (const secret of secrets) {
      const expected = Buffer.from(
        macHex(secret, endpointId, epoch, nonce, issuedAtMs), 'hex');
      if (crypto.timingSafeEqual(expected, presentedMac)) { macOk = true; break; }
    }
    if (!macOk) return deny('invalid', 'invalid');
    const hash = crypto.createHash('sha256').update(cookie, 'utf8').digest('hex');
    if (this._redeemed.has(hash)) return deny('replayed', 'replayed');
    this._sweepRedeemed(nowMs);
    if (this._redeemed.size >= this._o.maxRedeemed) {
      return deny('redeemed-full', 'redeemedFull');
    }
    this._redeemed.set(hash, issuedAtMs + this._o.cookieTtlMs);
    this._counts.verified++;
    return { status: 'verified', issuedAtMs };
  }

  rotate(newSecret) {
    if (!this._o.enabled) throw new Error('rotate while disabled');
    const bytes = secretBytes(newSecret, 'newSecret');
    if (bytes.equals(this._secret)) {
      throw new TypeError('newSecret must differ from current secret');
    }
    this._previousSecret = this._secret;
    this._secret = bytes;
    this._counts.rotations++;
    return { status: 'rotated' };
  }

  prune(nowMs) {
    checkNow(nowMs);
    if (!this._o.enabled) throw new Error('prune while disabled');
    this._advanceClock(nowMs);
    return this._sweepRedeemed(nowMs);
  }

  snapshot() {
    return {
      enabled: this._o.enabled,
      redeemed: this._redeemed.size,
      hasPreviousSecret: this._previousSecret !== null,
      ...this._counts,
    };
  }
}

export { EpochReturnRoutabilityGuard };
