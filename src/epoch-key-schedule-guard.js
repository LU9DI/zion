
/**
 * EpochKeyScheduleGuard — opt-in, unwired, default off.
 *
 * TLS 1.3 key-schedule stage discipline for the epoch plane,
 * in the spirit of RFC 8446 section 7.1. Queued neighbours
 * own adjacent disciplines — key-usage (night35) budgets when
 * traffic-key material is spent, key-update (night48) owns
 * post-handshake phase updates, epoch-transition (night31)
 * decides which epoch a receiver accepts, early-data and
 * session-ticket own resumption admission — but none owns
 * the derivation schedule itself, so deriving a binder or
 * 0-RTT traffic secret without a PSK, deriving application
 * or exporter secrets before the server Finished, deriving
 * the resumption secret before the client Finished, keeping
 * the early/handshake secret alive to derive from it after
 * the schedule has moved on, discarding a stage secret
 * before its successor exists, or accepting a derived
 * secret whose length is not the negotiated hash length
 * would sail through every other guard. This guard is that
 * single owner: one instance per connection attempt. No
 * secret material ever crosses the API — only stage/kind
 * names and derived-secret lengths.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in
 *   schedule order: noteEarlySecret({hashBytes, psk,
 *   secretBytes}) pinning the hash length (32/48/64 only:
 *   SHA-256/384/512) and whether a PSK fed the early
 *   secret; noteDerive({kind, secretBytes}) for each
 *   Derive-Secret output; noteHandshakeSecret and
 *   noteMasterSecret for the two HKDF-Extract stage
 *   advances; noteFinished({side}) for the server then
 *   client Finished; noteDiscard({stage}) when a stage
 *   secret is deleted.
 * - Kinds by stage: early = binder (repeatable up to
 *   maxBinders, default 4, one per offered PSK),
 *   client-early-traffic, early-exporter — all three
 *   require a PSK, since without one the early secret is
 *   the zero secret and RFC 8446 forbids binder/0-RTT use;
 *   handshake = client-handshake-traffic,
 *   server-handshake-traffic; master =
 *   client-application-traffic,
 *   server-application-traffic, exporter, resumption.
 *   Every non-binder kind derives exactly once.
 * - Order: handshake secret requires the early secret and
 *   closes the early stage (no early derivation after it —
 *   the early secret must not be retained); server Finished
 *   requires both handshake traffic secrets; master secret
 *   requires the handshake secret, both handshake traffic
 *   secrets and the server Finished, and closes the
 *   handshake stage; resumption additionally requires the
 *   client Finished (which requires the server Finished).
 * - Discard: early only after the handshake secret exists,
 *   handshake only after the master secret exists, master
 *   only after both application traffic secrets and the
 *   exporter are derived (resumption stays optional, but
 *   deriving it after master discard is denied). Deriving
 *   from a discarded stage secret is denied.
 * - Every reported secretBytes must equal the pinned
 *   hashBytes, else 'secret-length-mismatch'. Denials are
 *   fail-closed and unmutated (only the denials counter
 *   moves), checked in a fixed order per call (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot()
 *   exposes counts/flags only — never secret material
 *   (none is ever received).
 *
 * Caller contract: report the real derivations from the
 * actual key schedule and abort the handshake on any
 * denial. The guard derives nothing, parses no wire, sends
 * no alert, verifies no Finished MAC; fictional reports
 * give a fictional verdict.
 *
 * Non-claims: not key usage/update, not epoch transition,
 * not early-data or ticket admission, no WAN/NAT/public-
 * network claim (all evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call).
 */

const DEFAULTS = { maxBinders: 4 };
const LIMITS = { maxBinders: [1, 16] };
const HASH_BYTES = new Set([32, 48, 64]);

const KIND_STAGE = {
  binder: 'early',
  'client-early-traffic': 'early',
  'early-exporter': 'early',
  'client-handshake-traffic': 'handshake',
  'server-handshake-traffic': 'handshake',
  'client-application-traffic': 'master',
  'server-application-traffic': 'master',
  exporter: 'master',
  resumption: 'master',
};
const STAGES = ['early', 'handshake', 'master'];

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

class EpochKeyScheduleGuard {
  #enabled;
  #cfg;
  #hashBytes; // 0 until early secret pins it
  #psk;
  #stageDerived; // {early, handshake, master} booleans
  #discarded; // {early, handshake, master} booleans
  #derived; // Set of non-binder kinds derived
  #binders;
  #finished; // {server, client} booleans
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
    if (options.maxBinders !== undefined) {
      const [lo, hi] = LIMITS.maxBinders;
      this.#cfg.maxBinders = intIn(options.maxBinders, 'maxBinders', lo, hi);
    }
    this.#clear();
  }

  #clear() {
    this.#hashBytes = 0;
    this.#psk = false;
    this.#stageDerived = { early: false, handshake: false, master: false };
    this.#discarded = { early: false, handshake: false, master: false };
    this.#derived = new Set();
    this.#binders = 0;
    this.#finished = { server: false, client: false };
    this.#counters = {
      earlySecrets: 0, handshakeSecrets: 0, masterSecrets: 0,
      derivations: 0, binders: 0, finished: 0, discards: 0, denials: 0,
    };
  }

  #deny(reason) {
    this.#counters.denials += 1;
    return { admitted: false, reason };
  }

  #checkSecretInput(input, what, keys) {
    if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
    exactKeys(input, keys, `${what} input`);
    intIn(input.secretBytes, 'secretBytes', 1, 1024);
  }

  noteEarlySecret(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    this.#checkSecretInput(input, 'noteEarlySecret',
      ['hashBytes', 'psk', 'secretBytes']);
    intIn(input.hashBytes, 'hashBytes', 1, 1024);
    if (typeof input.psk !== 'boolean') {
      throw new TypeError('psk must be a boolean');
    }
    if (this.#stageDerived.early) return this.#deny('already-early-secret');
    if (!HASH_BYTES.has(input.hashBytes)) {
      return this.#deny('unsupported-hash-length');
    }
    if (input.secretBytes !== input.hashBytes) {
      return this.#deny('secret-length-mismatch');
    }
    this.#hashBytes = input.hashBytes;
    this.#psk = input.psk;
    this.#stageDerived.early = true;
    this.#counters.earlySecrets += 1;
    return { admitted: true, hashBytes: this.#hashBytes, psk: this.#psk };
  }

  noteHandshakeSecret(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    this.#checkSecretInput(input, 'noteHandshakeSecret', ['secretBytes']);
    if (!this.#stageDerived.early) return this.#deny('early-secret-pending');
    if (this.#stageDerived.handshake) {
      return this.#deny('already-handshake-secret');
    }
    if (this.#discarded.early) return this.#deny('secret-discarded');
    if (input.secretBytes !== this.#hashBytes) {
      return this.#deny('secret-length-mismatch');
    }
    this.#stageDerived.handshake = true;
    this.#counters.handshakeSecrets += 1;
    return { admitted: true };
  }

  noteMasterSecret(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    this.#checkSecretInput(input, 'noteMasterSecret', ['secretBytes']);
    if (!this.#stageDerived.handshake) {
      return this.#deny('handshake-secret-pending');
    }
    if (this.#stageDerived.master) return this.#deny('already-master-secret');
    if (this.#discarded.handshake) return this.#deny('secret-discarded');
    if (!this.#derived.has('client-handshake-traffic')
        || !this.#derived.has('server-handshake-traffic')) {
      return this.#deny('handshake-traffic-pending');
    }
    if (!this.#finished.server) return this.#deny('server-finished-pending');
    if (input.secretBytes !== this.#hashBytes) {
      return this.#deny('secret-length-mismatch');
    }
    this.#stageDerived.master = true;
    this.#counters.masterSecrets += 1;
    return { admitted: true };
  }

  noteDerive(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    this.#checkSecretInput(input, 'noteDerive', ['kind', 'secretBytes']);
    if (typeof input.kind !== 'string'
        || !Object.prototype.hasOwnProperty.call(KIND_STAGE, input.kind)) {
      throw new TypeError(`kind must be one of: ${Object.keys(KIND_STAGE).join(', ')}`);
    }
    const { kind } = input;
    const stage = KIND_STAGE[kind];
    if (!this.#stageDerived[stage]) return this.#deny('stage-not-reached');
    if (this.#discarded[stage]) return this.#deny('secret-discarded');
    if (stage === 'early' && this.#stageDerived.handshake) {
      return this.#deny('early-stage-closed');
    }
    if (stage === 'handshake' && this.#stageDerived.master) {
      return this.#deny('handshake-stage-closed');
    }
    if (stage === 'early' && !this.#psk) return this.#deny('psk-required');
    if (kind === 'binder') {
      if (this.#binders >= this.#cfg.maxBinders) {
        return this.#deny('binder-limit');
      }
    } else if (this.#derived.has(kind)) {
      return this.#deny('already-derived');
    }
    if (kind === 'resumption' && !this.#finished.client) {
      return this.#deny('client-finished-pending');
    }
    if (input.secretBytes !== this.#hashBytes) {
      return this.#deny('secret-length-mismatch');
    }
    if (kind === 'binder') {
      this.#binders += 1;
      this.#counters.binders += 1;
    } else {
      this.#derived.add(kind);
    }
    this.#counters.derivations += 1;
    return { admitted: true, kind, derivations: this.#counters.derivations };
  }

  noteFinished(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) {
      throw new TypeError('noteFinished input must be an object');
    }
    exactKeys(input, ['side'], 'noteFinished input');
    if (input.side !== 'server' && input.side !== 'client') {
      throw new TypeError("side must be 'server' or 'client'");
    }
    if (this.#finished[input.side]) return this.#deny('already-finished');
    if (input.side === 'server') {
      if (!this.#derived.has('client-handshake-traffic')
          || !this.#derived.has('server-handshake-traffic')) {
        return this.#deny('handshake-traffic-pending');
      }
    } else if (!this.#finished.server) {
      return this.#deny('server-finished-pending');
    }
    this.#finished[input.side] = true;
    this.#counters.finished += 1;
    return { admitted: true, side: input.side };
  }

  noteDiscard(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) {
      throw new TypeError('noteDiscard input must be an object');
    }
    exactKeys(input, ['stage'], 'noteDiscard input');
    if (!STAGES.includes(input.stage)) {
      throw new TypeError(`stage must be one of: ${STAGES.join(', ')}`);
    }
    const { stage } = input;
    if (!this.#stageDerived[stage]) return this.#deny('stage-not-reached');
    if (this.#discarded[stage]) return this.#deny('already-discarded');
    if (stage === 'early' && !this.#stageDerived.handshake) {
      return this.#deny('discard-too-early');
    }
    if (stage === 'handshake' && !this.#stageDerived.master) {
      return this.#deny('discard-too-early');
    }
    if (stage === 'master'
        && (!this.#derived.has('client-application-traffic')
          || !this.#derived.has('server-application-traffic')
          || !this.#derived.has('exporter'))) {
      return this.#deny('discard-too-early');
    }
    this.#discarded[stage] = true;
    this.#counters.discards += 1;
    return { admitted: true, stage };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#clear();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      maxBinders: this.#cfg.maxBinders,
      hashBytes: this.#hashBytes,
      psk: this.#psk,
      earlySecret: this.#stageDerived.early,
      handshakeSecret: this.#stageDerived.handshake,
      masterSecret: this.#stageDerived.master,
      earlyDiscarded: this.#discarded.early,
      handshakeDiscarded: this.#discarded.handshake,
      masterDiscarded: this.#discarded.master,
      derivedCount: this.#derived.size,
      binderCount: this.#binders,
      serverFinished: this.#finished.server,
      clientFinished: this.#finished.client,
      complete: this.#stageDerived.master
        && this.#derived.has('client-application-traffic')
        && this.#derived.has('server-application-traffic')
        && this.#derived.has('exporter')
        && this.#finished.client,
      counters: { ...this.#counters },
    };
  }
}

export { EpochKeyScheduleGuard };
