
/**
 * EpochPreferredAddressGuard — opt-in, unwired, default off.
 *
 * Client-side preferred-address migration discipline for the
 * epoch plane, in the spirit of RFC 9000 section 9.6 and the
 * preferred_address transport parameter (section 18.2): a
 * server may advertise, once, a preferred IPv4 and/or IPv6
 * address+port with a fresh connection ID (1..20 bytes) and a
 * 16-byte stateless reset token, and the client may migrate
 * there — but only after the handshake is confirmed and only
 * after validating the new path, never by trusting the
 * advertisement alone. Queued neighbours own adjacent
 * disciplines — transport-parameter (night61) admits the
 * advertised parameter set (for preferred_address it checks
 * only the encoded length 42..61 and that a client did not
 * send it), path-validation (night33) budgets sends to an
 * unvalidated candidate endpoint, connection-id (night47)
 * and stateless-reset own those primitives, anti-amplification
 * budgets bytes — but none owns the preferred-address
 * sequence itself, so an offer with no usable address, a
 * zero port, a wrong-length token, a second conflicting
 * offer, a probe before handshake confirmation, or a
 * migration to a family that was never validated would sail
 * through every other guard. This guard is that single
 * owner: one instance per connection.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the legacy path and default/wire
 * behavior are unchanged):
 * - No timers, no clock, no RNG. The caller reports, in
 *   order: begin({disableActiveMigration}) when the peer's
 *   transport parameters are known, noteOffer({ipv4Present,
 *   ipv4Port, ipv6Present, ipv6Port, connectionIdBytes,
 *   statelessResetTokenBytes}) for the preferred_address
 *   value (presence/ports/lengths only — never the address,
 *   connection ID, or token bytes),
 *   noteHandshakeConfirmed(), beginProbe({family}) /
 *   noteProbeResult({family, validated}) for path validation
 *   of one offered family at a time, and
 *   migrate({family, connectionIdBytes}).
 * - disable_active_migration does NOT block preferred-address
 *   migration (RFC 9000 section 18.2: it bars active
 *   migration, not migration to the server's preferred
 *   address); begin() records the flag so the distinction is
 *   explicit and tested, and probe/migrate verdicts carry
 *   preferredAddressExempt when it was set.
 * - Denials are fail-closed and unmutated, checked in a fixed
 *   order per call (see code): a second offer, an offer with
 *   no address family, a port without its address or a zero
 *   port with one, a connection ID outside 1..20 bytes, a
 *   token other than 16 bytes, a probe or migration before
 *   handshake confirmation, a family that was not offered, a
 *   second concurrent probe, probes beyond maxProbeAttempts
 *   (default 3, so a dead preferred address cannot mint
 *   unbounded validation traffic), a probe result for the
 *   wrong family or with no probe active, a migration to a
 *   family that was not validated, or a migration reporting
 *   a connection-ID length other than the offered one are
 *   all denied and change no state, so the caller stays on
 *   the original path instead of improvising. A failed probe
 *   is admitted as a report (it is not a denial): it consumes
 *   the attempt and the other family may still be probed.
 * - Inputs are exact-keys validated; invalid shape/range
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — no addresses, ports, or identifiers.
 *
 * Caller contract: report the real, authenticated transport
 * parameter values (presence, ports, and lengths only) and
 * the real path-validation outcome, and stay on the original
 * path on any denial. The guard parses no wire, holds no
 * addresses/IDs/tokens, sends no probes, and verifies no
 * challenge response; fictional reports give a fictional
 * verdict.
 *
 * Non-claims: not transport-parameter set admission, not
 * generic path validation or anti-amplification budgeting,
 * no WAN/NAT/public-network claim (all evidence is
 * local/synthetic until the external 72h canary gate, which
 * stays Lucas's call).
 */

const DEFAULTS = { maxProbeAttempts: 3 };
const LIMITS = { maxProbeAttempts: [1, 16] };
const FAMILIES = ['ipv4', 'ipv6'];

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
function bool(v, what) {
  if (typeof v !== 'boolean') throw new TypeError(`${what} must be a boolean`);
  return v;
}
function intIn(v, what, lo, hi) {
  if (!Number.isSafeInteger(v) || v < lo || v > hi) {
    throw new TypeError(`${what} must be an integer in ${lo}..${hi}`);
  }
  return v;
}
function family(v) {
  if (!FAMILIES.includes(v)) throw new TypeError("family must be 'ipv4' or 'ipv6'");
  return v;
}

class EpochPreferredAddressGuard {
  #enabled;
  #cfg;
  #begun;
  #disableActiveMigration;
  #offer; // null | {ipv4: bool, ipv6: bool, connectionIdBytes}
  #handshakeConfirmed;
  #probeFamily; // null | 'ipv4' | 'ipv6'
  #validatedFamily; // null | 'ipv4' | 'ipv6'
  #migrated;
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
        this.#cfg[k] = intIn(options[k], k, lo, hi);
      }
    }
    this.#clear();
  }

  #clear() {
    this.#begun = false;
    this.#disableActiveMigration = false;
    this.#offer = null;
    this.#handshakeConfirmed = false;
    this.#probeFamily = null;
    this.#validatedFamily = null;
    this.#migrated = false;
    this.#counters = {
      offers: 0, probes: 0, probeFailures: 0, validations: 0,
      migrations: 0, denials: 0,
    };
  }

  #deny(reason) {
    this.#counters.denials += 1;
    return { admitted: false, reason };
  }

  begin(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('begin input must be an object');
    exactKeys(input, ['disableActiveMigration'], 'begin input');
    const disabled = bool(input.disableActiveMigration, 'disableActiveMigration');
    if (this.#begun) return this.#deny('already-begun');
    this.#begun = true;
    this.#disableActiveMigration = disabled;
    return { admitted: true };
  }

  noteOffer(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteOffer input must be an object');
    exactKeys(input, [
      'ipv4Present', 'ipv4Port', 'ipv6Present', 'ipv6Port',
      'connectionIdBytes', 'statelessResetTokenBytes',
    ], 'noteOffer input');
    const ipv4 = bool(input.ipv4Present, 'ipv4Present');
    const ipv6 = bool(input.ipv6Present, 'ipv6Present');
    const ipv4Port = intIn(input.ipv4Port, 'ipv4Port', 0, 65535);
    const ipv6Port = intIn(input.ipv6Port, 'ipv6Port', 0, 65535);
    const cidBytes = intIn(input.connectionIdBytes, 'connectionIdBytes', 0, 255);
    const tokenBytes = intIn(input.statelessResetTokenBytes, 'statelessResetTokenBytes', 0, 255);
    if (!this.#begun) return this.#deny('not-begun');
    if (this.#offer !== null) return this.#deny('already-offered');
    if (!ipv4 && !ipv6) return this.#deny('no-address');
    if ((!ipv4 && ipv4Port !== 0) || (!ipv6 && ipv6Port !== 0)) {
      return this.#deny('port-without-address');
    }
    if ((ipv4 && ipv4Port === 0) || (ipv6 && ipv6Port === 0)) {
      return this.#deny('zero-port');
    }
    if (cidBytes < 1 || cidBytes > 20) return this.#deny('connection-id-length-invalid');
    if (tokenBytes !== 16) return this.#deny('stateless-reset-token-length-invalid');
    this.#offer = { ipv4, ipv6, connectionIdBytes: cidBytes };
    this.#counters.offers += 1;
    return { admitted: true, families: (ipv4 ? 1 : 0) + (ipv6 ? 1 : 0) };
  }

  noteHandshakeConfirmed(input = {}) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteHandshakeConfirmed input must be an object');
    exactKeys(input, [], 'noteHandshakeConfirmed input');
    if (!this.#begun) return this.#deny('not-begun');
    if (this.#handshakeConfirmed) return this.#deny('already-confirmed');
    this.#handshakeConfirmed = true;
    return { admitted: true };
  }

  beginProbe(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('beginProbe input must be an object');
    exactKeys(input, ['family'], 'beginProbe input');
    const fam = family(input.family);
    if (this.#offer === null) return this.#deny('no-offer');
    if (!this.#handshakeConfirmed) return this.#deny('handshake-not-confirmed');
    if (this.#migrated) return this.#deny('already-migrated');
    if (!this.#offer[fam]) return this.#deny('family-not-offered');
    if (this.#probeFamily !== null) return this.#deny('probe-already-active');
    if (this.#counters.probes >= this.#cfg.maxProbeAttempts) {
      return this.#deny('probe-budget-exhausted');
    }
    this.#probeFamily = fam;
    this.#counters.probes += 1;
    return {
      admitted: true,
      attempt: this.#counters.probes,
      preferredAddressExempt: this.#disableActiveMigration,
    };
  }

  noteProbeResult(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('noteProbeResult input must be an object');
    exactKeys(input, ['family', 'validated'], 'noteProbeResult input');
    const fam = family(input.family);
    const validated = bool(input.validated, 'validated');
    if (this.#probeFamily === null) return this.#deny('no-probe-active');
    if (fam !== this.#probeFamily) return this.#deny('family-mismatch');
    this.#probeFamily = null;
    if (validated) {
      this.#validatedFamily = fam;
      this.#counters.validations += 1;
    } else {
      this.#counters.probeFailures += 1;
      if (this.#validatedFamily === fam) this.#validatedFamily = null;
    }
    return { admitted: true, validated };
  }

  migrate(input) {
    if (!this.#enabled) return { admitted: true, disabled: true };
    if (!isPlainObject(input)) throw new TypeError('migrate input must be an object');
    exactKeys(input, ['family', 'connectionIdBytes'], 'migrate input');
    const fam = family(input.family);
    const cidBytes = intIn(input.connectionIdBytes, 'connectionIdBytes', 0, 255);
    if (this.#offer === null) return this.#deny('no-offer');
    if (!this.#handshakeConfirmed) return this.#deny('handshake-not-confirmed');
    if (this.#migrated) return this.#deny('already-migrated');
    if (this.#probeFamily !== null) return this.#deny('probe-already-active');
    if (this.#validatedFamily !== fam) return this.#deny('family-not-validated');
    if (cidBytes !== this.#offer.connectionIdBytes) {
      return this.#deny('connection-id-mismatch');
    }
    this.#migrated = true;
    this.#counters.migrations += 1;
    return { admitted: true, preferredAddressExempt: this.#disableActiveMigration };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#clear();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      begun: this.#begun,
      disableActiveMigration: this.#disableActiveMigration,
      offered: this.#offer !== null,
      ipv4Offered: this.#offer !== null && this.#offer.ipv4,
      ipv6Offered: this.#offer !== null && this.#offer.ipv6,
      handshakeConfirmed: this.#handshakeConfirmed,
      probeActive: this.#probeFamily !== null,
      validated: this.#validatedFamily !== null,
      migrated: this.#migrated,
      counters: { ...this.#counters },
    };
  }
}

export { EpochPreferredAddressGuard };
