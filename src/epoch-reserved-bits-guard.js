
/**
 * EpochReservedBitsGuard — opt-in, unwired, default off,
 * no timers, no clock, no RNG.
 *
 * Header fixed/reserved-bit discipline for the epoch
 * plane, in the spirit of RFC 9000 sections 17.2/17.3
 * (long/short header formats) and 17.2's rule that an
 * endpoint MUST treat receipt of a packet with a
 * non-zero reserved-bit value as a connection error of
 * type PROTOCOL_VIOLATION. The queued guards own the
 * neighbouring header fields — spin bit owns the latency
 * bit, key update owns the key-phase bit, packet number
 * owns the packet-number-length bits and truncation,
 * frame admission owns frame types inside the packet,
 * packet coalescing owns which packets share a datagram
 * — but none owns the two reserved bits or the fixed
 * bit. Without that owner a peer (or a wiring bug that
 * flips bits under header protection) can set reserved
 * bits that a future version may assign meaning to, and
 * the receiver silently accepts a packet it is required
 * to reject, forking the version-negotiation contract.
 *
 * The two bits are deliberately NOT treated alike,
 * because their authentication differs:
 * - The fixed bit is outside header protection. A clear
 *   fixed bit means "not a packet of this protocol
 *   version" and can be produced by any off-path sender,
 *   so an incoming one is silently dropped and counted,
 *   never charged as a violation and never latched:
 *   latching on unauthenticated garbage would hand an
 *   off-path attacker a connection kill switch.
 * - The reserved bits sit under header protection, so
 *   only the key-holding peer can produce a non-zero
 *   value after unprotection. That is an authenticated
 *   protocol violation: charged, and by default
 *   (maxViolations 1) it latches 'failed' immediately,
 *   matching the RFC's connection-error rule. Raising
 *   maxViolations is a shadow/tolerance knob for wiring,
 *   not the default posture.
 *
 * Semantics (one instance per connection; the caller
 * extracts the bits after header unprotection — this
 * guard parses no header and does no cryptography):
 * - observeIncomingHeader({ kind, formBit, fixedBit,
 *   reservedBits }) with kind one of 'initial',
 *   'zero-rtt', 'handshake' (long header, formBit 1) or
 *   'one-rtt' (short header, formBit 0), fixedBit 0|1,
 *   reservedBits the 2-bit field value 0..3. Check
 *   order is fixed: fixedBit 0 -> dropped
 *   'fixed-bit-clear' (reserved bits are not judged on
 *   a packet that is not of this version); otherwise
 *   reservedBits != 0 -> denied 'reserved-bits-set'
 *   (one violation); otherwise accepted.
 * - checkOutgoingHeader(same shape) is the local
 *   self-check before sending: fixedBit 0 or
 *   reservedBits != 0 is our own bug, not peer
 *   behaviour, so it is denied 'local-header-bits' and
 *   counted as a local fault — never a violation, never
 *   latched — and the caller must not send the packet.
 * - Retry and Version Negotiation packets are out of
 *   scope by design: they carry unused bits a sender
 *   may set arbitrarily (RFC 9000 sections 17.2.1/
 *   17.2.5), and their acceptance/composition is owned
 *   by the Retry, negotiation and coalescing guards.
 *   Passing those kinds is a shape error, not a verdict.
 * - Violations reaching maxViolations latch 'failed';
 *   every later call (either direction) is denied
 *   'guard-failed' until reset() starts a fresh
 *   connection. The guard never decides to close: the
 *   caller maps 'failed' to its PROTOCOL_VIOLATION
 *   close path.
 * - Disabled (default) holds no state: every call
 *   returns status 'disabled', reset() throws, default
 *   behaviour and wire are unchanged. Inputs are
 *   exact-keys validated; invalid shape (unknown kind,
 *   out-of-range bits, formBit inconsistent with kind,
 *   extra keys) throws unmutated — that is a caller
 *   extraction bug, not peer behaviour. snapshot()
 *   exposes counts/flags only — no addresses, no
 *   connection IDs, no payload.
 *
 * This guard parses no packets, removes no header
 * protection, judges no spin/key-phase/packet-number
 * bits (their owners do), and schedules nothing.
 */

const DEFAULTS = Object.freeze({
  enabled: false,
  maxViolations: 1,
});

const FORM_BIT_BY_KIND = Object.freeze({
  initial: 1,
  'zero-rtt': 1,
  handshake: 1,
  'one-rtt': 0,
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedInt(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function validateHeader(input, what) {
  if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
  const expected = ['kind', 'formBit', 'fixedBit', 'reservedBits'];
  const keys = Object.keys(input).sort();
  const want = [...expected].sort();
  if (keys.length !== want.length || keys.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} input must have exactly the keys: ${expected.join(', ')}`);
  }
  if (!Object.hasOwn(FORM_BIT_BY_KIND, input.kind)) {
    throw new TypeError(
      `kind must be one of: ${Object.keys(FORM_BIT_BY_KIND).join(', ')}`);
  }
  if (input.formBit !== 0 && input.formBit !== 1) {
    throw new TypeError('formBit must be 0 or 1');
  }
  if (input.formBit !== FORM_BIT_BY_KIND[input.kind]) {
    throw new TypeError(
      `formBit ${input.formBit} is inconsistent with kind '${input.kind}'`);
  }
  if (input.fixedBit !== 0 && input.fixedBit !== 1) {
    throw new TypeError('fixedBit must be 0 or 1');
  }
  boundedInt(input.reservedBits, 0, 3, 'reservedBits');
  return input;
}

class EpochReservedBitsGuard {
  #enabled;
  #maxViolations;

  #failed = false;

  #incomingAccepted = 0;
  #acceptedByKind = { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 };
  #droppedFixedBitClear = 0;
  #droppedByKind = { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 };
  #outgoingAccepted = 0;
  #localFaults = 0;
  #violations = 0;
  #violationsByReason = {};
  #guardFailedDenied = 0;

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    const allowed = Object.keys(DEFAULTS);
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const opts = { ...DEFAULTS, ...options };
    if (typeof opts.enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    this.#enabled = opts.enabled;
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
  }

  #violate(reason) {
    this.#violations += 1;
    this.#violationsByReason[reason] =
      (this.#violationsByReason[reason] || 0) + 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason };
  }

  #guardFailed() {
    this.#guardFailedDenied += 1;
    return { status: 'denied', reason: 'guard-failed' };
  }

  observeIncomingHeader(input) {
    if (!this.#enabled) return { status: 'disabled' };
    const header = validateHeader(input, 'observeIncomingHeader');
    if (this.#failed) return this.#guardFailed();

    if (header.fixedBit === 0) {
      this.#droppedFixedBitClear += 1;
      this.#droppedByKind[header.kind] += 1;
      return { status: 'dropped', reason: 'fixed-bit-clear', kind: header.kind };
    }
    if (header.reservedBits !== 0) return this.#violate('reserved-bits-set');

    this.#incomingAccepted += 1;
    this.#acceptedByKind[header.kind] += 1;
    return { status: 'accepted', kind: header.kind };
  }

  checkOutgoingHeader(input) {
    if (!this.#enabled) return { status: 'disabled' };
    const header = validateHeader(input, 'checkOutgoingHeader');
    if (this.#failed) return this.#guardFailed();

    if (header.fixedBit === 0 || header.reservedBits !== 0) {
      this.#localFaults += 1;
      return { status: 'denied', reason: 'local-header-bits', kind: header.kind };
    }

    this.#outgoingAccepted += 1;
    return { status: 'accepted', kind: header.kind };
  }

  reset() {
    if (!this.#enabled) {
      throw new Error('reset() on a disabled EpochReservedBitsGuard');
    }
    this.#failed = false;
    this.#incomingAccepted = 0;
    for (const kind of Object.keys(this.#acceptedByKind)) {
      this.#acceptedByKind[kind] = 0;
      this.#droppedByKind[kind] = 0;
    }
    this.#droppedFixedBitClear = 0;
    this.#outgoingAccepted = 0;
    this.#localFaults = 0;
    this.#violations = 0;
    this.#violationsByReason = {};
    this.#guardFailedDenied = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      incomingAccepted: this.#incomingAccepted,
      acceptedByKind: { ...this.#acceptedByKind },
      droppedFixedBitClear: this.#droppedFixedBitClear,
      droppedByKind: { ...this.#droppedByKind },
      outgoingAccepted: this.#outgoingAccepted,
      localFaults: this.#localFaults,
      violations: this.#violations,
      violationsByReason: { ...this.#violationsByReason },
      guardFailedDenied: this.#guardFailedDenied,
    };
  }
}

export { EpochReservedBitsGuard };
