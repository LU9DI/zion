
/**
 * EpochTransportParameterGuard — opt-in, unwired, default off,
 * no timers, no clock.
 *
 * Admission of the peer's advertised transport-parameter set for
 * the epoch plane, in the spirit of RFC 9000 section 18: during
 * the handshake each endpoint advertises one set of parameters
 * (flow-control initials, ack-delay exponent, max_ack_delay,
 * active_connection_id_limit, connection-ID bindings, ...) and
 * the receiver must validate the set as a whole before acting on
 * any of it. The queued guards each own one parameter's runtime
 * semantics once admitted (MAX_DATA / MAX_STREAM_DATA /
 * MAX_STREAMS initials, ACK frequency, connection IDs, early
 * data, negotiation anti-downgrade, ...), but none owns the prior
 * question: is this advertised set itself legal? Without that
 * owner, a buggy/hostile peer can advertise ack_delay_exponent
 * 63 (every ACK delay it reports is then scaled by 2^63),
 * max_ack_delay beyond the encodable range, active_connection_id
 * _limit 0 or 1 (starving connection-ID rotation), a
 * stateless-reset token of the wrong length, server-only
 * parameters from a client, the same parameter twice with two
 * different values (which one wins is then implementation luck),
 * or omit the mandatory source-connection-ID binding entirely —
 * and every downstream guard then reasons from parameters that
 * should never have been admitted.
 *
 * This guard is that set validation and nothing else: it parses
 * no wire framing (the caller extracts decoded entries), stores
 * no parameter values and no peer identity, sends nothing and
 * schedules nothing. One instance per connection. The table
 * below is this slice's policy in the RFC 9000 section 18 shape;
 * re-verify it against the RFC (and negotiated extensions, e.g.
 * datagrams) at wiring time.
 *
 * Semantics:
 * - Disabled (default) holds no state: admit() returns status
 *   'disabled' and accounts nothing, so default behavior and
 *   wire are unchanged. reset() throws.
 * - admit({entries}): exact keys; entries an array of exact-key
 *   {id, kind, value} objects; id and value non-negative safe
 *   integers; kind one of 'varint', 'bytes', 'flag'. For
 *   'bytes', value is the byte length; for 'flag', value is the
 *   encoded length and must be 0. Invalid input shape throws
 *   unmutated.
 * - A legal set is admitted exactly once per connection:
 *   parameters are immutable for the connection's lifetime, so a
 *   second admit() is denied 'already-admitted' (not a
 *   violation; the caller decides whether re-advertisement is
 *   fatal). reset() clears the latch and counters for reuse on
 *   a new connection.
 * - Semantic violations are denied with a reason and counted:
 *   'too-many-parameters' (entries beyond maxParameters,
 *   default 64), 'duplicate-parameter',
 *   'server-only-parameter' (original destination connection
 *   ID, stateless reset token, preferred address or retry
 *   source connection ID advertised by a client peer),
 *   'parameter-kind-mismatch', 'parameter-value-out-of-range'
 *   (per-parameter bounds: max_udp_payload_size 1200..65527,
 *   ack_delay_exponent <= 20, max_ack_delay < 2^14,
 *   active_connection_id_limit >= 2, initial_max_streams_*
 *   <= 2^60, connection IDs <= 20 bytes, stateless reset token
 *   exactly 16 bytes, preferred address 42..61 bytes),
 *   'tolerated-budget-exceeded' and
 *   'missing-required-parameter' (initial source connection ID
 *   always; original destination connection ID from a server).
 *   Checks run in that order; per-entry checks scan in entry
 *   order, so the first offending entry decides the reason.
 * - Unknown and grease (0x1b + 0x1f*N) parameters are tolerated
 *   for extensibility — a receiver must ignore what it does not
 *   understand — but bounded: more than maxToleratedParameters
 *   (default 32) unknown/grease entries in one set is a
 *   violation, so tolerance cannot be used as a flood channel.
 * - Violation budget: when violations reach maxViolations
 *   (default 8) the guard latches 'failed'; every later admit()
 *   is denied 'guard-failed' — even a legal set — until
 *   reset(). Fail closed rather than keep validating sets for a
 *   peer that has proven it does not follow the parameter rules.
 * - snapshot() exposes counts and flags only: no parameter IDs,
 *   no values, no identity.
 */

const KINDS = Object.freeze(['varint', 'bytes', 'flag']);

// Known parameters: id -> {kind, serverOnly, min, max} where
// min/max bound `value` (the integer, or the byte length for
// 'bytes'). RFC 9000 section 18 shape; max_datagram_frame_size
// is RFC 9221. Bounds are inclusive.
const PARAMETERS = new Map([
  [0x00, { kind: 'bytes', serverOnly: true, min: 0, max: 20 }], // original_destination_connection_id
  [0x01, { kind: 'varint', serverOnly: false, min: 0, max: Number.MAX_SAFE_INTEGER }], // max_idle_timeout
  [0x02, { kind: 'bytes', serverOnly: true, min: 16, max: 16 }], // stateless_reset_token
  [0x03, { kind: 'varint', serverOnly: false, min: 1200, max: 65527 }], // max_udp_payload_size
  [0x04, { kind: 'varint', serverOnly: false, min: 0, max: Number.MAX_SAFE_INTEGER }], // initial_max_data
  [0x05, { kind: 'varint', serverOnly: false, min: 0, max: Number.MAX_SAFE_INTEGER }], // initial_max_stream_data_bidi_local
  [0x06, { kind: 'varint', serverOnly: false, min: 0, max: Number.MAX_SAFE_INTEGER }], // initial_max_stream_data_bidi_remote
  [0x07, { kind: 'varint', serverOnly: false, min: 0, max: Number.MAX_SAFE_INTEGER }], // initial_max_stream_data_uni
  [0x08, { kind: 'varint', serverOnly: false, min: 0, max: 2 ** 60 }], // initial_max_streams_bidi
  [0x09, { kind: 'varint', serverOnly: false, min: 0, max: 2 ** 60 }], // initial_max_streams_uni
  [0x0a, { kind: 'varint', serverOnly: false, min: 0, max: 20 }], // ack_delay_exponent
  [0x0b, { kind: 'varint', serverOnly: false, min: 0, max: 2 ** 14 - 1 }], // max_ack_delay
  [0x0c, { kind: 'flag', serverOnly: false, min: 0, max: 0 }], // disable_active_migration
  [0x0d, { kind: 'bytes', serverOnly: true, min: 42, max: 61 }], // preferred_address
  [0x0e, { kind: 'varint', serverOnly: false, min: 2, max: Number.MAX_SAFE_INTEGER }], // active_connection_id_limit
  [0x0f, { kind: 'bytes', serverOnly: false, min: 0, max: 20 }], // initial_source_connection_id
  [0x10, { kind: 'bytes', serverOnly: true, min: 0, max: 20 }], // retry_source_connection_id
  [0x11, { kind: 'varint', serverOnly: false, min: 0, max: Number.MAX_SAFE_INTEGER }], // max_datagram_frame_size
]);

const INITIAL_SOURCE_CONNECTION_ID = 0x0f;
const ORIGINAL_DESTINATION_CONNECTION_ID = 0x00;

function isNonNegativeSafeInteger(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function checkExactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be an object`);
  }
  const actual = Object.keys(obj);
  if (actual.length !== keys.length || !keys.every((k) => Object.hasOwn(obj, k))) {
    throw new TypeError(`${what} must have exactly the keys: ${keys.join(', ')}`);
  }
}

class EpochTransportParameterGuard {
  #enabled;
  #peerIsServer;
  #maxParameters;
  #maxToleratedParameters;
  #maxViolations;
  #admittedSets = 0;
  #admittedParameters = 0;
  #toleratedParameters = 0;
  #denied = 0;
  #violations = 0;
  #failed = false;

  constructor(options = {}) {
    checkExactKeys(options, Object.keys(options), 'options');
    const allowed = [
      'enabled',
      'peerRole',
      'maxParameters',
      'maxToleratedParameters',
      'maxViolations',
    ];
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const {
      enabled = false,
      peerRole = 'server',
      maxParameters = 64,
      maxToleratedParameters = 32,
      maxViolations = 8,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (peerRole !== 'client' && peerRole !== 'server') {
      throw new TypeError("peerRole must be 'client' or 'server'");
    }
    if (!Number.isSafeInteger(maxParameters) || maxParameters < 1) {
      throw new TypeError('maxParameters must be a positive safe integer');
    }
    if (!isNonNegativeSafeInteger(maxToleratedParameters)) {
      throw new TypeError('maxToleratedParameters must be a non-negative safe integer');
    }
    if (!Number.isSafeInteger(maxViolations) || maxViolations < 1) {
      throw new TypeError('maxViolations must be a positive safe integer');
    }
    this.#enabled = enabled;
    this.#peerIsServer = peerRole === 'server';
    this.#maxParameters = maxParameters;
    this.#maxToleratedParameters = maxToleratedParameters;
    this.#maxViolations = maxViolations;
  }

  #deny(reason, violation) {
    this.#denied += 1;
    if (violation) {
      this.#violations += 1;
      if (this.#violations >= this.#maxViolations) this.#failed = true;
    }
    return Object.freeze({ status: 'denied', reason, failed: this.#failed });
  }

  admit(input) {
    if (!this.#enabled) return Object.freeze({ status: 'disabled' });
    checkExactKeys(input, ['entries'], 'input');
    const { entries } = input;
    if (!Array.isArray(entries)) throw new TypeError('entries must be an array');
    for (const entry of entries) {
      checkExactKeys(entry, ['id', 'kind', 'value'], 'entry');
      if (!isNonNegativeSafeInteger(entry.id)) {
        throw new TypeError('entry.id must be a non-negative safe integer');
      }
      if (!KINDS.includes(entry.kind)) {
        throw new TypeError(`entry.kind must be one of: ${KINDS.join(', ')}`);
      }
      if (!isNonNegativeSafeInteger(entry.value)) {
        throw new TypeError('entry.value must be a non-negative safe integer');
      }
    }
    if (this.#failed) return this.#deny('guard-failed', false);
    if (this.#admittedSets > 0) return this.#deny('already-admitted', false);
    if (entries.length > this.#maxParameters) {
      return this.#deny('too-many-parameters', true);
    }

    const seen = new Set();
    let tolerated = 0;
    for (const entry of entries) {
      if (seen.has(entry.id)) return this.#deny('duplicate-parameter', true);
      seen.add(entry.id);
      const spec = PARAMETERS.get(entry.id);
      if (spec === undefined) {
        // Unknown or grease: tolerated for extensibility,
        // counted against the tolerated budget below.
        tolerated += 1;
        continue;
      }
      if (spec.serverOnly && !this.#peerIsServer) {
        return this.#deny('server-only-parameter', true);
      }
      if (entry.kind !== spec.kind) {
        return this.#deny('parameter-kind-mismatch', true);
      }
      if (entry.value < spec.min || entry.value > spec.max) {
        return this.#deny('parameter-value-out-of-range', true);
      }
    }
    if (tolerated > this.#maxToleratedParameters) {
      return this.#deny('tolerated-budget-exceeded', true);
    }
    if (!seen.has(INITIAL_SOURCE_CONNECTION_ID)) {
      return this.#deny('missing-required-parameter', true);
    }
    if (this.#peerIsServer && !seen.has(ORIGINAL_DESTINATION_CONNECTION_ID)) {
      return this.#deny('missing-required-parameter', true);
    }

    this.#admittedSets += 1;
    this.#admittedParameters = entries.length;
    this.#toleratedParameters = tolerated;
    return Object.freeze({
      status: 'admitted',
      parameters: entries.length,
      tolerated,
    });
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#admittedSets = 0;
    this.#admittedParameters = 0;
    this.#toleratedParameters = 0;
    this.#denied = 0;
    this.#violations = 0;
    this.#failed = false;
  }

  snapshot() {
    return Object.freeze({
      enabled: this.#enabled,
      failed: this.#failed,
      admittedSets: this.#admittedSets,
      admittedParameters: this.#admittedParameters,
      toleratedParameters: this.#toleratedParameters,
      denied: this.#denied,
      violations: this.#violations,
      maxParameters: this.#maxParameters,
      maxToleratedParameters: this.#maxToleratedParameters,
      maxViolations: this.#maxViolations,
    });
  }
}

export { EpochTransportParameterGuard };
