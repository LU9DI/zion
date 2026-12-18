
/**
 * EpochConnectionIdBindingGuard — opt-in, unwired, default off.
 *
 * QUIC connection-ID binding discipline for the epoch plane, in
 * the spirit of RFC 9000 sections 7.3 and 17.2. Queued
 * neighbours own adjacent layers — transport-parameter
 * presence/length/server-only rules (night61), peer-issued CID
 * sequence lifecycle and rotation (night47), Retry packet
 * coalescing/address validation (nights 42/67) — but none binds
 * the transport parameters to the connection IDs actually used
 * in the handshake packets. Without this guard a peer whose
 * initial_source_connection_id names some other CID than its
 * first Initial used, a server whose
 * original_destination_connection_id does not echo the client's
 * first Destination CID, a missing or wrong
 * retry_source_connection_id after a Retry, a client sending
 * the server-only parameters, a Retry whose Destination CID
 * does not echo the client's Source CID (or whose Source CID
 * repeats the client's chosen Destination CID), or a second
 * client Initial after Retry that does not switch to the
 * Retry's Source CID passes every other guard — exactly the
 * mismatch that lets an off-path attacker splice or redirect a
 * handshake between two connections.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG, no clock. One instance per connection.
 *   Connection IDs cross the API as hex strings (even length,
 *   case-insensitive, '' is the zero-length CID, at most 20
 *   bytes); they are compared, never exposed by snapshot().
 * - noteClientInitial({destinationCid, sourceCid}): the
 *   client's first Initial, once. Destination CID 8..20 bytes
 *   (RFC 9000 section 7.2: client-chosen, at least 8), source
 *   0..20 bytes.
 * - noteRetry({destinationCid, sourceCid}): optional, once,
 *   after the client Initial and before the server Initial.
 *   Destination must echo the client's source CID; source is
 *   1..20 bytes (non-empty: stricter local policy, a
 *   zero-length Retry source cannot be bound) and must differ
 *   from the client's original destination CID.
 * - noteClientInitialAfterRetry({destinationCid, sourceCid}):
 *   required after a Retry before the server Initial is
 *   admitted; destination must be the Retry's source CID,
 *   source must be unchanged from the first Initial.
 * - noteServerInitial({destinationCid, sourceCid}): once;
 *   destination echoes the client's source CID; source is
 *   0..20 bytes and, after a Retry, must equal the Retry's
 *   source CID.
 * - noteClientTransportParameters({initialSourceCid,
 *   originalDestinationCid, retrySourceCid}): once, after the
 *   client Initial. initialSourceCid is required and must
 *   equal the client's source CID; the two server-only
 *   parameters must be null.
 * - noteServerTransportParameters(same keys): once, after the
 *   server Initial and the client parameters (wire order:
 *   ClientHello precedes EncryptedExtensions).
 *   initialSourceCid must equal the server Initial's source
 *   CID, originalDestinationCid must equal the client's first
 *   destination CID, retrySourceCid must equal the Retry's
 *   source CID when a Retry occurred and be null otherwise.
 * - Denials are fail-closed and unmutated (only the denials
 *   counter moves), checked in a fixed order (see code).
 *   Inputs are exact-keys validated; invalid shape/type
 *   (caller bug) throws unmutated. reset() restores the
 *   initial state (throws when disabled). snapshot() exposes
 *   counts/flags only — never a connection ID.
 *
 * Caller contract: report each handshake packet's CIDs and
 * each side's transport parameters honestly, in wire order,
 * and abort on any denial. The guard parses no wire, verifies
 * no Retry integrity tag, sends no alert; fictional reports
 * give a fictional verdict.
 *
 * Non-claims: not transport-parameter presence (night61), not
 * CID rotation/retirement (night47), not Retry token or
 * address validation (nights 42/67), no WAN/NAT claim
 * (evidence is local/synthetic until the external 72h canary
 * gate, which stays Lucas's call).
 */

const MAX_CID_BYTES = 20;
const MIN_CLIENT_DESTINATION_BYTES = 8;
const OPTION_KEYS = ['enabled'];
const PACKET_KEYS = ['destinationCid', 'sourceCid'];
const PARAMETER_KEYS = [
  'initialSourceCid',
  'originalDestinationCid',
  'retrySourceCid',
];
const HEX = /^[0-9a-fA-F]*$/;

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be a plain object`);
  }
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly keys: ${keys.join(', ')}`);
  }
}

// Shape-validates a CID field; returns normalized lowercase hex.
// Length bounds are wire facts, so they are denials, not throws;
// only a non-string / odd-length / non-hex value throws.
function cid(value, what) {
  if (typeof value !== 'string' || value.length % 2 !== 0 || !HEX.test(value)) {
    throw new TypeError(`${what} must be an even-length hex string`);
  }
  return value.toLowerCase();
}

function cidOrNull(value, what) {
  if (value === null) return null;
  return cid(value, what);
}

const bytes = (hex) => hex.length / 2;

class EpochConnectionIdBindingGuard {
  constructor(options = {}) {
    exactKeys({ enabled: false, ...options }, OPTION_KEYS, 'options');
    if (options.enabled !== undefined && typeof options.enabled !== 'boolean') {
      throw new TypeError('options.enabled must be a boolean');
    }
    this.enabled = options.enabled === true;
    this._init();
  }

  _init() {
    this.admissions = 0;
    this.denials = 0;
    this.clientInitial = null; // {destination, source} hex
    this.retry = null;
    this.clientInitialAfterRetry = false;
    this.serverInitial = null;
    this.clientParameters = false;
    this.serverParameters = false;
    this.packets = 0;
    this.parameterSets = 0;
  }

  reset() {
    if (!this.enabled) {
      throw new Error('reset() on a disabled EpochConnectionIdBindingGuard');
    }
    this._init();
  }

  _admit() {
    this.admissions += 1;
    return { admitted: true, reason: null };
  }

  _deny(reason) {
    this.denials += 1;
    return { admitted: false, reason };
  }

  _packet(input, what) {
    exactKeys(input, PACKET_KEYS, what);
    return {
      destination: cid(input.destinationCid, `${what}.destinationCid`),
      source: cid(input.sourceCid, `${what}.sourceCid`),
    };
  }

  _parameters(input, what) {
    exactKeys(input, PARAMETER_KEYS, what);
    return {
      initialSource: cidOrNull(input.initialSourceCid, `${what}.initialSourceCid`),
      originalDestination: cidOrNull(
        input.originalDestinationCid,
        `${what}.originalDestinationCid`,
      ),
      retrySource: cidOrNull(input.retrySourceCid, `${what}.retrySourceCid`),
    };
  }

  noteClientInitial(input) {
    if (!this.enabled) return { admitted: true, reason: null };
    const p = this._packet(input, 'noteClientInitial input');
    if (this.clientInitial) return this._deny('duplicate-client-initial');
    if (bytes(p.destination) > MAX_CID_BYTES || bytes(p.source) > MAX_CID_BYTES) {
      return this._deny('cid-too-long');
    }
    if (bytes(p.destination) < MIN_CLIENT_DESTINATION_BYTES) {
      return this._deny('client-destination-too-short');
    }
    this.clientInitial = p;
    this.packets += 1;
    return this._admit();
  }

  noteRetry(input) {
    if (!this.enabled) return { admitted: true, reason: null };
    const p = this._packet(input, 'noteRetry input');
    if (!this.clientInitial) return this._deny('retry-before-client-initial');
    if (this.retry) return this._deny('duplicate-retry');
    if (this.serverInitial) return this._deny('retry-after-server-initial');
    if (bytes(p.destination) > MAX_CID_BYTES || bytes(p.source) > MAX_CID_BYTES) {
      return this._deny('cid-too-long');
    }
    if (p.destination !== this.clientInitial.source) {
      return this._deny('retry-destination-mismatch');
    }
    if (bytes(p.source) === 0) return this._deny('retry-source-empty');
    if (p.source === this.clientInitial.destination) {
      return this._deny('retry-source-repeats-client-destination');
    }
    this.retry = p;
    this.packets += 1;
    return this._admit();
  }

  noteClientInitialAfterRetry(input) {
    if (!this.enabled) return { admitted: true, reason: null };
    const p = this._packet(input, 'noteClientInitialAfterRetry input');
    if (!this.retry) return this._deny('second-initial-without-retry');
    if (this.clientInitialAfterRetry) {
      return this._deny('duplicate-client-initial-after-retry');
    }
    if (bytes(p.destination) > MAX_CID_BYTES || bytes(p.source) > MAX_CID_BYTES) {
      return this._deny('cid-too-long');
    }
    if (p.destination !== this.retry.source) {
      return this._deny('second-initial-destination-mismatch');
    }
    if (p.source !== this.clientInitial.source) {
      return this._deny('second-initial-source-changed');
    }
    this.clientInitialAfterRetry = true;
    this.packets += 1;
    return this._admit();
  }

  noteServerInitial(input) {
    if (!this.enabled) return { admitted: true, reason: null };
    const p = this._packet(input, 'noteServerInitial input');
    if (!this.clientInitial) return this._deny('server-initial-before-client-initial');
    if (this.serverInitial) return this._deny('duplicate-server-initial');
    if (this.retry && !this.clientInitialAfterRetry) {
      return this._deny('server-initial-before-second-client-initial');
    }
    if (bytes(p.destination) > MAX_CID_BYTES || bytes(p.source) > MAX_CID_BYTES) {
      return this._deny('cid-too-long');
    }
    if (p.destination !== this.clientInitial.source) {
      return this._deny('server-initial-destination-mismatch');
    }
    if (this.retry && p.source !== this.retry.source) {
      return this._deny('server-initial-source-mismatch');
    }
    this.serverInitial = p;
    this.packets += 1;
    return this._admit();
  }

  noteClientTransportParameters(input) {
    if (!this.enabled) return { admitted: true, reason: null };
    const t = this._parameters(input, 'noteClientTransportParameters input');
    if (!this.clientInitial) return this._deny('client-parameters-before-initial');
    if (this.clientParameters) return this._deny('duplicate-client-parameters');
    if (t.initialSource === null) return this._deny('initial-source-missing');
    if (bytes(t.initialSource) > MAX_CID_BYTES) return this._deny('cid-too-long');
    if (t.originalDestination !== null || t.retrySource !== null) {
      return this._deny('server-only-parameter-from-client');
    }
    if (t.initialSource !== this.clientInitial.source) {
      return this._deny('initial-source-mismatch');
    }
    this.clientParameters = true;
    this.parameterSets += 1;
    return this._admit();
  }

  noteServerTransportParameters(input) {
    if (!this.enabled) return { admitted: true, reason: null };
    const t = this._parameters(input, 'noteServerTransportParameters input');
    if (!this.serverInitial) return this._deny('server-parameters-before-initial');
    if (this.serverParameters) return this._deny('duplicate-server-parameters');
    if (!this.clientParameters) return this._deny('client-parameters-missing');
    if (t.initialSource === null) return this._deny('initial-source-missing');
    if (t.originalDestination === null) {
      return this._deny('original-destination-missing');
    }
    if (
      bytes(t.initialSource) > MAX_CID_BYTES ||
      bytes(t.originalDestination) > MAX_CID_BYTES ||
      (t.retrySource !== null && bytes(t.retrySource) > MAX_CID_BYTES)
    ) {
      return this._deny('cid-too-long');
    }
    if (t.initialSource !== this.serverInitial.source) {
      return this._deny('initial-source-mismatch');
    }
    if (t.originalDestination !== this.clientInitial.destination) {
      return this._deny('original-destination-mismatch');
    }
    if (this.retry && t.retrySource === null) {
      return this._deny('retry-source-missing');
    }
    if (!this.retry && t.retrySource !== null) {
      return this._deny('retry-source-without-retry');
    }
    if (this.retry && t.retrySource !== this.retry.source) {
      return this._deny('retry-source-mismatch');
    }
    this.serverParameters = true;
    this.parameterSets += 1;
    return this._admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admissions: this.admissions,
      denials: this.denials,
      packets: this.packets,
      parameterSets: this.parameterSets,
      clientInitialSeen: this.clientInitial !== null,
      retrySeen: this.retry !== null,
      clientInitialAfterRetrySeen: this.clientInitialAfterRetry,
      serverInitialSeen: this.serverInitial !== null,
      clientParametersSeen: this.clientParameters,
      serverParametersSeen: this.serverParameters,
      complete: this.clientParameters && this.serverParameters,
    };
  }
}

export { EpochConnectionIdBindingGuard };
