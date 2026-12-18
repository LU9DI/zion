
/**
 * EpochGreaseQuicBitGuard — opt-in, unwired, default off.
 *
 * QUIC grease_quic_bit discipline for the epoch plane, in
 * the spirit of RFC 9287 (greasing the QUIC bit) over
 * RFC 9000's fixed bit. Queued neighbours own adjacent
 * layers — reserved/fixed bits with no negotiated
 * exception (night68: an incoming clear fixed bit is
 * dropped, an outgoing one is a local fault),
 * transport-parameter presence/length rules (night61),
 * frame admission (night60) — but none owns the
 * negotiation that makes a clear fixed ("QUIC") bit
 * legitimate: an endpoint that sends the grease_quic_bit
 * transport parameter (empty value) permits its peer to
 * set the QUIC bit to 0 or 1, and only then. Without
 * that owner, wiring either greases toward a peer that
 * never opted in (its stack, or a middlebox, drops the
 * packets and the connection black-holes) or never
 * greases at all (the bit ossifies and a future version
 * cannot reclaim it) — and night68's unconditional drop
 * would silently defeat a negotiated grease if both were
 * wired without consulting this guard first.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so default/wire behavior is unchanged):
 * - No timers, no RNG, no clock. One instance per
 *   connection, either role. The two declarations are
 *   independent and may be noted in either order (client:
 *   local first; server: peer first, from the ClientHello
 *   transport parameters).
 * - noteLocalTransportParameters({greaseQuicBitDeclared,
 *   valueLength}) / notePeerTransportParameters(same):
 *   each once; a declared parameter must carry an empty
 *   value (RFC 9287), and a value without the declaration
 *   is contradictory. Declarations never change mid-
 *   connection: a second note is denied even if identical.
 * - noteOutboundPacket({packetKind, fixedBit}): fixedBit 1
 *   is always admissible (greasing is a permission, never
 *   an obligation under RFC 9287); fixedBit 0 requires
 *   the peer's declaration to be known and true — before
 *   the peer's transport parameters are noted, or when
 *   the peer did not declare, it is denied. An outbound
 *   denial is a local bug: do not send the packet.
 * - noteInboundPacket({packetKind, fixedBit}): fixedBit 1
 *   always admissible; fixedBit 0 requires our own
 *   declaration to be noted and true. An inbound denial
 *   is a drop, not a connection error: the fixed bit is
 *   outside header protection, so an off-path sender can
 *   clear it, and latching would hand it a kill switch
 *   (same reasoning as night68).
 * - packetKind is one of 'initial', 'zero-rtt',
 *   'handshake', 'retry', 'one-rtt',
 *   'version-negotiation'. A Version Negotiation packet
 *   has no QUIC bit (its low seven bits are unused), so
 *   reporting one here is denied in both directions
 *   rather than judged on a bit that does not exist.
 * - Optional local anti-ossification policy (not an RFC
 *   requirement): greaseExerciseWindowPackets (default 0
 *   = off). When > 0 and the peer has declared, at most
 *   that many consecutive outbound fixedBit-1 packets are
 *   admitted; the next fixedBit-1 packet is denied
 *   ('grease-exercise-window-exceeded') until a greased
 *   packet is sent, which resets the run. This turns
 *   "may grease" into "does grease" so the permission is
 *   actually exercised on the path.
 * - Denials are fail-closed and unmutated (only the
 *   denials counter moves), checked in a fixed order (see
 *   code). Inputs are exact-keys validated; invalid
 *   shape/type (caller bug) throws unmutated. reset()
 *   restores the initial state (throws when disabled).
 *   snapshot() exposes counts/flags only — never a
 *   connection ID or address.
 *
 * Caller contract: report each side's grease_quic_bit
 * declaration (and its encoded value length) and every
 * packet's kind and fixed bit honestly, in wire order;
 * drop on inbound denial, do not send on outbound denial.
 * The guard parses no wire, reads no transport-parameter
 * encoding, and chooses no bit values; fictional reports
 * give a fictional verdict.
 *
 * Non-claims: not reserved bits (night68 — wiring must
 * consult this guard's negotiated exception before
 * night68's unconditional fixed-bit drop, or greased
 * packets will be dropped anyway), not transport-
 * parameter presence (night61), no WAN/NAT/middlebox
 * claim (evidence is local/synthetic until the external
 * 72h canary gate, which stays Lucas's call).
 */

const PACKET_KINDS = new Set([
  'initial',
  'zero-rtt',
  'handshake',
  'retry',
  'one-rtt',
  'version-negotiation',
]);
const MAX_WINDOW = 100000;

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

function checkDeclarationShape(input, what) {
  exactKeys(input, ['greaseQuicBitDeclared', 'valueLength'], `${what} input`);
  if (typeof input.greaseQuicBitDeclared !== 'boolean') {
    throw new TypeError('greaseQuicBitDeclared must be a boolean');
  }
  if (!Number.isInteger(input.valueLength) || input.valueLength < 0 || input.valueLength > 65535) {
    throw new TypeError('valueLength must be an integer in 0..65535');
  }
}

function checkPacketShape(input, what) {
  exactKeys(input, ['packetKind', 'fixedBit'], `${what} input`);
  if (!PACKET_KINDS.has(input.packetKind)) {
    throw new TypeError(`packetKind must be one of: ${[...PACKET_KINDS].join(', ')}`);
  }
  if (input.fixedBit !== 0 && input.fixedBit !== 1) {
    throw new TypeError('fixedBit must be 0 or 1');
  }
}

class EpochGreaseQuicBitGuard {
  constructor(config = {}) {
    if (config === null || typeof config !== 'object' || Array.isArray(config)) {
      throw new TypeError('config must be a plain object');
    }
    exactKeys(
      { enabled: false, greaseExerciseWindowPackets: 0, ...config },
      ['enabled', 'greaseExerciseWindowPackets'],
      'config',
    );
    const { enabled = false, greaseExerciseWindowPackets = 0 } = config;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (
      !Number.isInteger(greaseExerciseWindowPackets) ||
      greaseExerciseWindowPackets < 0 ||
      greaseExerciseWindowPackets > MAX_WINDOW
    ) {
      throw new TypeError(`greaseExerciseWindowPackets must be an integer in 0..${MAX_WINDOW}`);
    }
    this.enabled = enabled;
    this.window = greaseExerciseWindowPackets;
    this.resetState();
  }

  resetState() {
    this.localDeclared = null;
    this.peerDeclared = null;
    this.admitted = 0;
    this.denied = 0;
    this.outboundPackets = 0;
    this.outboundGreased = 0;
    this.inboundPackets = 0;
    this.inboundGreased = 0;
    this.ungreasedRun = 0;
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

  noteDeclaration(input, side) {
    checkDeclarationShape(input, side === 'local' ? 'noteLocalTransportParameters' : 'notePeerTransportParameters');
    if (!this.enabled) return { admitted: true, reason: null };
    const current = side === 'local' ? this.localDeclared : this.peerDeclared;
    if (current !== null) return this.deny(`duplicate-${side}-transport-parameters`);
    if (input.greaseQuicBitDeclared && input.valueLength > 0) {
      return this.deny('grease-quic-bit-value-not-empty');
    }
    if (!input.greaseQuicBitDeclared && input.valueLength > 0) {
      return this.deny('grease-quic-bit-value-without-declaration');
    }
    if (side === 'local') this.localDeclared = input.greaseQuicBitDeclared;
    else this.peerDeclared = input.greaseQuicBitDeclared;
    return this.admit();
  }

  noteLocalTransportParameters(input) {
    return this.noteDeclaration(input, 'local');
  }

  notePeerTransportParameters(input) {
    return this.noteDeclaration(input, 'peer');
  }

  noteOutboundPacket(input) {
    checkPacketShape(input, 'noteOutboundPacket');
    if (!this.enabled) return { admitted: true, reason: null };
    if (input.packetKind === 'version-negotiation') {
      return this.deny('version-negotiation-has-no-quic-bit');
    }
    if (input.fixedBit === 0) {
      if (this.peerDeclared === null) {
        return this.deny('outbound-grease-before-peer-transport-parameters');
      }
      if (!this.peerDeclared) return this.deny('outbound-grease-without-peer-declaration');
      this.outboundPackets += 1;
      this.outboundGreased += 1;
      this.ungreasedRun = 0;
      return this.admit();
    }
    if (this.window > 0 && this.peerDeclared === true && this.ungreasedRun >= this.window) {
      return this.deny('grease-exercise-window-exceeded');
    }
    this.outboundPackets += 1;
    if (this.peerDeclared === true) this.ungreasedRun += 1;
    return this.admit();
  }

  noteInboundPacket(input) {
    checkPacketShape(input, 'noteInboundPacket');
    if (!this.enabled) return { admitted: true, reason: null };
    if (input.packetKind === 'version-negotiation') {
      return this.deny('version-negotiation-has-no-quic-bit');
    }
    if (input.fixedBit === 0) {
      if (this.localDeclared === null) {
        return this.deny('inbound-grease-before-local-transport-parameters');
      }
      if (!this.localDeclared) return this.deny('inbound-grease-without-local-declaration');
      this.inboundPackets += 1;
      this.inboundGreased += 1;
      return this.admit();
    }
    this.inboundPackets += 1;
    return this.admit();
  }

  snapshot() {
    return {
      enabled: this.enabled,
      admitted: this.admitted,
      denied: this.denied,
      localTransportParametersSeen: this.localDeclared !== null,
      localGreaseDeclared: this.localDeclared === true,
      peerTransportParametersSeen: this.peerDeclared !== null,
      peerGreaseDeclared: this.peerDeclared === true,
      outboundPackets: this.outboundPackets,
      outboundGreased: this.outboundGreased,
      inboundPackets: this.inboundPackets,
      inboundGreased: this.inboundGreased,
      greaseExercised: this.outboundGreased > 0,
      ungreasedRun: this.ungreasedRun,
    };
  }
}

export { EpochGreaseQuicBitGuard };
