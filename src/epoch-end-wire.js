// Authenticated epoch-end (endSeq) announcement over PeerTransport,
// opt-in and fail-closed (transport option allowEpochEnd, default off;
// docs/nack-epoch-end-tail-loss.md). This wires nackThrough(endSeq)
// (#223/#226, harness-local until now) to the real transport without
// changing the default/legacy wire: EPOCH_END is not in the default
// allowed types, and the transport refuses to send or dispatch it
// unless allowEpochEnd is on, which in turn requires a protocol
// genesis so every announcement rides a handshake-authenticated,
// identity-bound session (signed frame, replay guard, boundNodeId).
// Legacy mode has no session binding -- any self-signed identity
// could announce -- so it can never carry EPOCH_END.
//
// Trust boundary: the transport authenticates *who* announced; this
// bridge additionally requires the announcer to be the one expected
// peer for this receiver (the sender of the cell stream), so another
// admitted peer cannot drive this receiver's nackThrough. A forged
// or unauthenticated announcement never reaches nackThrough: bad
// signatures and pre-handshake frames are destroyed by the transport,
// a wrong-peer or malformed frame is rejected here with receiver
// state unchanged. An accepted announcement only *reports* missing
// seqs (bounded <=64/round by nackThrough); it emits no frames
// itself -- the onNack callback may answer with EPOCH_NACK via
// src/epoch-nack-wire.js (same allowEpochEnd opt-in) -- so
// partial/duplicate emission stays impossible: delivery still goes
// through the reorder receiver, and a duplicate announcement after
// completion reports missing: [] (idempotent). A far-future endSeq
// from the expected peer caps at 64 and fails closed at the sender
// (handleNack refuses seqs never retained), as in the rig.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['transport', 'receiver', 'expectedPeerNodeId', 'onNack',
  'enabled'];

export function isValidEndSeq(endSeq) {
  return Number.isInteger(endSeq) && endSeq >= 0 && endSeq <= 0xffffffff;
}

export class EpochEndWire {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-end wire option');
    }
    const { transport, receiver, expectedPeerNodeId, onNack = null,
      enabled = false } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-end wire: enabled must be boolean');
    }
    if (!transport || typeof transport.send !== 'function') {
      throw new TypeError('transport must expose send(socket, payload)');
    }
    // Fail closed at construction: an enabled wire on a transport that
    // did not opt in (allowEpochEnd) would silently never announce or
    // never dispatch, masking a misconfiguration as tail-loss stalls.
    if (enabled && transport.allowEpochEnd !== true) {
      throw new Error('epoch-end wire: enabled requires PeerTransport ' +
        'allowEpochEnd (genesis-authenticated sessions only)');
    }
    if (!receiver || typeof receiver.nackThrough !== 'function') {
      throw new TypeError('receiver must expose nackThrough(endSeq)');
    }
    if (!HASH.test(expectedPeerNodeId ?? '')) {
      throw new TypeError('expectedPeerNodeId must be a SHA-256 node ID');
    }
    if (onNack !== null && typeof onNack !== 'function') {
      throw new TypeError('onNack must be a function or null');
    }
    this.transport = transport; this.receiver = receiver;
    this.expectedPeerNodeId = expectedPeerNodeId;
    this.onNack = onNack; this.enabled = enabled;
    this.stats = { announced: 0, accepted: 0, rejected: 0 };
  }

  /** Announce this sender's epoch end to the peer on `socket`. Throws
   * (sending nothing) when disabled or endSeq is malformed; the
   * transport additionally refuses pre-handshake/unauthenticated
   * sessions and any send when allowEpochEnd is off. */
  announce(socket, endSeq) {
    if (!this.enabled) {
      throw new Error('epoch-end wire: disabled, refusing to announce');
    }
    if (!isValidEndSeq(endSeq)) {
      throw new RangeError('epoch-end wire: malformed epoch end seq');
    }
    const result = this.transport.send(socket,
      { type: 'EPOCH_END', endSeq });
    this.stats.announced++;
    return result;
  }

  /**
   * Handle one inbound frame. Never throws on peer input; rejected
   * frames leave receiver state unchanged and never call onNack.
   * `fromNodeId` is the transport-authenticated (genesis-bound)
   * sender. On accept, returns the nackThrough report and invokes
   * onNack(report, { fromNodeId }) exactly once for this announcement
   * (retransmit rounds re-announce, as in the rig).
   */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => {
      this.stats.rejected++;
      return Object.freeze({ ok: false, reason, nack: null });
    };
    if (!this.enabled) return bad('disabled');
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
        payload.type !== 'EPOCH_END' ||
        Reflect.ownKeys(payload).length !== 2 ||
        !isValidEndSeq(payload.endSeq)) {
      return bad('invalid-frame');
    }
    if (fromNodeId !== this.expectedPeerNodeId) {
      return bad('unauthenticated-peer');
    }
    let nack;
    try { nack = this.receiver.nackThrough(payload.endSeq); }
    catch { return bad('invalid-frame'); }
    this.stats.accepted++;
    if (this.onNack) this.onNack(nack, { fromNodeId });
    return Object.freeze({ ok: true, reason: null, nack });
  }

  snapshot() {
    return Object.freeze({ enabled: this.enabled, ...this.stats });
  }
}
