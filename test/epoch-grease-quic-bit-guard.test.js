
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochGreaseQuicBitGuard } from '../src/epoch-grease-quic-bit-guard.js';

const decl = (greaseQuicBitDeclared, valueLength = 0) => ({ greaseQuicBitDeclared, valueLength });
const pkt = (packetKind, fixedBit) => ({ packetKind, fixedBit });
const ok = { admitted: true, reason: null };
const no = (reason) => ({ admitted: false, reason });

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochGreaseQuicBitGuard();
  assert.deepEqual(g.noteOutboundPacket(pkt('one-rtt', 0)), ok);
  assert.deepEqual(g.noteInboundPacket(pkt('version-negotiation', 0)), ok);
  assert.deepEqual(g.noteLocalTransportParameters(decl(true, 5)), ok);
  assert.deepEqual(g.noteLocalTransportParameters(decl(false)), ok);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.admitted + s.denied + s.outboundPackets + s.inboundPackets, 0);
  assert.equal(s.localTransportParametersSeen, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  for (const bad of [
    { enabled: 'yes' },
    { greaseExerciseWindowPackets: -1 },
    { greaseExerciseWindowPackets: 1.5 },
    { greaseExerciseWindowPackets: 100001 },
    { unknown: true },
    null,
    [],
  ]) {
    assert.throws(() => new EpochGreaseQuicBitGuard(bad), TypeError);
  }
  assert.equal(new EpochGreaseQuicBitGuard({ enabled: true }).snapshot().enabled, true);
});

test('happy paths: client order and server order, both directions greased', () => {
  // Client: local declaration first, peer's arrives later.
  const c = new EpochGreaseQuicBitGuard({ enabled: true });
  assert.deepEqual(c.noteLocalTransportParameters(decl(true)), ok);
  assert.deepEqual(c.noteOutboundPacket(pkt('initial', 1)), ok);
  assert.deepEqual(c.noteInboundPacket(pkt('initial', 0)), ok); // we declared
  assert.deepEqual(c.notePeerTransportParameters(decl(true)), ok);
  assert.deepEqual(c.noteOutboundPacket(pkt('handshake', 0)), ok); // peer declared
  assert.deepEqual(c.noteOutboundPacket(pkt('one-rtt', 1)), ok); // grease is optional
  assert.deepEqual(c.noteInboundPacket(pkt('one-rtt', 0)), ok);
  let s = c.snapshot();
  assert.equal(s.outboundGreased, 1);
  assert.equal(s.inboundGreased, 2);
  assert.equal(s.greaseExercised, true);

  // Server: peer declaration first (ClientHello TPs), local after.
  const v = new EpochGreaseQuicBitGuard({ enabled: true });
  assert.deepEqual(v.notePeerTransportParameters(decl(true)), ok);
  assert.deepEqual(v.noteOutboundPacket(pkt('initial', 0)), ok);
  assert.deepEqual(v.noteLocalTransportParameters(decl(false)), ok);
  assert.deepEqual(v.noteInboundPacket(pkt('handshake', 1)), ok);
  s = v.snapshot();
  assert.equal(s.peerGreaseDeclared, true);
  assert.equal(s.localGreaseDeclared, false);
});

test('denials are fail-closed and unmutated', () => {
  const cases = [
    // [setup events, denied call, reason]
    [[], (g) => g.noteOutboundPacket(pkt('initial', 0)), 'outbound-grease-before-peer-transport-parameters'],
    [[], (g) => g.noteInboundPacket(pkt('initial', 0)), 'inbound-grease-before-local-transport-parameters'],
    [[(g) => g.notePeerTransportParameters(decl(false))],
      (g) => g.noteOutboundPacket(pkt('one-rtt', 0)), 'outbound-grease-without-peer-declaration'],
    [[(g) => g.noteLocalTransportParameters(decl(false))],
      (g) => g.noteInboundPacket(pkt('one-rtt', 0)), 'inbound-grease-without-local-declaration'],
    [[(g) => g.noteLocalTransportParameters(decl(true))],
      (g) => g.noteLocalTransportParameters(decl(true)), 'duplicate-local-transport-parameters'],
    [[(g) => g.notePeerTransportParameters(decl(false))],
      (g) => g.notePeerTransportParameters(decl(true)), 'duplicate-peer-transport-parameters'],
    [[], (g) => g.noteLocalTransportParameters(decl(true, 1)), 'grease-quic-bit-value-not-empty'],
    [[], (g) => g.notePeerTransportParameters(decl(false, 3)), 'grease-quic-bit-value-without-declaration'],
    [[], (g) => g.noteOutboundPacket(pkt('version-negotiation', 1)), 'version-negotiation-has-no-quic-bit'],
    [[(g) => g.noteLocalTransportParameters(decl(true))],
      (g) => g.noteInboundPacket(pkt('version-negotiation', 0)), 'version-negotiation-has-no-quic-bit'],
  ];
  for (const [setup, call, reason] of cases) {
    const g = new EpochGreaseQuicBitGuard({ enabled: true });
    for (const step of setup) assert.deepEqual(step(g), ok);
    const before = g.snapshot();
    assert.deepEqual(call(g), no(reason), reason);
    const after = g.snapshot();
    assert.equal(after.denied, before.denied + 1, reason);
    assert.deepEqual({ ...after, denied: before.denied }, before, `unmutated: ${reason}`);
    // A denied declaration does not pin state: a corrected one is admitted.
    if (reason === 'grease-quic-bit-value-not-empty') {
      assert.deepEqual(g.noteLocalTransportParameters(decl(true, 0)), ok);
    }
  }
});

test('grease exercise window: local anti-ossification policy, off by default', () => {
  const off = new EpochGreaseQuicBitGuard({ enabled: true });
  off.notePeerTransportParameters(decl(true));
  for (let i = 0; i < 50; i += 1) assert.deepEqual(off.noteOutboundPacket(pkt('one-rtt', 1)), ok);

  const g = new EpochGreaseQuicBitGuard({ enabled: true, greaseExerciseWindowPackets: 3 });
  // Run only counts after the peer declaration is known.
  for (let i = 0; i < 10; i += 1) assert.deepEqual(g.noteOutboundPacket(pkt('initial', 1)), ok);
  assert.equal(g.snapshot().ungreasedRun, 0);
  g.notePeerTransportParameters(decl(true));
  for (let i = 0; i < 3; i += 1) assert.deepEqual(g.noteOutboundPacket(pkt('one-rtt', 1)), ok);
  const before = g.snapshot();
  assert.deepEqual(g.noteOutboundPacket(pkt('one-rtt', 1)), no('grease-exercise-window-exceeded'));
  assert.deepEqual({ ...g.snapshot(), denied: before.denied }, before);
  assert.deepEqual(g.noteOutboundPacket(pkt('one-rtt', 0)), ok); // grease resets the run
  assert.equal(g.snapshot().ungreasedRun, 0);
  for (let i = 0; i < 3; i += 1) assert.deepEqual(g.noteOutboundPacket(pkt('one-rtt', 1)), ok);

  // Peer did not declare: window never forces an illegal grease.
  const h = new EpochGreaseQuicBitGuard({ enabled: true, greaseExerciseWindowPackets: 1 });
  h.notePeerTransportParameters(decl(false));
  for (let i = 0; i < 10; i += 1) assert.deepEqual(h.noteOutboundPacket(pkt('one-rtt', 1)), ok);
});

test('invalid shape throws unmutated, even when disabled', () => {
  const g = new EpochGreaseQuicBitGuard({ enabled: true });
  g.noteLocalTransportParameters(decl(true));
  const before = g.snapshot();
  for (const bad of [
    () => g.noteOutboundPacket({ packetKind: 'one-rtt' }),
    () => g.noteOutboundPacket(pkt('bogus', 1)),
    () => g.noteOutboundPacket(pkt('one-rtt', 2)),
    () => g.noteInboundPacket(null),
    () => g.noteLocalTransportParameters({ greaseQuicBitDeclared: 'yes', valueLength: 0 }),
    () => g.notePeerTransportParameters(decl(true, -1)),
    () => g.notePeerTransportParameters(decl(true, 65536)),
    () => g.notePeerTransportParameters({ ...decl(true), extra: 1 }),
  ]) {
    assert.throws(bad, TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
  const d = new EpochGreaseQuicBitGuard();
  assert.throws(() => d.noteOutboundPacket(pkt('bogus', 1)), TypeError);
});

test('reset restores initial state; snapshot is counts/flags only', () => {
  const g = new EpochGreaseQuicBitGuard({ enabled: true, greaseExerciseWindowPackets: 2 });
  g.noteLocalTransportParameters(decl(true));
  g.notePeerTransportParameters(decl(true));
  g.noteOutboundPacket(pkt('one-rtt', 0));
  g.noteInboundPacket(pkt('one-rtt', 0));
  g.reset();
  assert.deepEqual(g.snapshot(), new EpochGreaseQuicBitGuard({ enabled: true }).snapshot());
  assert.deepEqual(g.noteOutboundPacket(pkt('initial', 0)),
    no('outbound-grease-before-peer-transport-parameters'));
  for (const value of Object.values(g.snapshot())) {
    assert.ok(typeof value === 'boolean' || Number.isInteger(value));
  }
});

// Independent model of the documented rules, driven by a seeded RNG.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('seeded randomized model vs independent model', () => {
  const kinds = ['initial', 'zero-rtt', 'handshake', 'retry', 'one-rtt', 'version-negotiation'];
  const rand = mulberry32(0x94_2026);
  let steps = 0;
  for (let round = 0; round < 400; round += 1) {
    const window = [0, 1, 3][round % 3];
    const g = new EpochGreaseQuicBitGuard({ enabled: true, greaseExerciseWindowPackets: window });
    const m = {
      local: null, peer: null, admitted: 0, denied: 0,
      out: 0, outG: 0, in: 0, inG: 0, run: 0,
    };
    const model = (ev) => {
      const deny = (reason) => { m.denied += 1; return no(reason); };
      const admit = () => { m.admitted += 1; return ok; };
      if (ev.type === 'local' || ev.type === 'peer') {
        if (m[ev.type] !== null) return deny(`duplicate-${ev.type}-transport-parameters`);
        if (ev.declared && ev.valueLength > 0) return deny('grease-quic-bit-value-not-empty');
        if (!ev.declared && ev.valueLength > 0) return deny('grease-quic-bit-value-without-declaration');
        m[ev.type] = ev.declared;
        return admit();
      }
      if (ev.kind === 'version-negotiation') return deny('version-negotiation-has-no-quic-bit');
      if (ev.type === 'out') {
        if (ev.fixedBit === 0) {
          if (m.peer === null) return deny('outbound-grease-before-peer-transport-parameters');
          if (!m.peer) return deny('outbound-grease-without-peer-declaration');
          m.out += 1; m.outG += 1; m.run = 0;
          return admit();
        }
        if (window > 0 && m.peer === true && m.run >= window) {
          return deny('grease-exercise-window-exceeded');
        }
        m.out += 1;
        if (m.peer === true) m.run += 1;
        return admit();
      }
      if (ev.fixedBit === 0) {
        if (m.local === null) return deny('inbound-grease-before-local-transport-parameters');
        if (!m.local) return deny('inbound-grease-without-local-declaration');
        m.in += 1; m.inG += 1;
        return admit();
      }
      m.in += 1;
      return admit();
    };
    for (let step = 0; step < 60; step += 1) {
      steps += 1;
      const r = rand();
      let ev;
      let got;
      if (r < 0.15) {
        ev = { type: rand() < 0.5 ? 'local' : 'peer', declared: rand() < 0.6, valueLength: rand() < 0.2 ? 1 : 0 };
        got = ev.type === 'local'
          ? g.noteLocalTransportParameters(decl(ev.declared, ev.valueLength))
          : g.notePeerTransportParameters(decl(ev.declared, ev.valueLength));
      } else {
        ev = {
          type: rand() < 0.5 ? 'out' : 'in',
          kind: kinds[Math.floor(rand() * kinds.length)],
          fixedBit: rand() < 0.4 ? 0 : 1,
        };
        got = ev.type === 'out'
          ? g.noteOutboundPacket(pkt(ev.kind, ev.fixedBit))
          : g.noteInboundPacket(pkt(ev.kind, ev.fixedBit));
      }
      assert.deepEqual(got, model(ev), `round ${round} step ${step} ${JSON.stringify(ev)}`);
    }
    const s = g.snapshot();
    assert.equal(s.admitted, m.admitted);
    assert.equal(s.denied, m.denied);
    assert.equal(s.outboundPackets, m.out);
    assert.equal(s.outboundGreased, m.outG);
    assert.equal(s.inboundPackets, m.in);
    assert.equal(s.inboundGreased, m.inG);
    assert.equal(s.ungreasedRun, m.run);
    assert.equal(s.localGreaseDeclared, m.local === true);
    assert.equal(s.peerGreaseDeclared, m.peer === true);
  }
  assert.equal(steps, 24000);
});
