import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CLASSES, GATE, SHAPING, generateTrace, runExperiment, shapeTrace,
} from '../src/traffic-shaping-experiment.js';

// Pre-registered gate (issue #198): baseline >85%, shaped <=45%,
// bulk overhead <=12%. Measured result is a partial negative: accuracy
// gates pass, bulk total-wire overhead fails (cover traffic). These
// tests pin the measured frontier so it cannot silently drift; they do
// not move the gate.
test('fingerprinting: baseline separable, shaping hides class, bulk overhead gate fails honestly', () => {
  const r = runExperiment();
  assert.ok(r.baseline.testAccuracy > GATE.baselineMinAccuracy, `baseline ${r.baseline.testAccuracy}`);
  assert.ok(r.shaped.testAccuracy <= GATE.shapedMaxAccuracy, `shaped ${r.shaped.testAccuracy}`);
  assert.equal(r.gate.bulkOverheadAtMost12, false);
  assert.equal(r.gate.pass, false);
  // Frontier: no swept window satisfies accuracy and overhead together.
  for (const s of r.sweep) {
    assert.ok(!(s.testAccuracy <= GATE.shapedMaxAccuracy && s.bulkOverhead <= GATE.bulkMaxOverhead),
      `slots=${s.slots} unexpectedly passes both`);
  }
});

test('shaping: fixed cell size/cadence, both directions, deterministic', () => {
  for (const kind of CLASSES) {
    const raw = generateTrace(kind, 4242);
    const a = shapeTrace(raw, 4242);
    const b = shapeTrace(raw, 4242);
    assert.deepEqual(a, b);
    assert.ok(a.every(f => f.bytes === SHAPING.cellBytes));
    assert.equal(a.filter(f => f.dir === 0).length, a.filter(f => f.dir === 1).length);
  }
});

test('shaping: over-cap payload fails closed instead of truncating', () => {
  const huge = [{ tMs: 0, dir: 0, bytes: SHAPING.cellBytes * 1000 }];
  assert.throws(() => shapeTrace(huge, 1), /cap is/);
});

import { SCOPED, padTrace, runScopedExperiment, shapeScopedTrace } from '../src/traffic-shaping-experiment.js';

// Scoped shaping (decision branch recorded in #206): cover only for
// chat/control, padding-only for bulk. Gate: bulk overhead <=12%,
// chat/control recall <=65% (confused with each other), bulk recall
// >=90% pinned as identifiable -- overall accuracy is NOT claimed
// <=45%, because bulk is deliberately not hidden.
test('scoped shaping: bulk overhead within gate, chat/control confused, bulk identifiable', () => {
  const r = runScopedExperiment();
  assert.ok(r.overhead.bulk <= GATE.bulkMaxOverhead, `bulk overhead ${r.overhead.bulk}`);
  assert.ok(r.perClass.chat <= SCOPED.chatMaxRecall, `chat recall ${r.perClass.chat}`);
  assert.ok(r.perClass.control <= SCOPED.controlMaxRecall, `control recall ${r.perClass.control}`);
  assert.ok(r.perClass.bulk >= SCOPED.bulkMinRecall, `bulk recall ${r.perClass.bulk}`);
  assert.equal(r.gate.pass, true);
  // Small-class cover wire is the 16-slot window, ~87% below the
  // 120-slot full-shaping window (983,040 B), at equal confusion.
  assert.equal(r.wireBytesAvg.chat, SCOPED.smallSlots * 2 * SHAPING.cellBytes);
  assert.equal(r.wireBytesAvg.control, r.wireBytesAvg.chat);
  for (const s of r.sweep) {
    assert.ok(s.chatRecall <= SCOPED.chatMaxRecall && s.controlRecall <= SCOPED.controlMaxRecall,
      `slots=${s.smallSlots} chat=${s.chatRecall} control=${s.controlRecall}`);
  }
});

test('padTrace: fixed cells, deterministic, small overhead, fail-closed cap', () => {
  const raw = generateTrace('bulk', 4242);
  const a = padTrace(raw, 4242);
  assert.deepEqual(a, padTrace(raw, 4242));
  assert.ok(a.every(f => f.bytes === SHAPING.cellBytes));
  const rawBytes = raw.reduce((s, f) => s + f.bytes, 0);
  const wireBytes = a.reduce((s, f) => s + f.bytes, 0);
  assert.ok(wireBytes / rawBytes - 1 <= GATE.bulkMaxOverhead, `pad overhead ${wireBytes / rawBytes - 1}`);
  assert.throws(() => padTrace([{ tMs: 0, dir: 0, bytes: SHAPING.cellBytes * 2000 }], 1), /cap is/);
  // Scoped dispatch: bulk pads (no symmetric cover), chat covers both dirs.
  assert.notEqual(
    shapeScopedTrace('bulk', raw, 4242).filter(f => f.dir === 0).length,
    shapeScopedTrace('bulk', raw, 4242).filter(f => f.dir === 1).length);
});

import { EPOCH, generateLongTrace, runEpochExperiment, shapeEpochTrace } from '../src/traffic-shaping-experiment.js';

// Duration-aware epoch cover: gate stated before measuring -- >=85%
// wire reduction vs always-on cover over a 10-minute session,
// chat/control recall each <=65%, p95 delivery latency <= one cycle.
test('epoch cover: wire reduction and confusion within gate, latency bounded by cycle', () => {
  const r = runEpochExperiment();
  assert.ok(r.wireReduction >= EPOCH.minWireReduction, `reduction ${r.wireReduction}`);
  assert.ok(r.perClass.chat <= EPOCH.chatMaxRecall, `chat recall ${r.perClass.chat}`);
  assert.ok(r.perClass.control <= EPOCH.controlMaxRecall, `control recall ${r.perClass.control}`);
  assert.ok(r.latencyP95Ms <= EPOCH.maxP95LatencyMs, `p95 ${r.latencyP95Ms}`);
  assert.equal(r.gate.pass, true);
  // Sweep: lower duty cuts wire further at higher latency; recall holds.
  for (const s of r.sweep) {
    assert.ok(s.perClass.chat <= EPOCH.chatMaxRecall && s.perClass.control <= EPOCH.controlMaxRecall,
      `cycle=${s.cycleMs} burst=${s.burstSlots} ${JSON.stringify(s.perClass)}`);
  }
});

test('epoch shaping: deterministic, fixed cells, fail-closed queue cap, bulk out of scope', () => {
  const raw = generateLongTrace('chat', 99);
  const a = shapeEpochTrace(raw, 99);
  assert.deepEqual(a, shapeEpochTrace(raw, 99));
  assert.ok(a.frames.every(f => f.bytes === SHAPING.cellBytes));
  assert.equal(a.latenciesMs.length, raw.length);
  assert.ok(a.latenciesMs.every(l => l > 0 && l <= EPOCH.cycleMs + EPOCH.burstSlots * SHAPING.cadenceMs + 5000));
  assert.throws(() => shapeEpochTrace([{ tMs: 0, dir: 0, bytes: EPOCH.maxQueuedBytes + 1 }], 1), /cap is/);
  assert.throws(() => generateLongTrace('bulk', 1), /scoped to chat\/control/);
});

import { WIRING, createScopedShaper, runWiringExperiment } from '../src/traffic-shaping-experiment.js';

// Wiring adapter gate pre-registered on issue #198: disabled exact
// passthrough, enabled chat/control exact 131072 B wire, bulk
// overhead <=12%, unknown/invalid/over-cap throws atomically with no
// unshaped fallback. Adapter is not wired into relay/transport.
test('wiring: disabled passthrough exact, enabled small wire exact, bulk overhead in gate', () => {
  const r = runWiringExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r.gate));
  assert.equal(r.chat.wireBytesAvg, WIRING.smallWireBytes);
  assert.equal(r.control.wireBytesAvg, WIRING.smallWireBytes);
  assert.ok(r.bulk.overhead <= GATE.bulkMaxOverhead, `bulk overhead ${r.bulk.overhead}`);
  for (const kind of CLASSES) assert.equal(r[kind].passthroughRate, 1);
});

test('wiring: fail-closed atomic, never unshaped fallback', () => {
  assert.throws(() => createScopedShaper({ enabled: true, kind: 'video' }), /unknown class/);
  const chat = createScopedShaper({ enabled: true, kind: 'chat', seed: 7 });
  assert.deepEqual(chat.enqueue({ tMs: 0, dir: 0, bytes: 100 }), []);
  assert.throws(() => chat.enqueue({ tMs: 1, dir: 2, bytes: 100 }), /invalid frame/);
  assert.throws(() => chat.enqueue({ tMs: 1, dir: 0, bytes: 10 ** 9 }), /cap is/);
  // Rejected frames were not queued: flush is still the exact window.
  assert.deepEqual(chat.queued(), { frames: 1, bytes: 100 });
  const flushed = chat.flush();
  assert.equal(flushed.wireBytes, WIRING.smallWireBytes);
  assert.ok(flushed.cells.every(f => f.bytes === SHAPING.cellBytes));
  assert.equal(flushed.cells.filter(f => f.dir === 0).length,
    flushed.cells.filter(f => f.dir === 1).length);
  const bulk = createScopedShaper({ enabled: true, kind: 'bulk', seed: 7, maxPadCells: 2 });
  bulk.enqueue({ tMs: 0, dir: 0, bytes: SHAPING.cellBytes });
  assert.throws(() => bulk.enqueue({ tMs: 1, dir: 0, bytes: SHAPING.cellBytes * 4 }), /cap is/);
  assert.deepEqual(bulk.queued(), { frames: 1, bytes: SHAPING.cellBytes });
  const off = createScopedShaper({ enabled: false, kind: 'chat' });
  const frame = { tMs: 0, dir: 1, bytes: 42 };
  assert.equal(off.enqueue(frame)[0], frame);
  assert.deepEqual(off.flush(), { cells: [], wireBytes: 0, payloadBytes: 0, overhead: 0 });
});

import { createEpochShaper, runEpochWiringExperiment } from '../src/traffic-shaping-experiment.js';

// Epoch wiring gate: stateful adapter driven by a clock must meet the
// epoch gate (wire reduction >=85% vs always-on, p95 latency <= cycle
// + burst) with exact disabled passthrough and complete delivery.
// Adapter is not wired into relay/transport; no default changes.
test('epoch wiring: gate through stateful adapter, passthrough exact, all delivered', () => {
  const r = runEpochWiringExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r.gate));
  assert.ok(r.wireReduction >= EPOCH.minWireReduction, `reduction ${r.wireReduction}`);
  for (const kind of ['chat', 'control']) {
    assert.equal(r[kind].passthroughRate, 1);
    assert.equal(r[kind].deliveredRate, 1);
    assert.ok(r[kind].latencyP95Ms <= EPOCH.maxP95LatencyMs, `${kind} p95 ${r[kind].latencyP95Ms}`);
  }
});

test('epoch wiring: cells only inside bursts, cover on empty queue, spill and late frames', () => {
  const on = createEpochShaper({ enabled: true, kind: 'chat', seed: 7 });
  // Empty queue still emits cover for due bursts (wire ~ session length).
  const first = on.advance(on.phaseMs);
  assert.equal(first.cells.length, EPOCH.burstSlots * 2);
  assert.ok(first.cells.every(f => f.bytes === SHAPING.cellBytes));
  assert.equal(first.delivered.length, 0);
  // No burst due yet: nothing emitted, clock going backwards is a no-op.
  assert.deepEqual(on.advance(on.phaseMs), { cells: [], delivered: [], wireBytes: 0 });
  // Late frame (its burst already emitted) rides the next burst.
  on.enqueue({ tMs: 0, dir: 0, bytes: 100 });
  const second = on.advance(on.phaseMs + EPOCH.cycleMs);
  assert.equal(second.delivered.length, 1);
  assert.ok(second.delivered[0].latencyMs > EPOCH.cycleMs);
  // Spill: fill one burst direction, next frame waits a full cycle.
  const cap = EPOCH.burstSlots * (SHAPING.cellBytes - SHAPING.headerBytes);
  const sp = createEpochShaper({ enabled: true, kind: 'control', seed: 7 });
  sp.enqueue({ tMs: 0, dir: 0, bytes: cap });
  sp.enqueue({ tMs: 0, dir: 0, bytes: 1 });
  const b0 = sp.advance(sp.phaseMs);
  assert.equal(b0.delivered.length, 1);
  const b1 = sp.advance(sp.phaseMs + EPOCH.cycleMs);
  assert.equal(b1.delivered.length, 1);
  assert.ok(b1.delivered[0].latencyMs - b0.delivered[0].latencyMs >= EPOCH.cycleMs);
  // Stepwise advance emits the same wire as one jump.
  const a = createEpochShaper({ enabled: true, kind: 'chat', seed: 3 });
  const b = createEpochShaper({ enabled: true, kind: 'chat', seed: 3 });
  let wireA = 0;
  for (let t = 0; t <= 60_000; t += 1000) wireA += a.advance(t).wireBytes;
  assert.equal(wireA, b.advance(60_000).wireBytes);
});

test('epoch wiring: fail-closed atomic, bulk out of scope, never unshaped fallback', () => {
  assert.throws(() => createEpochShaper({ enabled: true, kind: 'bulk' }), /out of scope/);
  assert.throws(() => createEpochShaper({ enabled: true, kind: 'video' }), /out of scope/);
  const on = createEpochShaper({ enabled: true, kind: 'chat', seed: 7, maxQueuedBytes: 150 });
  on.enqueue({ tMs: 0, dir: 0, bytes: 100 });
  assert.throws(() => on.enqueue({ tMs: 1, dir: 2, bytes: 10 }), /invalid frame/);
  assert.throws(() => on.enqueue({ tMs: 1, dir: 0, bytes: 100 }), /cap is 150/);
  assert.deepEqual(on.queued(), { frames: 1, bytes: 100 }); // rejects not queued
  assert.throws(() => on.advance(Number.NaN), /invalid clock/);
  const off = createEpochShaper({ enabled: false, kind: 'chat' });
  const frame = { tMs: 0, dir: 1, bytes: 42 };
  assert.equal(off.enqueue(frame)[0], frame);
  assert.deepEqual(off.advance(60_000), { cells: [], delivered: [], wireBytes: 0 });
});

import { CODEC, createCellCodec, runCellCodecExperiment } from '../src/traffic-shaping-experiment.js';

test('cell codec: gate (passthrough, round-trip, wire exact, bulk overhead, corruption)', () => {
  const r = runCellCodecExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r));
  assert.equal(r.roundTrip, r.sizes.length);
  assert.ok(r.bulkOverhead <= CODEC.bulkMaxOverhead);
  assert.equal(r.rejected, r.flips);
});

test('cell codec: partial cell buffered, cover yields nothing, split frames reassemble', () => {
  const enc = createCellCodec({ enabled: true, seed: 3 });
  const dec = createCellCodec({ enabled: true, seed: 3 });
  assert.deepEqual(enc.encode([new Uint8Array([1, 2, 3])]), []); // no full cell yet
  assert.equal(enc.pendingBytes(), 7);
  const cells = [...enc.encode([new Uint8Array(5000).fill(9)]), ...enc.flush()];
  assert.ok(cells.every(c => c.length === 4096));
  assert.deepEqual(dec.decode(enc.encodeCover()), []);
  const out = cells.flatMap(c => dec.decode(c));
  assert.equal(out.length, 2);
  assert.deepEqual([...out[0]], [1, 2, 3]);
  assert.equal(out[1].length, 5000);
  assert.equal(dec.stats().coverCells, 1);
});

test('cell codec: fail-closed atomic, never partial delivery', () => {
  const enc = createCellCodec({ enabled: true, seed: 5 });
  const dec = createCellCodec({ enabled: true, seed: 5 });
  const [c0, c1] = [...enc.encode([new Uint8Array(6000).fill(7)]), ...enc.flush()];
  assert.throws(() => dec.decode(c0.subarray(0, 4095)), /exactly 4096/);
  const flipped = Uint8Array.from(c0); flipped[100] ^= 1;
  assert.throws(() => dec.decode(flipped), /CRC/);
  assert.deepEqual(dec.decode(c0), []); // incomplete frame: nothing delivered
  assert.throws(() => dec.decode(c0), /expected 1/); // duplicate seq
  const before = dec.stats();
  assert.throws(() => dec.decode(flipped), /CRC/);
  assert.deepEqual(dec.stats(), before); // state unchanged after reject
  assert.equal(dec.decode(c1)[0].length, 6000);
  assert.throws(() => enc.encode([new Uint8Array(0)]), /non-empty/);
  assert.throws(() => enc.encode(['x']), /non-empty/);
  assert.throws(() => createCellCodec({ enabled: false }).encodeCover(), /cover requires/);
  const off = createCellCodec({ enabled: false });
  const frames = [new Uint8Array([4])];
  assert.equal(off.encode(frames), frames);
  assert.equal(off.decode(frames[0])[0], frames[0]);
});

import { createEpochCellPipeline, runEpochCellPipelineExperiment } from '../src/traffic-shaping-experiment.js';

test('epoch+codec pipeline: gate (passthrough, round-trip, wire, latency)', () => {
  const r = runEpochCellPipelineExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r));
  assert.equal(r.chat.roundTripRate, 1);
  assert.equal(r.control.roundTripRate, 1);
  assert.ok(r.wireReduction >= EPOCH.minWireReduction);
});

test('epoch+codec pipeline: empty queue burst is all cover, fixed wire', () => {
  const tx = createEpochCellPipeline({ enabled: true, kind: 'chat', seed: 11 });
  const rx = createEpochCellPipeline({ enabled: true, kind: 'chat', seed: 11 });
  const adv = tx.advance(tx.phaseMs);
  assert.equal(adv.cells.length, EPOCH.burstSlots * 2);
  assert.equal(adv.wireBytes, EPOCH.burstSlots * 2 * SHAPING.cellBytes);
  assert.ok(adv.cells.every(c => c.cell.length === 4096 && (c.cell[3] & 1) === 1));
  assert.deepEqual(adv.cells.flatMap(c => rx.receive(c)), []);
  // One small frame: same wire, exactly one data cell, byte-exact.
  tx.send({ tMs: tx.phaseMs + 1, dir: 0, payload: new Uint8Array([9, 8, 7]) });
  const adv2 = tx.advance(tx.phaseMs + EPOCH.cycleMs);
  assert.equal(adv2.wireBytes, adv.wireBytes);
  assert.equal(adv2.cells.filter(c => (c.cell[3] & 1) === 0).length, 1);
  const out = adv2.cells.flatMap(c => rx.receive(c));
  assert.deepEqual(out.map(f => [...f]), [[9, 8, 7]]);
  assert.equal(adv2.delivered[0].frame.bytes, 3);
});

test('epoch+codec pipeline: fail-closed atomic, bulk out of scope', () => {
  assert.throws(() => createEpochCellPipeline({ enabled: true, kind: 'bulk' }), /out of scope/);
  const tx = createEpochCellPipeline({ enabled: true, kind: 'control', seed: 7, maxQueuedBytes: 200 });
  tx.send({ tMs: 0, dir: 0, payload: new Uint8Array(100) });
  assert.throws(() => tx.send({ tMs: 1, dir: 2, payload: new Uint8Array(1) }), /invalid frame/);
  assert.throws(() => tx.send({ tMs: 1, dir: 0, payload: new Uint8Array(0) }), /invalid frame/);
  assert.throws(() => tx.send({ tMs: -1, dir: 0, payload: new Uint8Array(1) }), /non-monotonic/);
  assert.throws(() => tx.send({ tMs: 2, dir: 0, payload: new Uint8Array(150) }), /cap is 200/);
  assert.deepEqual(tx.queued(), { frames: 1, bytes: 100 }); // rejects not queued
  assert.throws(() => tx.advance(Number.NaN), /invalid clock/);
  assert.throws(() => tx.receive({ dir: 2, cell: new Uint8Array(4096) }), /invalid dir/);
  const off = createEpochCellPipeline({ enabled: false, kind: 'chat' });
  const frame = { tMs: 0, dir: 1, payload: new Uint8Array([1]) };
  assert.equal(off.send(frame)[0], frame);
  assert.equal(off.receive({ dir: 0, cell: frame.payload })[0], frame.payload);
});

test('reorder receiver: shuffled+duplicated cells round-trip exact, gate passes', async () => {
  const { runReorderExperiment, REORDER } = await import('../src/traffic-shaping-experiment.js');
  const r = runReorderExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r));
  assert.equal(r.duplicatesDropped, r.duplicatesSent);
  assert.ok(r.maxBuffered <= REORDER.maxBufferedCells);
});

test('reorder receiver: fail-closed window/conflict/corruption, cover passes, passthrough', async () => {
  const { createCellCodec, createReorderReceiver } = await import('../src/traffic-shaping-experiment.js');
  const enc = createCellCodec({ enabled: true, seed: 3 });
  const cells = [...enc.encode([new Uint8Array(20000).fill(7)]), ...enc.flush()];
  const rx = createReorderReceiver({ enabled: true, seed: 3, maxBufferedCells: 2 });
  assert.deepEqual(rx.receive(enc.encodeCover()), []);
  assert.throws(() => rx.receive(cells[3]), /beyond reorder window/);
  const bad = Uint8Array.from(cells[1]); bad[50] ^= 1;
  assert.throws(() => rx.receive(bad), /CRC mismatch/);
  assert.equal(rx.stats().bufferedCells, 0); // rejects left no state
  assert.deepEqual(rx.receive(cells[1]), []); // buffered ahead of seq 0
  assert.deepEqual(rx.receive(cells[1]), []); // exact duplicate dropped
  assert.equal(rx.stats().duplicatesDropped, 1);
  assert.deepEqual(rx.receive(cells[0]), []); // drains 0 then 1, frame incomplete
  const out = cells.slice(2).flatMap(c => rx.receive(c));
  assert.equal(out.length, 1);
  assert.equal(out[0].length, 20000);
  assert.deepEqual(rx.receive(cells[0]), []); // delivered duplicate dropped
  assert.equal(rx.stats().duplicatesDropped, 2);
  assert.throws(() => createReorderReceiver({ enabled: true, maxBufferedCells: 0 }), /invalid window/);
  const off = createReorderReceiver({ enabled: false });
  const probe = new Uint8Array([1, 2]);
  assert.equal(off.receive(probe)[0], probe);
});

test('retransmit: nack recovers dropped cells exact, gate passes', async () => {
  const { runRetransmitExperiment } = await import('../src/traffic-shaping-experiment.js');
  const r = runRetransmitExperiment();
  assert.equal(r.gate.pass, true, JSON.stringify(r));
  assert.equal(r.dropped, 4);
  assert.equal(r.retransmitted, 8); // one recovery + one idempotent repeat
});

test('retransmit: fail-closed evicted/malformed/conflict, nack empty without gap', async () => {
  const { createCellCodec, createReorderReceiver, createRetransmitSender } =
    await import('../src/traffic-shaping-experiment.js');
  const enc = createCellCodec({ enabled: true, seed: 5 });
  const cells = [...enc.encode([new Uint8Array(20000).fill(9)]), ...enc.flush()];
  const rx = createReorderReceiver({ enabled: true, seed: 5 });
  assert.deepEqual(rx.nack(), { fromSeq: 0, missing: [] }); // no gap yet
  rx.receive(cells[1]);
  assert.deepEqual(rx.nack(), { fromSeq: 0, missing: [0] });
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 2 });
  cells.forEach(c => tx.record(c));
  assert.throws(() => tx.handleNack({ missing: [0] }), /not retained/); // evicted
  assert.throws(() => tx.handleNack(null), /malformed nack/);
  assert.throws(() => tx.handleNack({ missing: [-1] }), /malformed nack/);
  assert.deepEqual(tx.handleNack({ missing: [] }), []);
  assert.equal(tx.stats().nacksHandled, 0); // rejects/empty left no state
  assert.throws(() => tx.record(enc.encodeCover()), /only data cells/);
  assert.throws(() => createRetransmitSender({ enabled: true, maxRetainedCells: 0 }),
    /invalid retention cap/);
  const off = createRetransmitSender({ enabled: false });
  const probe = new Uint8Array([1, 2]);
  assert.equal(off.record(probe), probe);
  assert.throws(() => off.handleNack({ missing: [0] }), /disabled/);
});

test('retransmit: epoch-end nackThrough recovers tail loss nack() cannot see', async () => {
  const { createCellCodec, createReorderReceiver, createRetransmitSender, RETRANSMIT } =
    await import('../src/traffic-shaping-experiment.js');
  const frames = [new Uint8Array(300000).map((_, i) => i % 251)];
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode(frames), ...enc.flush()];
  assert.ok(cells.length > RETRANSMIT.maxNackCells + 8, `cells ${cells.length}`);
  const seqOf = c => new DataView(c.buffer, c.byteOffset, c.byteLength).getUint32(4);
  const endSeq = seqOf(cells[cells.length - 1]);
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 256 });
  cells.forEach(c => tx.record(c));
  // Tail loss: last 70 cells never arrive; nothing buffered past the
  // gap, so plain nack() is blind (the #218 residual).
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const out = [];
  cells.slice(0, -70).forEach(c => out.push(...rx.receive(c)));
  assert.deepEqual(rx.nack().missing, []);
  // Round 1 capped at maxNackCells, explicitly incomplete; round 2 ends it.
  const n1 = rx.nackThrough(endSeq);
  assert.equal(n1.missing.length, RETRANSMIT.maxNackCells);
  assert.equal(n1.complete, false);
  assert.equal(n1.throughSeq, endSeq);
  tx.handleNack(n1).forEach(c => out.push(...rx.receive(c)));
  const n2 = rx.nackThrough(endSeq);
  assert.equal(n2.missing.length, 6);
  assert.equal(n2.complete, true);
  tx.handleNack(n2).forEach(c => out.push(...rx.receive(c)));
  assert.equal(out.length, 1);
  assert.deepEqual(out[0], frames[0]); // byte-exact, in order
  // Duplicate epoch-end after completion is idempotent.
  assert.deepEqual(rx.nackThrough(endSeq).missing, []);
  assert.equal(rx.nackThrough(endSeq).complete, true);
  // Malformed epoch end fails closed, state unchanged.
  const before = rx.stats();
  for (const badEnd of [-1, 1.5, 0x100000000, 'x', null]) {
    assert.throws(() => rx.nackThrough(badEnd), /epoch end/);
  }
  assert.deepEqual(rx.stats(), before);
  const off = createReorderReceiver({ enabled: false });
  assert.deepEqual(off.nackThrough(3).missing, []);
});

test('tail-loss fuzz: deterministic recovery, no partial/duplicate emission', async () => {
  const { runTailLossFuzzExperiment } = await import('../src/traffic-shaping-experiment.js');
  const a = runTailLossFuzzExperiment();
  assert.equal(a.gate.pass, true, JSON.stringify(a));
  assert.equal(a.recovered, a.trials);
  assert.ok(a.tailDropped >= a.trials && a.retransmitDropped > 0);
  assert.deepEqual(runTailLossFuzzExperiment(), a); // fixed seed: exact replay
});

test('nackThrough: complete when cap hits last missing seq, rest buffered', async () => {
  const { createCellCodec, createReorderReceiver } =
    await import('../src/traffic-shaping-experiment.js');
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode([new Uint8Array(305000).map((_, i) => i % 251)]),
    ...enc.flush()];
  assert.equal(cells.length, 75);
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  cells.slice(0, 10).forEach(c => rx.receive(c));
  rx.receive(cells[74]); // buffered past the 64-cell gap 10..73
  const nack = rx.nackThrough(74);
  assert.equal(nack.missing.length, 64);
  assert.equal(nack.complete, true); // was false: wasted a round-trip
});
