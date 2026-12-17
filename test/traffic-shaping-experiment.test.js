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
