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
