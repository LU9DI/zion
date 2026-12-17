#!/usr/bin/env node
// Synthetic, loopback-only fingerprinting experiment. No network, no
// secrets, deterministic seeds. See docs/traffic-fingerprinting.md.
import { runExperiment, GATE } from '../src/traffic-shaping-experiment.js';

const r = runExperiment();
const pct = x => `${(x * 100).toFixed(1)}%`;
console.log(`baseline accuracy (gate >${pct(GATE.baselineMinAccuracy)}): ${pct(r.baseline.testAccuracy)}`);
console.log(`shaped accuracy   (gate <=${pct(GATE.shapedMaxAccuracy)}): ${pct(r.shaped.testAccuracy)} per-class ${JSON.stringify(r.shaped.perClass)}`);
console.log(`shaped overhead   bulk ${pct(r.shaped.overhead.bulk)} (gate <=${pct(GATE.bulkMaxOverhead)}), chat ${pct(r.shaped.overhead.chat)}, control ${pct(r.shaped.overhead.control)}`);
for (const s of r.sweep) console.log(`sweep slots=${s.slots}: accuracy ${pct(s.testAccuracy)}, bulk overhead ${pct(s.bulkOverhead)}`);
console.log(`gate: ${JSON.stringify(r.gate)}`);
