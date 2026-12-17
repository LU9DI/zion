#!/usr/bin/env node
// Synthetic, loopback-only fingerprinting experiment. No network, no
// secrets, deterministic seeds. See docs/traffic-fingerprinting.md.
import { runExperiment, runScopedExperiment, runEpochExperiment, runWiringExperiment, runEpochWiringExperiment, runCellCodecExperiment, runEpochCellPipelineExperiment, runReorderExperiment, GATE } from '../src/traffic-shaping-experiment.js';

const r = runExperiment();
const pct = x => `${(x * 100).toFixed(1)}%`;
console.log(`baseline accuracy (gate >${pct(GATE.baselineMinAccuracy)}): ${pct(r.baseline.testAccuracy)}`);
console.log(`shaped accuracy   (gate <=${pct(GATE.shapedMaxAccuracy)}): ${pct(r.shaped.testAccuracy)} per-class ${JSON.stringify(r.shaped.perClass)}`);
console.log(`shaped overhead   bulk ${pct(r.shaped.overhead.bulk)} (gate <=${pct(GATE.bulkMaxOverhead)}), chat ${pct(r.shaped.overhead.chat)}, control ${pct(r.shaped.overhead.control)}`);
for (const s of r.sweep) console.log(`sweep slots=${s.slots}: accuracy ${pct(s.testAccuracy)}, bulk overhead ${pct(s.bulkOverhead)}`);
console.log(`gate: ${JSON.stringify(r.gate)}`);
const sc = runScopedExperiment();
console.log(`scoped accuracy   ${pct(sc.testAccuracy)} per-class ${JSON.stringify(sc.perClass)} (bulk identifiable by design)`);
console.log(`scoped overhead   bulk ${pct(sc.overhead.bulk)} (gate <=${pct(GATE.bulkMaxOverhead)}), chat ${pct(sc.overhead.chat)}, control ${pct(sc.overhead.control)}, small-class wire avg ${sc.wireBytesAvg.chat} B`);
for (const s of sc.sweep) console.log(`scoped sweep slots=${s.smallSlots}: accuracy ${pct(s.testAccuracy)}, chat recall ${pct(s.chatRecall)}, control recall ${pct(s.controlRecall)}, small wire avg ${s.smallWireBytesAvg} B`);
console.log(`scoped gate: ${JSON.stringify(sc.gate)}`);
const ep = runEpochExperiment();
console.log(`epoch cover 10min session: wire avg ${ep.wireBytesAvg} B vs always-on ${ep.alwaysOnWireBytes} B (reduction ${pct(ep.wireReduction)}), chat recall ${pct(ep.perClass.chat)}, control recall ${pct(ep.perClass.control)}, latency p50 ${Math.round(ep.latencyP50Ms)}ms p95 ${Math.round(ep.latencyP95Ms)}ms max ${Math.round(ep.latencyMaxMs)}ms`);
for (const s of ep.sweep) console.log(`epoch sweep cycle=${s.cycleMs}ms burst=${s.burstSlots} duty=${pct(s.duty)}: wire ${s.wireBytesAvg} B, chat ${pct(s.perClass.chat)}, control ${pct(s.perClass.control)}, p95 ${Math.round(s.latencyP95Ms)}ms`);
console.log(`epoch gate: ${JSON.stringify(ep.gate)}`);
const wi = runWiringExperiment();
console.log(`wiring adapter: passthrough chat/control/bulk ${wi.chat.passthroughRate}/${wi.control.passthroughRate}/${wi.bulk.passthroughRate}, small wire avg ${wi.chat.wireBytesAvg} B, bulk overhead ${pct(wi.bulk.overhead)} (gate <=${pct(GATE.bulkMaxOverhead)})`);
console.log(`wiring gate: ${JSON.stringify(wi.gate)}`);

const ew = runEpochWiringExperiment();
console.log(`epoch wiring adapter: wire avg ${ew.chat.wireBytesAvg} B (reduction ${pct(ew.wireReduction)}), passthrough ${ew.chat.passthroughRate}/${ew.control.passthroughRate}, delivered ${ew.chat.deliveredRate}/${ew.control.deliveredRate}, latency p95 chat ${Math.round(ew.chat.latencyP95Ms)}ms control ${Math.round(ew.control.latencyP95Ms)}ms`);
console.log(`epoch wiring gate: ${JSON.stringify(ew.gate)}`);

const cc = runCellCodecExperiment();
console.log(`cell codec: round-trip ${cc.roundTrip}/${cc.sizes.length} sizes, bulk overhead ${pct(cc.bulkOverhead)} (gate <=1% at >=1MiB), 64KiB overhead ${pct(cc.overheadBySize[65536])} (reported), flips rejected ${cc.rejected}/${cc.flips}`);
console.log(`cell codec gate: ${JSON.stringify(cc.gate)}`);

const pp = runEpochCellPipelineExperiment();
console.log(`epoch+codec pipeline: wire avg ${pp.chat.wireBytesAvg} B (reduction ${pct(pp.wireReduction)}), round-trip chat/control ${pp.chat.roundTripRate}/${pp.control.roundTripRate}, cover ratio chat ${pct(pp.chat.coverRatio)} control ${pct(pp.control.coverRatio)}, latency p95 chat ${Math.round(pp.chat.latencyP95Ms)}ms control ${Math.round(pp.control.latencyP95Ms)}ms`);
console.log(`epoch+codec pipeline gate: ${JSON.stringify(pp.gate)}`);

const ro = runReorderExperiment();
console.log(`reorder receiver: cells ${ro.cells}, duplicates dropped ${ro.duplicatesDropped}/${ro.duplicatesSent}, max buffered ${ro.maxBuffered}, gate ${JSON.stringify(ro.gate)}`);
