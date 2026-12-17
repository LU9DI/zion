#!/usr/bin/env node
// Local/emulated canary-72h x fingerprinting controlled-failure gate.
// No network, no hosts, no cost, no CA, deterministic seeds.
// See docs/canary-72h.md; exit 1 = gate fail (fail-closed).
import { runCanaryFaultExperiment } from '../src/canary-fault-gate.js';

const r = runCanaryFaultExperiment();
console.log(`canary fault gate: epochs ok ${r.metrics.epochsOk}/${r.metrics.epochs} (chat+control), frames exact ${r.metrics.framesDeliveredExact}/${r.metrics.framesSent}`);
console.log(`unshaped emissions ${r.metrics.unshapedEmissions}, partial/duplicate deliveries ${r.metrics.partialOrDuplicateDeliveries}, rejectable faults rejected ${r.metrics.rejectableFaultsRejected}/${r.metrics.rejectableFaultsInjected}`);
console.log(`data duplicates dropped ${r.metrics.duplicatesDropped}/${r.metrics.duplicatesSent}, max buffered ${r.metrics.maxBufferedCells}, wire invariant across classes ${r.metrics.wireInvariantAcrossClasses}`);
console.log(`gate: ${JSON.stringify(r.gate.checks)} pass=${r.gate.pass}`);
if (!r.gate.pass) process.exit(1);
