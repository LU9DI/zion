#!/usr/bin/env node
// Synthetic dynamic-port rotation gate. No network, no real secrets,
// deterministic. See docs/dynamic-port.md.
import { runDynamicPortExperiment, DYNAMIC_PORT_GATE }
  from '../src/dynamic-port-experiment.js';

const r = runDynamicPortExperiment();
console.log(`epochs ${r.epochs}: distinct ports ${r.distinctPorts} ` +
  `(gate >=${DYNAMIC_PORT_GATE.minDistinctPorts}), ` +
  `max consecutive repeat ${r.maxConsecutiveRepeat}`);
console.log(`agreement same-secret ${r.agreementRate}, ` +
  `wrong-secret match rate ${r.wrongSecretMatchRate}`);
console.log(`blind scanner ${r.scannerProbesPerEpoch} probes/epoch: ` +
  `hit rate ${(r.scannerHitRate * 100).toFixed(2)}%/epoch ` +
  `(gate <=${DYNAMIC_PORT_GATE.maxScannerHitRate * 100}%), ` +
  `expected epochs to hit ${r.scannerExpectedEpochsToHit.toFixed(1)} ` +
  `vs 1 for a fixed port after discovery`);
console.log(`gate: ${JSON.stringify(r.gate)}`);
if (!r.gate.pass) process.exit(1);
