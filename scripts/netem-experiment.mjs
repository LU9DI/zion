#!/usr/bin/env node
// Prints the deterministic netem evidence manifest as JSON and
// exits non-zero when the pre-registered gate fails.
// Usage: node scripts/netem-experiment.mjs [--seed <int>]
import { runNetemExperiment } from '../src/netem-impairment.js';

const args = process.argv.slice(2);
let seed = 20261217;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--seed' && Number.isInteger(Number(args[i + 1]))) {
    seed = Number(args[++i]);
  } else {
    console.error(`unknown argument: ${args[i]}`);
    process.exit(2);
  }
}
const manifest = runNetemExperiment({ seed });
console.log(JSON.stringify(manifest, null, 2));
process.exit(manifest.gate.pass ? 0 : 1);
