#!/usr/bin/env node
// Soak preflight: validates a proposed 4-domain 72h soak config and
// prints the verdict. Dry-run by construction: no network, no host,
// no account, no deploy, no soak start. Launching is Lucas's gate
// (provider choice + scale-to-zero OFF + explicit GO); see
// docs/soak-72h-quarto-dominio.md. Exit 0 = packet ready for that
// decision, 1 = blocked (errors listed), 2 = usage.
import fs from 'node:fs';
import { validateSoakPreflight } from '../src/soak-72h-packet.js';

const path = process.argv[2];
if (!path || path === '--help') {
  console.error('usage: node scripts/soak-preflight.mjs <config.json>');
  process.exit(path === '--help' ? 0 : 2);
}
let config;
try {
  config = JSON.parse(fs.readFileSync(path, 'utf8'));
} catch (error) {
  console.error(`cannot read config: ${error.message}`);
  process.exit(2);
}
const { ready, errors } = validateSoakPreflight(config);
console.log(JSON.stringify({
  ready, errors, launched: false, canaryHoursCredited: 0,
  note: 'preflight only; soak launch is an explicit Lucas GO',
}, null, 2));
process.exit(ready ? 0 : 1);
