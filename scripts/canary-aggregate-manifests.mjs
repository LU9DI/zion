#!/usr/bin/env node
// Aggregate cloud canary window manifests (evidence-manifest-*.json from
// the canary-cloud-window artifacts) into one honest verdict: accumulated
// union hours vs longest continuous, gaps, corrupted bytes, fragment and
// drill recovery, traffic, R$0 cost, 2-ASN ceiling.
//
// Usage: node scripts/canary-aggregate-manifests.mjs <manifest.json> [...]
// Exit: 0 = pass-with-restrictions or in-progress-below-72h (all gates
// green), 1 = gate failure, 2 = unreadable/invalid manifest (fail-closed).
import fs from 'node:fs';
import { aggregateCanaryManifests } from '../src/canary-manifest-aggregator.js';

const files = process.argv.slice(2).filter((a) => !a.startsWith('--'));
if (files.length === 0) {
  console.error('usage: canary-aggregate-manifests.mjs <manifest.json> [...]');
  process.exit(2);
}
const manifests = [];
for (const file of files) {
  try {
    manifests.push(JSON.parse(fs.readFileSync(file, 'utf8')));
  } catch (err) {
    console.log(JSON.stringify({
      schema: 'canary_window_aggregate/v1', valid: false, pass: false,
      verdict: 'fail', invalid: [{ file, errors: [`unreadable: ${err.message}`] }],
    }, null, 2));
    process.exit(2);
  }
}
const aggregate = aggregateCanaryManifests(manifests);
console.log(JSON.stringify(aggregate, null, 2));
if (!aggregate.valid) process.exit(2);
process.exit(aggregate.verdict === 'fail' ? 1 : 0);
