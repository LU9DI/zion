// 4th-domain soak packet: preflight/evidence judging only. No host,
// account, deploy or soak is started by these tests; synthetic config.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateSoakPreflight, judgeSoakEvidence }
  from '../src/soak-72h-packet.js';

const good = () => ({
  commitSha: 'a'.repeat(40),
  genesisPinSha256: 'b'.repeat(64),
  caFingerprintSha256: 'c'.repeat(64),
  domains: [
    { id: 'railway-smoke', provider: 'railway', region: 'us-east',
      hostKind: 'container', asn: 64501, scaleToZero: false },
    { id: 'pc-residential', provider: 'residential-isp', region: 'br',
      hostKind: 'pc', asn: 64502, scaleToZero: false },
    { id: 'phone-4g', provider: 'mobile-carrier', region: 'br',
      hostKind: 'phone', asn: 64503, scaleToZero: false },
    { id: 'fourth', provider: 'chosen-by-lucas', region: 'eu',
      hostKind: 'vm', asn: 64504, scaleToZero: false },
  ],
  cost: { actualUsd: 0, cardUsed: false },
  netemEvidence: { verdict: 'pass-with-restrictions',
    corruptedBytes: 0, fragmentRecoveryShare: 1 },
  exposureMeasuredPct: 0.5,
  operatorGo: true,
  operatorGoRecordedAt: '2026-12-22T20:00:00-03:00',
});

test('soak preflight: complete zero-cost packet is ready (not launched)', () => {
  assert.deepEqual(validateSoakPreflight(good()),
    { ready: true, errors: [] });
});

test('soak preflight: scale-to-zero, cost, ASN, GO and pins fail closed', () => {
  for (const mutate of [
    (c) => { c.domains[3].scaleToZero = true; },
    (c) => { delete c.domains[3].scaleToZero; },
    (c) => { c.domains.pop(); },
    (c) => { c.domains[3].asn = c.domains[0].asn; },
    (c) => { c.domains[3].provider = c.domains[0].provider; },
    (c) => { c.cost.cardUsed = true; },
    (c) => { c.cost.actualUsd = 1; },
    (c) => { c.netemEvidence.corruptedBytes = 1; },
    (c) => { c.netemEvidence.fragmentRecoveryShare = 0.99; },
    (c) => { c.exposureMeasuredPct = 1; },
    (c) => { delete c.exposureMeasuredPct; },
    (c) => { c.operatorGo = false; },
    (c) => { c.genesisPinSha256 = 'genesis-material'; },
    (c) => { c.commitSha = 'main'; },
  ]) {
    const config = good(); mutate(config);
    const result = validateSoakPreflight(config);
    assert.equal(result.ready, false, JSON.stringify(config));
    assert.ok(result.errors.length >= 1);
  }
  assert.equal(validateSoakPreflight(null).ready, false);
});

const goodEvidence = () => ({
  continuousHours: 72, corruptedBytes: 0,
  fragmentsRecovered: 1000, fragmentsTotal: 1000,
  unauthenticatedAdmitted: 0, actualCostUsd: 0, cardUsed: false,
  domains: Array.from({ length: 4 },
    () => ({ scaleToZeroOffAttested: true })),
  checkpointTimestampsMs: Array.from({ length: 72 },
    (_, i) => i * 3_600_000),
});

test('soak evidence: full continuous run passes only with restrictions', () => {
  const result = judgeSoakEvidence(goodEvidence());
  assert.equal(result.verdict, 'pass-with-restrictions');
});

test('soak evidence: accumulated, corrupt, gap or sleeping host blocks', () => {
  for (const mutate of [
    (e) => { e.continuousHours = 71.9; e.accumulatedHours = 200; },
    (e) => { e.corruptedBytes = 1; },
    (e) => { e.fragmentsRecovered = 999; },
    (e) => { e.unauthenticatedAdmitted = 1; },
    (e) => { e.domains[3].scaleToZeroOffAttested = false; },
    (e) => { e.checkpointTimestampsMs =
      e.checkpointTimestampsMs.slice(0, 71); },
    (e) => { e.checkpointTimestampsMs[40] += 2 * 3_600_000; },
    (e) => { e.cardUsed = true; },
  ]) {
    const evidence = goodEvidence(); mutate(evidence);
    assert.equal(judgeSoakEvidence(evidence).verdict, 'blocked');
  }
});

test('soak-preflight script: dry-run verdict, launches nothing', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zion-soak-'));
  try {
    const file = path.join(dir, 'config.json');
    fs.writeFileSync(file, JSON.stringify(good()));
    const out = execFileSync(process.execPath,
      ['scripts/soak-preflight.mjs', file], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.equal(parsed.ready, true);
    assert.equal(parsed.launched, false);
    assert.equal(parsed.canaryHoursCredited, 0);
    fs.writeFileSync(file, JSON.stringify({}));
    assert.throws(() => execFileSync(process.execPath,
      ['scripts/soak-preflight.mjs', file], { encoding: 'utf8' }));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
