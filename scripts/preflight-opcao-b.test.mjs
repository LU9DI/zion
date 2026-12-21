import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validatePlan } from './preflight-opcao-b.mjs';

const ok = () => ({
  approvedBy: 'Lucas', budgetCapUsd: 0, cardOnFile: false,
  exposureWorstCasePct: 0.52, exposurePremisesMeasured: true, collectionDays: 14,
  nodes: [
    { name: 'n1', provider: 'pc-tailscale', domain: 'casa-isp' },
    { name: 'n2', provider: 'android-4g5g', domain: 'operadora-movel' },
    { name: 'n3', provider: 'railway-free', domain: 'railway' },
    { name: 'n4', provider: 'aws-ec2-freeplan', domain: 'aws' },
    { name: 'n5', provider: 'railway-free', domain: 'railway' },
  ],
  observers: [
    { name: 'o1', provider: 'cloudflare-workers', domain: 'cloudflare' },
    { name: 'o2', provider: 'android-4g5g', domain: 'operadora-movel-2' },
  ],
});

test('plano válido passa', () => assert.deepEqual(validatePlan(ok()), []));
test('exposição cenário A 1,83% reprova', () => {
  const p = ok(); p.exposureWorstCasePct = 1.83;
  assert.ok(validatePlan(p).some((e) => e.includes('exposição')));
});
test('premissas só simuladas reprova', () => {
  const p = ok(); p.exposurePremisesMeasured = false;
  assert.ok(validatePlan(p).length > 0);
});
test('hub Render suspenso reprova', () => {
  const p = ok(); p.nodes[2] = { name: 'zion-canary-hub', provider: 'railway-free', domain: 'render' };
  assert.ok(validatePlan(p).some((e) => e.includes('Render')));
});
test('<4 domínios reprova', () => {
  const p = ok(); p.nodes.forEach((n) => (n.domain = 'mesmo'));
  assert.ok(validatePlan(p).some((e) => e.includes('domínios')));
});
test('Workers como nó reprova; cartão reprova; sem GO reprova', () => {
  const p = ok(); p.nodes[0].provider = 'cloudflare-workers'; p.cardOnFile = true; p.approvedBy = 'agente';
  assert.ok(validatePlan(p).length >= 3);
});
