// Zion opção B — preflight dry-run, fail-closed. Não conecta, não deploya,
// não cria conta. Valida um plano JSON contra as travas de 2026-12-21:
// 5–8 nós, >=4 domínios de falha reais, 2 observadores independentes,
// exposição pior caso <1% com premissas medidas, custo 0, sem hubs Render.
import { readFileSync } from 'node:fs';

const FORBIDDEN = [/render/i, /zion-canary-hub/i, /aegis-wan-hub/i];
const NODE_PROVIDERS = new Set(['pc-tailscale', 'android-4g5g', 'railway-free', 'aws-ec2-freeplan']);
const OBSERVER_PROVIDERS = new Set(['cloudflare-workers', 'pc-tailscale', 'android-4g5g', 'railway-free', 'aws-ec2-freeplan']);

export function validatePlan(plan) {
  const errors = [];
  const fail = (m) => errors.push(m);
  if (!plan || typeof plan !== 'object') return ['plano ausente/inválido'];
  if (plan.approvedBy !== 'Lucas') fail('approvedBy deve ser "Lucas" (GO explícito)');
  if (plan.budgetCapUsd !== 0) fail('budgetCapUsd deve ser 0');
  if (plan.cardOnFile !== false) fail('cardOnFile deve ser false (sem cartão)');
  const exp = plan.exposureWorstCasePct;
  if (typeof exp !== 'number' || !(exp < 1)) fail(`exposição pior caso deve ser número <1% (recebido: ${exp})`);
  if (plan.exposurePremisesMeasured !== true) fail('premissas de exposição devem estar medidas, não simuladas');
  if (!(plan.collectionDays >= 14)) fail('coleta deve ser >=14 dias');

  const nodes = Array.isArray(plan.nodes) ? plan.nodes : [];
  if (nodes.length < 5 || nodes.length > 8) fail(`nós: ${nodes.length} (exigido 5–8)`);
  const domains = new Set();
  for (const n of nodes) {
    if (!NODE_PROVIDERS.has(n.provider)) fail(`nó ${n.name}: provedor não permitido na opção B: ${n.provider}`);
    if (FORBIDDEN.some((r) => r.test(`${n.provider} ${n.name} ${n.domain}`))) fail(`nó ${n.name}: hub Render suspenso é proibido`);
    if (!n.domain) fail(`nó ${n.name}: domínio de falha ausente`);
    else domains.add(n.domain);
    if (n.provider === 'cloudflare-workers') fail(`nó ${n.name}: Workers é só observador`);
  }
  if (domains.size < 4) fail(`domínios de falha distintos: ${domains.size} (exigido >=4)`);

  const obs = Array.isArray(plan.observers) ? plan.observers : [];
  if (obs.length !== 2) fail(`observadores: ${obs.length} (exigido exatamente 2)`);
  const obsDomains = new Set(obs.map((o) => o.domain));
  if (obs.length === 2 && obsDomains.size !== 2) fail('observadores devem ser independentes (domínios distintos)');
  for (const o of obs) {
    if (!OBSERVER_PROVIDERS.has(o.provider)) fail(`observador ${o.name}: provedor não permitido: ${o.provider}`);
    if (FORBIDDEN.some((r) => r.test(`${o.provider} ${o.name} ${o.domain}`))) fail(`observador ${o.name}: hub Render suspenso é proibido`);
  }
  return errors;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const file = process.argv[2];
  if (!file) { console.error('uso: node preflight-opcao-b.mjs <plano.json>  (dry-run, nada é executado)'); process.exit(2); }
  const plan = JSON.parse(readFileSync(file, 'utf8'));
  const errors = validatePlan(plan);
  if (errors.length) { console.error('PREFLIGHT REPROVADO (fail-closed):'); errors.forEach((e) => console.error(' -', e)); process.exit(1); }
  console.log('PREFLIGHT OK (dry-run apenas; canary continua travado sem GO + exposição medida <1%)');
}
