#!/usr/bin/env node
// Alpha stress/prep measurements (docs/alpha-operator-pack.md):
// Sybil/eclipse shapes against the real PeerBook, rho correlation,
// NAT fallback decisions, and the 3-host operator-pack preflight on a
// synthetic pack. No socket is opened and nothing is deployed; the
// live churn/kill-switch/availability numbers come from
// `npm run testnet3`. Exit 1 when any gate fails.
import { decideDeliveryPath, simulateSybilEclipse,
  validateAlphaOperatorPack } from '../src/alpha-stress.js';
import { simulateProviderCorrelation } from '../src/testnet3-harness.js';

const sybilEclipse = simulateSybilEclipse();
const providerCorrelation = simulateProviderCorrelation();
const fallbackDecisions = [
  { natClassification: 'inbound-verified', directReachable: true,
    relayAvailable: true },
  { natClassification: 'outbound-only-relay-required',
    directReachable: false, relayAvailable: true },
  { natClassification:
      'endpoint-dependent-mapping-relay-required',
    directReachable: false, relayAvailable: true },
  { natClassification: 'probe-failed', directReachable: false,
    relayAvailable: false },
].map(input => ({ ...input, ...decideDeliveryPath(input) }));
// Synthetic pack: proves the validator accepts a diverse 3-host shape
// and rejects a same-provider template; these are not real hosts and
// authorizing a deployment is an operator (Lucas) decision.
const pack = validateAlphaOperatorPack({
  operatorNodeId: 'a'.repeat(64),
  hosts: [
    { name: 'alpha-a', provider: 'provider-1', region: 'region-1',
      host: '45.33.10.11', port: 47471, role: 'bootstrap' },
    { name: 'alpha-b', provider: 'provider-2', region: 'region-2',
      host: '91.198.5.11', port: 47472, role: 'bootstrap+relay' },
    { name: 'alpha-c', provider: 'provider-3', region: 'region-3',
      host: '185.60.216.11', port: 47473, role: 'bootstrap' },
  ],
  trustSequencePlan: { initial: 1, killSwitch: 2 },
  metricsGate: { minAvailability: 0.99, maxReconnectMs: 60_000,
    requireAuthRefusal: true },
  killSwitch: 'trust-manifest-operator-only',
  deliveryPolicy: 'relay-first',
});
const relayFirstDecisions = [
  { natClassification: 'inbound-verified', directReachable: true,
    relayAvailable: true, policy: 'relay-first' },
  { natClassification: 'inbound-verified', directReachable: true,
    relayAvailable: true, policy: 'relay-first',
    authenticatedViaRelay: true, directPromotionApproved: true },
  { natClassification: 'inbound-verified', directReachable: true,
    relayAvailable: false, policy: 'relay-first' },
].map(input => ({ ...input, ...decideDeliveryPath(input) }));
const gates = {
  sybilAllowlistZero: sybilEclipse[3].acceptedSybil === 0 &&
    sybilEclipse[3].honestRetained === 2,
  sybilCapsMeasured: sybilEclipse[0].acceptedSybil === 4 &&
    sybilEclipse[1].acceptedSybil === 32 &&
    sybilEclipse[2].acceptedSybil === 200,
  rhoStress: providerCorrelation[3].pAllProvidersDown >
    10 * providerCorrelation[0].pAllProvidersDown,
  fallbackNoHolePunch: fallbackDecisions.every(
    d => d.holePunchAttempted === false) &&
    fallbackDecisions[1].path === 'relay-fallback' &&
    fallbackDecisions[3].path === 'fail-closed',
  relayFirstAlpha: relayFirstDecisions[0].path === 'relay' &&
    relayFirstDecisions[1].path === 'direct' &&
    relayFirstDecisions[1].stage === 'promoted' &&
    relayFirstDecisions[2].path === 'fail-closed' &&
    relayFirstDecisions.every(d => d.holePunchAttempted === false),
  operatorPackValid: pack.ok,
};
const report = { milestone: 'alpha-stress-local', sybilEclipse,
  providerCorrelation, fallbackDecisions, relayFirstDecisions,
  operatorPack: pack, gates,
  ok: Object.values(gates).every(Boolean) };
console.log(JSON.stringify(report, null, 2));
process.exit(report.ok ? 0 : 1);
