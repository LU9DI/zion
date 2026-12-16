// NAT observed-endpoint probe (docs/PEER_DISCOVERY.md, "NAT probe").
// A node asks an identity-verified bootstrap what source endpoint it
// observes, and optionally for a dial-back to observed-host:listenPort
// proving inbound reachability at that moment. This is classification
// only: no hole punching, no auto-announce, and an observed endpoint is
// never treated as publicly reachable without a verified dial-back.
import { classifyHost } from './peer-discovery.js';

const HEX32 = /^[a-f0-9]{32}$/;
const exact = (o, keys) => !!o && typeof o === 'object' && !Array.isArray(o) &&
  Reflect.ownKeys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));
const port = v => Number.isSafeInteger(v) && v >= 1 && v <= 65535;
// Dial-back targets a requester-chosen port on its own observed host;
// privileged ports are refused so a bootstrap cannot be aimed at
// well-known services on that host.
export const MIN_DIALBACK_PORT = 1024;
export const DIALBACK_STATES = ['not-requested', 'verified', 'failed',
  'refused-private-observed', 'refused-privileged-port', 'rate-limited',
  'disabled'];

export function validateNatProbeRequest(payload) {
  if (!exact(payload, ['type', 'requestId', 'listenPort', 'wantDialback']) ||
      payload.type !== 'NAT_PROBE_REQUEST' || !HEX32.test(payload.requestId ?? '') ||
      !(payload.listenPort === null || port(payload.listenPort)) ||
      typeof payload.wantDialback !== 'boolean' ||
      (payload.wantDialback && payload.listenPort === null)) {
    return { ok: false, reason: 'invalid-nat-probe-request' };
  }
  return { ok: true };
}

export function validateNatProbeResponse(payload) {
  if (!exact(payload, ['type', 'requestId', 'observedHost', 'observedPort',
        'dialback', 'reason']) ||
      payload.type !== 'NAT_PROBE_RESPONSE' ||
      !HEX32.test(payload.requestId ?? '') ||
      !classifyHost(payload.observedHost) || !port(payload.observedPort) ||
      !DIALBACK_STATES.includes(payload.dialback) ||
      !(payload.reason === null ||
        (typeof payload.reason === 'string' && /^[a-z0-9-]{1,64}$/.test(payload.reason)))) {
    return { ok: false, reason: 'invalid-nat-probe-response' };
  }
  return { ok: true };
}

/** Normalize a socket remote address for classification/reporting. */
export function normalizeObservedHost(host) {
  if (typeof host !== 'string') return null;
  const bare = host.startsWith('::ffff:') ? host.slice(7) : host;
  return classifyHost(bare) ? bare : null;
}

/**
 * Aggregate observations [{bootstrapNodeId, observedHost, observedPort,
 * dialback, listenPort}] into one honest classification. A verified
 * dial-back is the only path to a candidate endpoint; differing
 * observed host/port across bootstraps is reported as an
 * endpoint-dependent mapping hint (symmetric-NAT-like), not a proof.
 */
export function classifyNatProbe(observations) {
  const obs = Array.isArray(observations) ? observations : [];
  if (!obs.length) {
    return Object.freeze({ classification: 'probe-failed',
      candidateEndpoint: null, mappingConsistent: null, privateObserved: null });
  }
  const hosts = new Set(obs.map(o => o.observedHost));
  const ports = new Set(obs.map(o => o.observedPort));
  const mappingConsistent = obs.length < 2 ? null
    : hosts.size === 1 && ports.size === 1;
  const privateObserved = obs.every(o => classifyHost(o.observedHost)?.private);
  const verified = obs.find(o => o.dialback === 'verified');
  if (verified) {
    return Object.freeze({ classification: 'inbound-verified',
      candidateEndpoint: Object.freeze({ host: verified.observedHost,
        port: verified.listenPort }),
      mappingConsistent, privateObserved });
  }
  const attempted = obs.some(o => o.dialback === 'failed');
  const classification = attempted ? 'outbound-only-relay-required'
    : privateObserved ? 'private-observed'
    : mappingConsistent === false
      ? 'endpoint-dependent-mapping-relay-required' : 'observed-untested';
  return Object.freeze({ classification, candidateEndpoint: null,
    mappingConsistent, privateObserved });
}
