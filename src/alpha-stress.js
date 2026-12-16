// Alpha stress/prep measurements (docs/alpha-operator-pack.md).
//
// What this closes toward a closed 3-host alpha, without deploying:
// Sybil/eclipse pressure against the real PeerBook caps (and the honest
// limit of caps alone), the direct-vs-relay fallback decision for NAT
// classifications, availability/reconnection/authentication metric
// aggregation, and a fail-closed preflight validator for the 3-host
// operator pack. It defines no CA, host, provider, or operator, opens
// no socket, and attempts no hole punching (none is implemented: a
// NAT classification that is not inbound-verified goes to relay or
// fails closed, never to an invented punch).
import { createNodeIdentity } from './peer-security.js';
import { PeerBook, classifyHost, createPeerAnnouncement }
  from './peer-discovery.js';

const ID = /^[a-f0-9]{64}$/;
const round = v => Math.round(v * 1e6) / 1e6;

/**
 * Delivery-path decision for one peer.
 *
 * Default policy `direct-first` (unchanged): direct is chosen only on
 * a verified reachable endpoint; every NAT classification short of
 * inbound-verified uses relay, and with no relay the decision is
 * fail-closed.
 *
 * Alpha policy `relay-first`: relay is the initial path for every
 * peer, even an inbound-verified one -- first contact never exposes
 * or depends on a direct endpoint, and no NAT/hole-punch attempt is
 * made to get one. Promotion to direct is a later, explicit step and
 * requires ALL of: an authenticated session already established via
 * relay, operator approval of direct promotion, a verified reachable
 * endpoint, and an inbound-verified (or unclassified public)
 * endpoint. Missing any one keeps traffic on relay; with no relay
 * and no promotion the decision fails closed instead of silently
 * downgrading to direct. Hole punching is never attempted in either
 * policy: it is not implemented, and pretending otherwise would
 * misroute traffic.
 */
export function decideDeliveryPath({ natClassification = null,
  directReachable = false, relayAvailable = false,
  policy = 'direct-first', authenticatedViaRelay = false,
  directPromotionApproved = false } = {}) {
  if (typeof directReachable !== 'boolean' ||
      typeof relayAvailable !== 'boolean' ||
      typeof authenticatedViaRelay !== 'boolean' ||
      typeof directPromotionApproved !== 'boolean') {
    throw new TypeError('path inputs must be boolean');
  }
  if (!['direct-first', 'relay-first'].includes(policy)) {
    throw new TypeError(`unknown delivery policy: ${policy}`);
  }
  const known = [null, 'inbound-verified', 'outbound-only-relay-required',
    'endpoint-dependent-mapping-relay-required', 'private-observed',
    'observed-untested', 'probe-failed'];
  if (!known.includes(natClassification)) {
    throw new TypeError(`unknown natClassification: ${natClassification}`);
  }
  const decide = (path, reason, stage = 'initial') => Object.freeze(
    { path, reason, policy, stage, holePunchAttempted: false });
  if (policy === 'relay-first') {
    const promotable = authenticatedViaRelay &&
      directPromotionApproved && directReachable &&
      (natClassification === null ||
        natClassification === 'inbound-verified');
    if (promotable) {
      return decide('direct',
        'relay-first-promoted-after-authenticated-relay-session',
        'promoted');
    }
    if (relayAvailable) {
      return decide('relay', 'relay-first-initial-path');
    }
    return decide('fail-closed',
      'relay-first-no-relay-no-silent-direct');
  }
  if (directReachable &&
      (natClassification === null ||
        natClassification === 'inbound-verified')) {
    return decide('direct', 'verified-reachable-endpoint');
  }
  if (relayAvailable) {
    return decide(directReachable ? 'relay' : 'relay-fallback',
      natClassification ?? 'direct-unreachable');
  }
  return decide('fail-closed',
    natClassification ?? 'direct-unreachable-no-relay');
}

/**
 * Sybil/eclipse pressure on the real PeerBook: 2 honest bootstrap
 * seeds (cap-exempt, operator-chosen) are booked first, then `flood`
 * freshly-minted Sybil identities announce via peer exchange under
 * four attacker shapes. The fourth is the alpha configuration: the
 * book's authorizePeer is the trust-manifest allowlist, so a Sybil
 * identity is refused before slot/cap accounting however diverse its
 * addresses are. Caps alone (third shape) do not stop a distributed
 * Sybil; that number is reported, not hidden.
 */
export function simulateSybilEclipse({ flood = 200 } = {}) {
  if (!Number.isSafeInteger(flood) || flood < 1 || flood > 1000) {
    throw new RangeError('flood must be an integer in 1..1000');
  }
  const honestHosts = ['45.33.10.11', '91.198.5.11'];
  const shapes = [
    ['same-subnet-same-introducer',
      i => `45.33.99.${1 + (i % 250)}`, () => 'fixed', false],
    ['distinct-subnet-same-introducer',
      i => `185.${i}.10.11`, () => 'fixed', false],
    ['distinct-subnet-distinct-introducer-caps-only',
      i => `185.${i}.10.11`, () => 'fresh', false],
    ['distinct-subnet-distinct-introducer-allowlist',
      i => `185.${i}.10.11`, () => 'fresh', true],
  ];
  return shapes.map(([shape, hostFor, introducerFor, allowlist]) => {
    const honest = honestHosts.map(() => createNodeIdentity());
    const trusted = new Set(honest.map(h => h.nodeId));
    const book = new PeerBook(allowlist
      ? { authorizePeer: id => trusted.has(id) } : {});
    honest.forEach((identity, i) => book.add(
      createPeerAnnouncement({ identity, host: honestHosts[i],
        port: 47471 + i }), { source: 'bootstrap' }));
    const fixedIntroducer = createNodeIdentity().nodeId;
    let acceptedSybil = 0;
    for (let i = 0; i < flood; i++) {
      const identity = createNodeIdentity();
      const r = book.add(createPeerAnnouncement(
        { identity, host: hostFor(i), port: 47471 }),
        { introducedBy: introducerFor() === 'fixed'
            ? fixedIntroducer : createNodeIdentity().nodeId });
      if (r.accepted) acceptedSybil++;
    }
    const selected = book.select(8);
    const selectedSybil = selected
      .filter(a => !trusted.has(a.nodeId)).length;
    return Object.freeze({ shape, flood, acceptedSybil,
      rejectedSybil: flood - acceptedSybil,
      rejectedReasons: book.stats.rejected,
      bookSize: book.size,
      honestRetained: honest.filter(h => book.get(h.nodeId)).length,
      sybilBookShare: round(acceptedSybil / Math.max(1, book.size)),
      selectedDialList: selected.length,
      selectedHonest: selected.length - selectedSybil,
      selectedSybilShare: round(selectedSybil /
        Math.max(1, selected.length)) });
  });
}

/** Availability / reconnection / authentication aggregation. */
export function summarizeAvailability({ attempts = 0, successes = 0,
  reconnectionsMs = [], authAttempts = 0, authSuccesses = 0,
  authRefusals = 0 } = {}) {
  const counts = { attempts, successes, authAttempts, authSuccesses,
    authRefusals };
  for (const [name, v] of Object.entries(counts)) {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${name} must be a non-negative integer`);
    }
  }
  if (successes > attempts || authSuccesses + authRefusals > authAttempts) {
    throw new RangeError('successes/refusals exceed attempts');
  }
  if (!Array.isArray(reconnectionsMs) ||
      reconnectionsMs.some(v => !Number.isFinite(v) || v < 0)) {
    throw new RangeError('reconnectionsMs must be non-negative numbers');
  }
  const sorted = [...reconnectionsMs].sort((a, b) => a - b);
  const median = !sorted.length ? null : sorted.length % 2
    ? round(sorted[(sorted.length - 1) / 2])
    : round((sorted[sorted.length / 2 - 1] +
        sorted[sorted.length / 2]) / 2);
  const at = q => sorted.length
    ? round(sorted[Math.min(sorted.length - 1,
        Math.ceil(q * sorted.length) - 1)]) : null;
  return Object.freeze({
    attempts, successes,
    availability: attempts ? round(successes / attempts) : null,
    reconnections: sorted.length,
    reconnectMs: Object.freeze({ median, p95: at(0.95),
      max: at(1) }),
    authAttempts, authSuccesses, authRefusals,
    authSuccessRate: authAttempts
      ? round(authSuccesses / authAttempts) : null,
    // A stranger admission is never averaged away: any auth attempt
    // that is neither a counted success nor a counted refusal, or a
    // refusal shortfall, stays visible to the gate.
    authUnaccounted: authAttempts - authSuccesses - authRefusals,
  });
}

const PACK_KEYS = ['operatorNodeId', 'hosts', 'trustSequencePlan',
  'metricsGate', 'killSwitch', 'deliveryPolicy'];
const HOST_KEYS = ['name', 'provider', 'region', 'host', 'port', 'role'];
const exactKeys = (o, keys) => !!o && typeof o === 'object' &&
  !Array.isArray(o) && Reflect.ownKeys(o).length === keys.length &&
  keys.every(k => Object.hasOwn(o, k));

/**
 * Preflight for the closed-alpha operator pack (3 hosts). Pure
 * validation, no socket: exactly 3 public-IP hosts in distinct
 * subnets, providers, and regions (rho is a deployment property --
 * same-provider hosts correlate), exactly one relay host, a pinned
 * operator id, a monotonic trust-sequence plan whose kill-switch
 * sequence exceeds the initial one, and explicit metric gates.
 * Placeholder/private/hostname addresses are refused, so a template
 * can never validate as deployable by accident.
 */
export function validateAlphaOperatorPack(pack) {
  const problems = [];
  if (!exactKeys(pack, PACK_KEYS)) {
    return Object.freeze({ ok: false,
      problems: Object.freeze(['pack-shape']) });
  }
  if (!ID.test(pack.operatorNodeId ?? '')) {
    problems.push('operatorNodeId-must-be-pinned-sha256-id');
  }
  const hosts = Array.isArray(pack.hosts) ? pack.hosts : [];
  if (hosts.length !== 3) problems.push('exactly-3-hosts-required');
  const seen = { name: new Set(), provider: new Set(),
    region: new Set(), subnet: new Set(), host: new Set() };
  let relays = 0;
  hosts.forEach((h, i) => {
    if (!exactKeys(h, HOST_KEYS)) {
      problems.push(`host-${i}-shape`); return;
    }
    for (const field of ['name', 'provider', 'region']) {
      if (typeof h[field] !== 'string' || !h[field].trim()) {
        problems.push(`host-${i}-${field}-required`);
      } else if (seen[field].has(h[field])) {
        problems.push(`duplicate-${field}:${h[field]}`);
      } else seen[field].add(h[field]);
    }
    const addr = classifyHost(h.host);
    if (!addr || addr.private) {
      problems.push(`host-${i}-not-public-ip-literal`);
    } else {
      if (seen.subnet.has(addr.subnet)) {
        problems.push(`duplicate-subnet:${addr.subnet}`);
      }
      seen.subnet.add(addr.subnet);
      if (seen.host.has(h.host)) problems.push(`duplicate-host:${h.host}`);
      seen.host.add(h.host);
    }
    if (!Number.isSafeInteger(h.port) || h.port < 1 || h.port > 65535) {
      problems.push(`host-${i}-port-invalid`);
    }
    if (!['bootstrap', 'bootstrap+relay'].includes(h.role)) {
      problems.push(`host-${i}-role-invalid`);
    }
    if (h.role === 'bootstrap+relay') relays++;
  });
  if (relays !== 1) problems.push('exactly-one-relay-host-required');
  const plan = pack.trustSequencePlan;
  if (!exactKeys(plan, ['initial', 'killSwitch']) ||
      !Number.isSafeInteger(plan?.initial) || plan.initial < 0 ||
      !Number.isSafeInteger(plan?.killSwitch) ||
      plan.killSwitch <= plan.initial) {
    problems.push('trust-sequence-plan-must-increase-to-kill-switch');
  }
  const gate = pack.metricsGate;
  if (!exactKeys(gate, ['minAvailability', 'maxReconnectMs',
        'requireAuthRefusal']) ||
      !(gate?.minAvailability > 0 && gate.minAvailability <= 1) ||
      !Number.isSafeInteger(gate?.maxReconnectMs) ||
      gate.maxReconnectMs < 1 || gate.requireAuthRefusal !== true) {
    problems.push('metrics-gate-invalid');
  }
  if (pack.killSwitch !== 'trust-manifest-operator-only') {
    problems.push('killSwitch-must-be-trust-manifest-operator-only');
  }
  // Closed alpha starts relay-first; direct promotion is a later
  // operator decision (decideDeliveryPath), never the initial path.
  if (pack.deliveryPolicy !== 'relay-first') {
    problems.push('deliveryPolicy-must-be-relay-first-for-alpha');
  }
  return Object.freeze({ ok: problems.length === 0,
    problems: Object.freeze(problems),
    hosts: hosts.length, relayHosts: relays,
    distinctProviders: seen.provider.size,
    distinctRegions: seen.region.size,
    distinctSubnets: seen.subnet.size,
    deliveryPolicy: pack.deliveryPolicy ?? null });
}
