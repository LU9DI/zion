// Dynamic endpoint port rotation (opt-in, fail-closed, unwired).
//
// A relay/bootstrap endpoint normally sits on one fixed port: once a
// passive scanner or censor learns it, blocking/probing that single
// port is free forever. This module derives the listen/dial port per
// time epoch from a shared secret (HMAC-SHA256), so operator and
// clients who hold the secret agree on the current port with no extra
// round trip, while anyone without the secret faces the whole port
// range again every epoch. The secret itself is never derived,
// stored, or transmitted here; distributing it (e.g. inside a signed
// bootstrap manifest / relay announcement) is a wiring decision.
//
// Opt-in only: enabled=false returns the configured fixed port
// exactly and ignores rotation inputs. Enabled mode is fail-closed:
// a weak/missing secret, an invalid range, or an out-of-window epoch
// throws instead of silently falling back to the fixed port (a silent
// fallback would re-expose exactly the static endpoint rotation is
// meant to hide). Nothing here binds a socket, opens a public
// service, or changes any default; relay/bootstrap wiring stays a
// separate routine/GPT decision. Canary hosts/cost/CA/genesis/TTL
// remain Lucas-only.
import { createHmac } from 'node:crypto';

export const DYNAMIC_PORT = Object.freeze({
  // IANA ephemeral range: unprivileged and unlikely to collide with
  // well-known services on the host.
  minPort: 49152,
  maxPort: 65535,
  epochSeconds: 3600,
  minEpochSeconds: 60,
  maxEpochSeconds: 86400,
  minSecretBytes: 32,
  // Clock-skew tolerance: accept the previous epoch during rollover,
  // never older, never future. Accept-set size is therefore <= 2.
  graceEpochs: 1,
});

export const DYNAMIC_PORT_GATE = Object.freeze({
  epochs: 720, // 30 days of hourly rotation
  minDistinctPorts: 650,
  maxConsecutiveRepeat: 2,
  agreementEpochs: 10000, // same secret must agree 100%
  // Wrong-secret agreement must stay near chance (1/rangeSize).
  maxWrongSecretMatchRate: 0.001,
  // Blind scanner probing this many ports per epoch...
  scannerProbesPerEpoch: 50,
  // ...must find the endpoint in <= 1% of epochs (fixed port: 100%
  // once discovered). Accept-set of 2 is already counted.
  maxScannerHitRate: 0.01,
});

const fail = msg => { throw new TypeError(msg); };

function validateRange(minPort, maxPort) {
  if (!Number.isSafeInteger(minPort) || !Number.isSafeInteger(maxPort) ||
      minPort < 1024 || maxPort > 65535 || minPort > maxPort) {
    fail('Invalid dynamic port range');
  }
  // A tiny range gives a scanner almost nothing to search.
  if (maxPort - minPort + 1 < 1024) fail('Dynamic port range too small');
}

function validateSecret(secret) {
  const buf = Buffer.isBuffer(secret) ? secret
    : typeof secret === 'string' ? Buffer.from(secret, 'hex') : null;
  if (!buf || buf.length < DYNAMIC_PORT.minSecretBytes ||
      (typeof secret === 'string' && !/^[a-f0-9]+$/i.test(secret))) {
    fail('Dynamic port secret must be >= 32 bytes (Buffer or hex)');
  }
  return buf;
}

function validateEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 0) fail('Invalid epoch');
}

/**
 * Port for one epoch. Deterministic: every holder of the secret
 * derives the same port; without it the port is uniform over the
 * range (HMAC output reduced mod rangeSize; bias < rangeSize/2^64).
 */
export function portForEpoch({ secret, epoch, nodeId = '',
  minPort = DYNAMIC_PORT.minPort, maxPort = DYNAMIC_PORT.maxPort } = {}) {
  validateRange(minPort, maxPort);
  validateEpoch(epoch);
  if (typeof nodeId !== 'string' || nodeId.length > 128) fail('Invalid nodeId');
  const key = validateSecret(secret);
  const digest = createHmac('sha256', key)
    .update(`zion-dynamic-port-v1:${nodeId}:${epoch}`).digest();
  const rangeSize = BigInt(maxPort - minPort + 1);
  return minPort + Number(digest.readBigUInt64BE(0) % rangeSize);
}

export function epochAt(nowMs, epochSeconds = DYNAMIC_PORT.epochSeconds) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0 ||
      !Number.isSafeInteger(epochSeconds) ||
      epochSeconds < DYNAMIC_PORT.minEpochSeconds ||
      epochSeconds > DYNAMIC_PORT.maxEpochSeconds) {
    fail('Invalid epoch clock');
  }
  return Math.floor(nowMs / (epochSeconds * 1000));
}

/**
 * Resolve the endpoint port. Disabled: exact fixed-port passthrough.
 * Enabled: { port, acceptPorts } for the current epoch, where
 * acceptPorts additionally holds the previous epoch's port during
 * rollover grace. Any invalid input throws; there is no fallback.
 */
export function resolveEndpointPort({ enabled = false, fixedPort,
  secret, nodeId = '', nowMs = Date.now(),
  epochSeconds = DYNAMIC_PORT.epochSeconds,
  minPort = DYNAMIC_PORT.minPort, maxPort = DYNAMIC_PORT.maxPort } = {}) {
  if (typeof enabled !== 'boolean') fail('enabled must be boolean');
  if (!enabled) {
    if (!Number.isSafeInteger(fixedPort) || fixedPort < 1 || fixedPort > 65535) {
      fail('Invalid fixed port');
    }
    return Object.freeze({ port: fixedPort, acceptPorts: Object.freeze([fixedPort]),
      epoch: null, rotating: false });
  }
  const epoch = epochAt(nowMs, epochSeconds);
  const port = portForEpoch({ secret, epoch, nodeId, minPort, maxPort });
  const accept = [port];
  if (epoch > 0) {
    const prev = portForEpoch({ secret, epoch: epoch - 1, nodeId, minPort, maxPort });
    if (prev !== port) accept.push(prev);
  }
  return Object.freeze({ port, acceptPorts: Object.freeze(accept),
    epoch, rotating: true });
}

/**
 * Is `candidate` acceptable at `nowMs`? Only current/previous epoch
 * ports pass; stale or future-epoch ports are rejected, never
 * widened. Throws on invalid configuration (fail-closed).
 */
export function acceptsPort(candidate, options = {}) {
  if (!Number.isSafeInteger(candidate) || candidate < 1 || candidate > 65535) {
    return false;
  }
  return resolveEndpointPort({ ...options, enabled: true })
    .acceptPorts.includes(candidate);
}

/** Deterministic gate measurement; synthetic secrets, no network. */
export function runDynamicPortExperiment() {
  const secret = Buffer.alloc(32, 0x5a);
  const wrong = Buffer.alloc(32, 0xa5);
  const { epochs, agreementEpochs, scannerProbesPerEpoch } = DYNAMIC_PORT_GATE;
  const rangeSize = DYNAMIC_PORT.maxPort - DYNAMIC_PORT.minPort + 1;

  const ports = Array.from({ length: epochs },
    (_, epoch) => portForEpoch({ secret, epoch }));
  const distinctPorts = new Set(ports).size;
  let run = 1, maxConsecutiveRepeat = 1;
  for (let i = 1; i < ports.length; i++) {
    run = ports[i] === ports[i - 1] ? run + 1 : 1;
    maxConsecutiveRepeat = Math.max(maxConsecutiveRepeat, run);
  }

  let agreements = 0, wrongMatches = 0;
  for (let epoch = 0; epoch < agreementEpochs; epoch++) {
    const a = portForEpoch({ secret, epoch });
    if (a === portForEpoch({ secret: Buffer.from(secret), epoch })) agreements++;
    if (a === portForEpoch({ secret: wrong, epoch })) wrongMatches++;
  }

  // Blind scanner: probes distinct ports uniformly each epoch; hit
  // probability per epoch = probes * acceptSetSize / rangeSize.
  const scannerHitRate = scannerProbesPerEpoch * 2 / rangeSize;

  const gate = {
    distinctPorts: distinctPorts >= DYNAMIC_PORT_GATE.minDistinctPorts,
    noStuckPort: maxConsecutiveRepeat <= DYNAMIC_PORT_GATE.maxConsecutiveRepeat,
    agreement: agreements === agreementEpochs,
    wrongSecret: wrongMatches / agreementEpochs <=
      DYNAMIC_PORT_GATE.maxWrongSecretMatchRate,
    scanner: scannerHitRate <= DYNAMIC_PORT_GATE.maxScannerHitRate,
  };
  return Object.freeze({
    epochs, distinctPorts, maxConsecutiveRepeat, rangeSize,
    agreementRate: agreements / agreementEpochs,
    wrongSecretMatchRate: wrongMatches / agreementEpochs,
    scannerProbesPerEpoch, scannerHitRate,
    // Expected epochs for a blind scanner to hit once, vs 1 for a
    // fixed port after first discovery.
    scannerExpectedEpochsToHit: 1 / scannerHitRate,
    gate: Object.freeze({ ...gate, pass: Object.values(gate).every(Boolean) }),
  });
}
