// Privacy-preserving epoch metrics redactor (opt-in, fail-closed,
// unwired; docs/epoch-metrics-redactor.md). Observability gap after
// #233 and the queued multi-peer registries: registry snapshot()
// output carries a perPeer map keyed by peerNodeId, and single-peer
// wire snapshots carry exact counters for exactly one peer. Either
// shape is fine in-process, but exporting it to logs, a canary
// report or any shared dashboard would leak the peer graph and
// per-peer activity timing. This layer is the missing export
// boundary:
//
// - Allowlist only: each snapshot kind has a fixed counter list.
//   Everything else -- perPeer, peerNodeId, maxPeers, timestamps,
//   unknown future fields -- is dropped, never copied. Peer IDs are
//   not hashed either: a hash of a node ID is still a stable
//   identifier for that peer.
// - k-anonymity suppression: exact aggregate counters are emitted
//   only when the snapshot covers at least minPeers peers (default
//   5). Below that, the peer count and every counter are coarsened
//   to decade buckets ('0', '1-9', '10-99', ..., '10000+'), so a
//   small cohort's activity cannot be read exactly. Single-peer
//   wire snapshots cover one peer by construction and are therefore
//   always bucketed (minPeers cannot be set below 2).
// - Fail closed: a malformed snapshot (non-object, non-boolean
//   enabled, negative/fractional/non-finite counter, peers count
//   disagreeing with the perPeer map) throws and produces no
//   partial output, rather than emitting something half-redacted.
//
// This is bucketing plus suppression, not differential privacy: no
// noise is added, and repeated exports of a large cohort still show
// exact aggregate movement. It bounds who/what an export reveals,
// it does not make aggregates unlinkable over time.
//
// Disabled is not a passthrough: redact/redactAll throw, mirroring
// the epoch wires, so a misconfigured exporter fails loudly instead
// of falling back to raw snapshots. No default or wire change;
// nothing calls this yet.
const KNOWN = ['enabled', 'minPeers'];

// Counter allowlists mirror the snapshot() shapes of the epoch
// wires on main and the queued session/nack registries. budget*
// fields are activity (cells/frames spent in the current window),
// so they are bucketed like any counter; maxPeers is configuration
// that can fingerprint a deployment and is deliberately absent.
const KINDS = Object.freeze({
  cell: Object.freeze(['sentCells', 'accepted', 'rejected',
    'rateLimited', 'deliveredFrames', 'budgetCells']),
  end: Object.freeze(['announced', 'accepted', 'rejected',
    'rateLimited']),
  nack: Object.freeze(['nacksSent', 'accepted', 'rejected',
    'rateLimited', 'retransmittedCells', 'budgetFrames',
    'budgetCells']),
  'session-registry': Object.freeze(['routed', 'unknownPeer',
    'registryRateLimited', 'budgetCells']),
  'nack-registry': Object.freeze(['routed', 'unknownPeer',
    'registryRateLimited', 'acceptedCells', 'budgetFrames',
    'budgetCells']),
});
const REGISTRY_KINDS = new Set(['session-registry', 'nack-registry']);

const isCount = v => Number.isSafeInteger(v) && v >= 0;

function bucket(n) {
  if (n === 0) return '0';
  if (n < 10) return '1-9';
  if (n < 100) return '10-99';
  if (n < 1000) return '100-999';
  if (n < 10000) return '1000-9999';
  return '10000+';
}

export class EpochMetricsRedactor {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-metrics redactor option');
    }
    const { enabled = false, minPeers = 5 } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-metrics redactor: enabled must be boolean');
    }
    // No 1: exact counters for a one-peer cohort are that peer's
    // activity, which is the leak this layer exists to prevent.
    if (!Number.isInteger(minPeers) || minPeers < 2 ||
        minPeers > 1024) {
      throw new TypeError(
        'epoch-metrics redactor: minPeers must be 2..1024');
    }
    this.enabled = enabled;
    this.minPeers = minPeers;
  }

  /**
   * Redact one snapshot of the given kind into a frozen,
   * export-safe aggregate. Throws when disabled, on an unknown
   * kind, or on any malformed field; never returns raw input.
   */
  redact(kind, snapshot) {
    if (!this.enabled) {
      throw new Error('epoch-metrics redactor: disabled, refusing ' +
        'to export metrics');
    }
    const fields = KINDS[kind];
    if (!fields) {
      throw new TypeError(`epoch-metrics redactor: unknown kind ${kind}`);
    }
    if (!snapshot || typeof snapshot !== 'object' ||
        Array.isArray(snapshot)) {
      throw new TypeError('epoch-metrics redactor: snapshot must be an object');
    }
    if ('enabled' in snapshot && typeof snapshot.enabled !== 'boolean') {
      throw new TypeError('epoch-metrics redactor: snapshot.enabled must be boolean');
    }
    const peers = this.#peerCount(kind, snapshot);
    const suppressed = peers < this.minPeers;
    const counters = {};
    for (const field of fields) {
      if (!(field in snapshot)) continue;
      const value = snapshot[field];
      if (!isCount(value)) {
        throw new TypeError(
          `epoch-metrics redactor: counter ${field} must be a ` +
          'non-negative safe integer');
      }
      counters[field] = suppressed ? bucket(value) : value;
    }
    return Object.freeze({
      kind,
      enabled: snapshot.enabled ?? null,
      peers: suppressed ? `<${this.minPeers}` : peers,
      suppressed,
      counters: Object.freeze(counters),
    });
  }

  /** Redact a { kind: snapshot } map; any bad entry fails the
   * whole export, so a report is never partially redacted. */
  redactAll(snapshots) {
    if (!this.enabled) {
      throw new Error('epoch-metrics redactor: disabled, refusing ' +
        'to export metrics');
    }
    if (!snapshots || typeof snapshots !== 'object' ||
        Array.isArray(snapshots)) {
      throw new TypeError('epoch-metrics redactor: snapshots must be an object');
    }
    const out = {};
    for (const [kind, snapshot] of Object.entries(snapshots)) {
      out[kind] = this.redact(kind, snapshot);
    }
    return Object.freeze(out);
  }

  // Peer coverage of a snapshot, without ever emitting an ID.
  // Registry snapshots carry both `peers` and a perPeer map; the
  // two must agree, otherwise the snapshot is inconsistent and the
  // export fails closed. Wire snapshots bind one expected peer.
  #peerCount(kind, snapshot) {
    if (!REGISTRY_KINDS.has(kind)) return 1;
    const hasPeers = 'peers' in snapshot;
    const hasPerPeer = 'perPeer' in snapshot;
    if (!hasPeers && !hasPerPeer) {
      throw new TypeError('epoch-metrics redactor: registry snapshot ' +
        'must carry peers or perPeer');
    }
    let fromMap = null;
    if (hasPerPeer) {
      const perPeer = snapshot.perPeer;
      if (!perPeer || typeof perPeer !== 'object' ||
          Array.isArray(perPeer)) {
        throw new TypeError('epoch-metrics redactor: perPeer must be an object');
      }
      fromMap = Object.keys(perPeer).length;
    }
    if (hasPeers) {
      if (!isCount(snapshot.peers)) {
        throw new TypeError('epoch-metrics redactor: peers must be a ' +
          'non-negative safe integer');
      }
      if (fromMap !== null && fromMap !== snapshot.peers) {
        throw new TypeError('epoch-metrics redactor: peers disagrees ' +
          'with perPeer size');
      }
      return snapshot.peers;
    }
    return fromMap;
  }
}
