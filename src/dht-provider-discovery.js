const HASH = /^[a-f0-9]{64}$/;
const DEFAULT_MAX_PROVIDERS = 32;
const DEFAULT_TIMEOUT_MS = 8_000;
// Untrusted answer streams get a work budget, not just a result cap and
// a wall-clock timeout: at most this many entries scanned per wanted
// provider, and this many multiaddrs examined per provider.
const SCAN_PER_PROVIDER = 16;
const MAX_MULTIADDRS_SCANNED = 64;

function exactOptions(options, known, label) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return options;
}

async function runWithTimeout(operation, timeoutMs, message, onTimeout = () => {}) {
  const controller = new AbortController();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      try { onTimeout(); } catch { /* cancellation is best-effort */ }
      reject(new Error(message));
    }, timeoutMs);
  });
  try {
    return await Promise.race([Promise.resolve().then(() => operation(controller.signal)), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Thin adapter over libp2p's ContentRouting API. Pass node.contentRouting and
 * a CID factory from the application's chosen multiformats setup. Keeping CID
 * construction injected avoids silently inventing a CID codec for chunk IDs.
 */
export class Libp2pContentRoutingAdapter {
  constructor(options = {}) {
    const { contentRouting, cidForChunk } = exactOptions(options, ['contentRouting', 'cidForChunk'], 'DHT adapter');
    if (!contentRouting || typeof contentRouting.provide !== 'function' || typeof contentRouting.findProviders !== 'function') {
      throw new TypeError('contentRouting must implement provide() and findProviders()');
    }
    if (typeof cidForChunk !== 'function') throw new TypeError('cidForChunk must be a function');
    this.contentRouting = contentRouting;
    this.cidForChunk = cidForChunk;
  }

  async provideChunk(chunkId, options = {}) {
    exactOptions(options, ['signal'], 'DHT adapter call');
    this.#assertChunkId(chunkId);
    const cid = await this.cidForChunk(chunkId);
    if (!cid) throw new TypeError('cidForChunk returned no CID');
    return this.contentRouting.provide(cid, options);
  }

  findChunkProviders(chunkId, options = {}) {
    exactOptions(options, ['signal'], 'DHT adapter call');
    this.#assertChunkId(chunkId);
    // Resolve the CID before returning the async iterator, so errors are
    // surfaced to the caller and are not hidden in an iterator implementation.
    const self = this;
    return (async function* () {
      const cid = await self.cidForChunk(chunkId);
      if (!cid) throw new TypeError('cidForChunk returned no CID');
      yield* self.contentRouting.findProviders(cid, options);
    })();
  }

  #assertChunkId(chunkId) {
    if (typeof chunkId !== 'string' || !HASH.test(chunkId)) throw new TypeError('Invalid chunk ID');
  }
}

/**
 * Bounded provider discovery policy. DHT answers are untrusted hints: callers
 * must authenticate peers and verify downloaded ciphertext against chunkId.
 */
export class DhtProviderDiscovery {
  constructor(options = {}) {
    const { routing, hasChunk, maxProviders = DEFAULT_MAX_PROVIDERS, timeoutMs = DEFAULT_TIMEOUT_MS,
      authorizeProvider = null, revokedNodeIds = null } = exactOptions(options, ['routing', 'hasChunk', 'maxProviders', 'timeoutMs', 'authorizeProvider', 'revokedNodeIds'], 'DHT discovery');
    if (!routing || typeof routing.provideChunk !== 'function' || typeof routing.findChunkProviders !== 'function') {
      throw new TypeError('routing must implement provideChunk() and findChunkProviders()');
    }
    if (typeof hasChunk !== 'function') throw new TypeError('hasChunk must be a function');
    if (authorizeProvider !== null && typeof authorizeProvider !== 'function') {
      throw new TypeError('authorizeProvider must be a function');
    }
    if (!Number.isSafeInteger(maxProviders) || maxProviders < 1 || maxProviders > 256 ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) throw new RangeError('Invalid DHT discovery limits');
    this.routing = routing;
    this.hasChunk = hasChunk;
    this.maxProviders = maxProviders;
    this.timeoutMs = timeoutMs;
    this.authorizeProvider = authorizeProvider;
    // Optional revokedNodeIds seed/live Set (docs/discovery-relay-tombstone-seeds.md)
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => typeof id !== 'string' || id.length < 1 ||
          id.length > 256 || /[\r\n\0]/.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 provider IDs');
    }
    this.revokedProviders = revokedNodeIds instanceof Set ? revokedNodeIds
      : new Set(revokedNodeIds ?? []);
  }

  // Admission verdict (docs/dht-provider-authorizer.md): synchronous
  // exact-true, fail-closed; a revokeProvider tombstone wins over it.
  #admitted(peerId) {
    if (this.revokedProviders.has(peerId)) return false;
    if (!this.authorizeProvider) return true;
    try { return this.authorizeProvider(peerId) === true; } catch { return false; }
  }

  /** Tombstone a provider: dropped from later lookups and from any
   * scan still in flight. Bounded like the scan budget. */
  revokeProvider(peerId) {
    if (typeof peerId !== 'string' || peerId.length < 1 || peerId.length > 256 || /[\r\n\0]/.test(peerId)) {
      throw new TypeError('peerId must be a provider id');
    }
    if (!this.revokedProviders.has(peerId) &&
        this.revokedProviders.size >= this.maxProviders * SCAN_PER_PROVIDER) {
      throw new RangeError('Revoked-provider tombstone capacity reached');
    }
    this.revokedProviders.add(peerId);
  }

  async announce(chunkId) {
    this.#assertChunkId(chunkId);
    return runWithTimeout(async signal => {
      if (!(await this.hasChunk(chunkId, { signal }))) throw new Error('Cannot announce a chunk that is not locally available');
      await this.routing.provideChunk(chunkId, { signal });
      return Object.freeze({ chunkId, announced: true });
    }, this.timeoutMs, 'DHT chunk announcement timed out');
  }

  async findProviders(chunkId) {
    this.#assertChunkId(chunkId);
    const found = new Map();
    let iterator;
    return runWithTimeout(async signal => {
      iterator = this.routing.findChunkProviders(chunkId, { signal })[Symbol.asyncIterator]();
      const maxScanned = this.maxProviders * SCAN_PER_PROVIDER;
      let scanned = 0;
      let exhausted = false;
      try {
        while (found.size < this.maxProviders && scanned < maxScanned) {
          const result = await iterator.next();
          if (result.done) { exhausted = true; break; }
          scanned += 1;
          const provider = result.value;
          let peerId;
          try { peerId = provider?.id?.toString?.() ?? provider?.peerId; } catch { continue; }
          if (typeof peerId !== 'string' || peerId.length < 1 || peerId.length > 256 || /[\r\n\0]/.test(peerId)) continue;
          // Admission before slot accounting and multiaddr scanning:
          // a not-admitted provider consumes no maxProviders slot and
          // its addresses are never read. It still counted as scanned
          // above, so the work budget is unchanged.
          if (!this.#admitted(peerId)) continue;
          if (!found.has(peerId)) {
            const multiaddrs = [];
            if (Array.isArray(provider.multiaddrs)) {
              for (const addr of provider.multiaddrs.slice(0, MAX_MULTIADDRS_SCANNED)) {
                let text;
                try { text = typeof addr?.toString === 'function' ? addr.toString() : ''; } catch { continue; }
                if (typeof text === 'string' && text.length > 0 && text.length <= 512 &&
                    !/[\r\n\0]/.test(text) && !multiaddrs.includes(text)) {
                  multiaddrs.push(text);
                  if (multiaddrs.length >= 16) break;
                }
              }
            }
            found.set(peerId, Object.freeze({ peerId, multiaddrs: Object.freeze(multiaddrs) }));
          }
        }
      } finally {
        if (!exhausted) {
          try { await iterator.return?.(); } catch { /* cleanup is best-effort */ }
        }
      }
      // Re-check at return: a revocation (or verdict flip) landing
      // mid-scan excludes already-collected providers too.
      return Object.freeze([...found.values()].filter(p => this.#admitted(p.peerId)));
    }, this.timeoutMs, 'DHT provider discovery timed out', () => { Promise.resolve(iterator?.return?.()).catch(() => {}); });
  }

  #assertChunkId(chunkId) {
    if (typeof chunkId !== 'string' || !HASH.test(chunkId)) throw new TypeError('Invalid chunk ID');
  }
}
