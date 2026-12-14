import { createHash } from 'node:crypto';
import { BufferIdentityMemo, inspectContent } from './content-safety.js';

// Opt-in decision cache for content safety (optimization cycle 3,
// docs/OPTIMIZATION_CYCLES_2026-12-14.md). inspectContent is a pure
// function of (content, options), so an identical re-scan — the
// expensive case is container interior inspection at ~21-35 ms/MB —
// can be served by content hash. Options are part of the key: a
// decision made under one context (fileName, interior scan on/off,
// size cap) is never served under another. Default inspectContent
// is unchanged and uncached.
const OPTION_KEYS = ['fileName', 'declaredMimeType', 'maxBytes', 'containerInteriorScan'];

export class SafetyDecisionCache {
  #entries = new Map();
  #identity = new BufferIdentityMemo(); // Buffer -> Map<optionsKey, result>
  #stats = { hits: 0, misses: 0 };

  constructor({ maxEntries = 256 } = {}) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000) {
      throw new TypeError('invalid safety decision cache configuration');
    }
    this.maxEntries = maxEntries;
  }

  get stats() { return Object.freeze({ ...this.#stats, entries: this.#entries.size }); }

  inspect(content, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !OPTION_KEYS.includes(k))) {
      throw new TypeError('Unknown content inspection option');
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    const optionsKey = JSON.stringify(OPTION_KEYS.map(k => options[k] ?? null));
    // Fast path: same Buffer object, byte-identical to its snapshot
    // (mutation falls through to the content-hash path below).
    let byOptions = this.#identity.get(buf);
    if (byOptions?.has(optionsKey)) {
      this.#stats.hits++;
      return byOptions.get(optionsKey);
    }
    const key = `${createHash('sha256').update(buf).digest('hex')}:${optionsKey}`;
    let result = this.#entries.get(key);
    if (result) {
      this.#entries.delete(key); // LRU refresh
      this.#entries.set(key, result);
      this.#stats.hits++;
    } else {
      this.#stats.misses++;
      result = inspectContent(buf, options);
      if (this.#entries.size >= this.maxEntries) {
        this.#entries.delete(this.#entries.keys().next().value);
      }
      this.#entries.set(key, result);
    }
    if (!byOptions) { byOptions = new Map(); this.#identity.set(buf, byOptions); }
    byOptions.set(optionsKey, result);
    return result;
  }
}
