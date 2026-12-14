import { createHash } from 'node:crypto';
import { inspectContent } from './content-safety.js';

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
    const key = `${createHash('sha256').update(buf).digest('hex')}:${
      JSON.stringify(OPTION_KEYS.map(k => options[k] ?? null))}`;
    const cached = this.#entries.get(key);
    if (cached) {
      this.#entries.delete(key); // LRU refresh
      this.#entries.set(key, cached);
      this.#stats.hits++;
      return cached;
    }
    this.#stats.misses++;
    const result = inspectContent(buf, options);
    if (this.#entries.size >= this.maxEntries) {
      this.#entries.delete(this.#entries.keys().next().value);
    }
    this.#entries.set(key, result);
    return result;
  }
}
