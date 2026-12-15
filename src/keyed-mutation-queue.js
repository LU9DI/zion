/**
 * Bounded per-key serialization for mutating operations: operations for the
 * same key run one at a time in arrival order, different keys run
 * concurrently. `run` returns null synchronously-counted when the key's
 * running+waiting count is at the cap, so callers fail closed instead of
 * piling up unbounded queued work. In-process only; it is not a
 * cross-process lock.
 */
export class KeyedMutationQueue {
  #queues = new Map();

  constructor(maxPendingPerKey = 8) {
    if (!Number.isSafeInteger(maxPendingPerKey) || maxPendingPerKey < 1 || maxPendingPerKey > 1024) {
      throw new TypeError('Invalid mutation queue bound');
    }
    this.maxPendingPerKey = maxPendingPerKey;
  }

  /** Queue `operation` under `key`; returns its promise, or null if full. */
  run(key, operation) {
    if (typeof key !== 'string' || !key || typeof operation !== 'function') {
      throw new TypeError('Invalid mutation queue request');
    }
    let queue = this.#queues.get(key);
    if (!queue) { queue = { tail: Promise.resolve(), pending: 0 }; this.#queues.set(key, queue); }
    if (queue.pending >= this.maxPendingPerKey) return null;
    queue.pending++;
    const result = queue.tail.then(() => operation());
    // The tail never rejects, so one failed operation cannot wedge the key.
    queue.tail = result.catch(() => {});
    const settle = () => {
      queue.pending--;
      if (queue.pending === 0 && this.#queues.get(key) === queue) this.#queues.delete(key);
    };
    result.then(settle, settle);
    return result;
  }
}
