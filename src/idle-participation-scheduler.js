/**
 * Periodically evaluates verified host-idle telemetry without overlapping runs.
 * The scheduler is lifecycle-managed by OfficialNodeBootstrap when supplied.
 */
const KNOWN_OPTIONS = ['controller', 'getTelemetry', 'intervalMs', 'setIntervalFn', 'clearIntervalFn', 'onError'];
const KNOWN_START = ['runImmediately'];
function exactSubset(value, known, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return value;
}

export class IdleParticipationScheduler {
  constructor(options = {}) {
    exactSubset(options, KNOWN_OPTIONS, 'idle participation scheduler');
    const { controller, getTelemetry, intervalMs = 60_000, setIntervalFn = setInterval,
      clearIntervalFn = clearInterval, onError = () => {} } = options;
    if (!controller || typeof controller.evaluate !== 'function' || typeof getTelemetry !== 'function' ||
        !Number.isSafeInteger(intervalMs) || intervalMs < 1_000 || intervalMs > 7 * 86_400_000 ||
        typeof setIntervalFn !== 'function' || typeof clearIntervalFn !== 'function' || typeof onError !== 'function') {
      throw new TypeError('Invalid idle participation scheduler configuration');
    }
    this.controller = controller;
    this.getTelemetry = getTelemetry;
    this.intervalMs = intervalMs;
    this.setIntervalFn = setIntervalFn;
    this.clearIntervalFn = clearIntervalFn;
    this.onError = onError;
    this.timer = null;
    this.inFlight = null;
    this.closed = false;
    this.lastResult = null;
  }

  start(options = {}) {
    exactSubset(options, KNOWN_START, 'idle participation scheduler start');
    const { runImmediately = true } = options;
    if (this.closed) throw new Error('Idle participation scheduler is stopped permanently');
    if (this.timer !== null) return false;
    this.timer = this.setIntervalFn(() => { void this.runOnce(); }, this.intervalMs);
    this.timer?.unref?.();
    if (runImmediately) void this.runOnce();
    return true;
  }

  async runOnce() {
    if (this.closed) return Object.freeze({ ok: false, status: 'stopped' });
    if (this.inFlight) return this.inFlight;
    this.inFlight = (async () => {
      try {
        let telemetry;
        try { telemetry = await this.getTelemetry(); } catch { telemetry = null; }
        this.lastResult = await this.controller.evaluate(telemetry ?? {});
        return this.lastResult;
      } catch (error) {
        const safeError = Object.freeze({ name: error?.name || 'Error',
          message: String(error?.message || 'Idle participation evaluation failed').slice(0, 240) });
        try { await this.onError(safeError); } catch {}
        return Object.freeze({ ok: false, status: 'evaluation-error', error: safeError });
      } finally {
        this.inFlight = null;
      }
    })();
    return this.inFlight;
  }

  async stop() {
    if (this.closed) {
      if (this.inFlight) await this.inFlight;
      return false;
    }
    this.closed = true;
    if (this.timer !== null) {
      this.clearIntervalFn(this.timer);
      this.timer = null;
    }
    if (this.inFlight) await this.inFlight;
    return true;
  }

  snapshot() {
    return Object.freeze({ running: this.timer !== null && !this.closed, stopped: this.closed,
      evaluating: this.inFlight !== null, intervalMs: this.intervalMs, lastResult: this.lastResult });
  }
}
