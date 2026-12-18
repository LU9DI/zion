// Graceful drain for the epoch plane (opt-in, fail-closed,
// unwired; docs/epoch-drain-coordinator.md). Composition gap after
// #233 and the queued epoch slices: admission, budgets, fairness,
// quarantine, idle expiry, revocation and egress are all bounded,
// but shutdown/restart of the epoch plane has no lifecycle at
// all. The only way to stop today is to unregister every session
// at once (or kill the process), which discards reorder buffers
// and retransmit state mid-epoch: peers see unexplained tail
// loss, their EPOCH_END/NACK recovery has nothing left to answer
// it, and a rolling restart turns into a loss burst for every
// admitted peer simultaneously. Nothing distinguishes "stop
// admitting new work" from "tear everything down now".
//
// This coordinator is the missing lifecycle layer a composer
// places in front of the queued registries/wires:
//
// - States: 'open' -> 'draining' -> 'drained' | 'forced'. Both
//   terminal states are final: there is no reopen(), so admission
//   can never flap back on during shutdown; a restarted plane is
//   a new coordinator instance.
// - beginDrain() stops new joins and new data/cover admission
//   immediately, but registered peers may still complete tail
//   loss ('retransmit' | 'nack' | 'end' admission) until they
//   unregister or the drain deadline passes. beginDrain is
//   idempotent and never extends the deadline: a second call
//   (retry, racing shutdown hooks) returns the original deadline.
// - The drain completes ('drained', onDrained fired once) when
//   the last registered peer unregisters, or immediately if none
//   are registered. If peers remain at the deadline, poll()
//   transitions to 'forced' and fires onForce(remainingCount)
//   once; the caller then unregisters the remainder itself.
//   No timers are started: unregister() and poll() drive every
//   transition, so nothing leaks a handle or fires after the
//   owner is gone.
// - tryAdmit(peerNodeId, kind) is the admission check a composer
//   calls before register/sendCells/registry handleFrame. Unknown
//   peers are rejected in every state and create no state, so a
//   remote peer cannot grow the table; 'join' for a new peer is
//   admitted only while 'open' (the caller then register()s).
//
// Attribution safety mirrors the queued slices: local-only entry
// points, called with the transport-authenticated (genesis-bound)
// peer id; there is no wire parser. The table is bounded
// (maxPeers, default 32, mirroring the registries) and register()
// fails closed when full instead of evicting a live session. A
// backwards clock never fires the deadline early and never
// extends it (the clock is clamped to the maximum seen).
// Callback errors propagate to the caller only after the state
// transition is committed, and a callback never refires, even
// under re-entrant unregister()/beginDrain()/poll() calls.
// snapshot() exposes counts and state only, no peer IDs.
// Disabled is not a passthrough: tryAdmit rejects and
// register/unregister/beginDrain/poll throw, mirroring the epoch
// wires. No default or wire change; nothing is wired into
// bootstrap-join. This is not idle expiry (quiet peers), not
// revocation (operator tombstone) and not the transport's own
// socket shutdown: it coordinates epoch-session lifecycle only.
const HASH = /^[a-f0-9]{64}$/;
// Work that completes an existing epoch; admitted for registered
// peers while draining so tail loss can still close.
const COMPLETION_KINDS = ['retransmit', 'nack', 'end'];
const KINDS = ['join', 'data', 'cover', ...COMPLETION_KINDS];
const KNOWN = ['enabled', 'maxPeers', 'drainTimeoutMs', 'onDrained',
  'onForce', 'now'];

export class EpochDrainCoordinator {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch drain-coordinator option');
    }
    const { enabled = false, maxPeers = 32, drainTimeoutMs = 30000,
      onDrained = null, onForce = null,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch drain coordinator: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError(
        'epoch drain coordinator: maxPeers must be 1..1024');
    }
    // No zero/infinite drain: a deadline always exists, so a peer
    // that never unregisters cannot pin shutdown forever.
    if (!Number.isInteger(drainTimeoutMs) || drainTimeoutMs < 1 ||
        drainTimeoutMs > 3600000) {
      throw new TypeError('epoch drain coordinator: ' +
        'drainTimeoutMs must be 1..3600000');
    }
    if ((onDrained !== null && typeof onDrained !== 'function') ||
        (onForce !== null && typeof onForce !== 'function')) {
      throw new TypeError(
        'epoch drain coordinator: callbacks must be functions');
    }
    if (typeof now !== 'function') {
      throw new TypeError('epoch drain coordinator: now must be ' +
        'a function');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.drainTimeoutMs = drainTimeoutMs;
    this.onDrained = onDrained;
    this.onForce = onForce;
    this.now = now;
    this.state = 'open';
    this.peers = new Set();
    this.deadline = null;
    this.maxSeen = null;
    this.stats = { admitted: 0, rejectedDisabled: 0,
      rejectedDraining: 0, rejectedTerminal: 0,
      rejectedUnknownPeer: 0, rejectedFull: 0, joins: 0,
      drainsStarted: 0, drainedClean: 0, forced: 0,
      callbackErrors: 0 };
  }

  // Clamped clock: backwards steps freeze time instead of moving
  // the deadline; a non-finite reading is invalid (null).
  #clock() {
    const at = this.now();
    if (!Number.isFinite(at)) return null;
    if (this.maxSeen === null || at > this.maxSeen) {
      this.maxSeen = at;
    }
    return this.maxSeen;
  }

  #assertPeer(peerNodeId) {
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
  }

  #assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(`epoch drain coordinator: disabled, ` +
        `cannot ${action}`);
    }
  }

  // Commit the terminal transition first, then fire exactly once.
  // A throwing callback propagates, but state is already terminal
  // and the callback can never refire.
  #finish(state, callback, arg) {
    this.state = state;
    if (state === 'drained') this.stats.drainedClean++;
    else this.stats.forced++;
    if (callback) {
      try {
        callback(arg);
      } catch (err) {
        this.stats.callbackErrors++;
        throw err;
      }
    }
  }

  register(peerNodeId) {
    this.#assertEnabled('register');
    this.#assertPeer(peerNodeId);
    if (this.state !== 'open') {
      throw new Error('epoch drain coordinator: cannot register ' +
        `while ${this.state}`);
    }
    if (this.peers.has(peerNodeId)) {
      throw new Error('epoch drain coordinator: peer already ' +
        'registered');
    }
    if (this.peers.size >= this.maxPeers) {
      // Fail closed instead of evicting a live session.
      this.stats.rejectedFull++;
      throw new Error('epoch drain coordinator: maxPeers reached');
    }
    this.peers.add(peerNodeId);
    this.stats.joins++;
  }

  unregister(peerNodeId) {
    this.#assertEnabled('unregister');
    this.#assertPeer(peerNodeId);
    const removed = this.peers.delete(peerNodeId);
    if (removed && this.state === 'draining' &&
        this.peers.size === 0) {
      this.#finish('drained', this.onDrained, 0);
    }
    return removed;
  }

  /** Start draining. Idempotent: repeat calls return the original
   * deadline and never extend it. Returns {state, deadline,
   * remainingPeers}; deadline is null once drained clean. */
  beginDrain() {
    this.#assertEnabled('beginDrain');
    if (this.state !== 'open') {
      return { state: this.state, deadline: this.deadline,
        remainingPeers: this.peers.size };
    }
    const at = this.#clock();
    if (at === null) {
      // Fail closed: without a trustworthy clock there is no
      // deadline, so refuse to start a drain that could pin
      // shutdown forever; state stays 'open' for a retry.
      throw new Error('epoch drain coordinator: invalid clock, ' +
        'cannot begin drain');
    }
    this.state = 'draining';
    this.deadline = at + this.drainTimeoutMs;
    this.stats.drainsStarted++;
    if (this.peers.size === 0) {
      this.#finish('drained', this.onDrained, 0);
    }
    return { state: this.state, deadline: this.deadline,
      remainingPeers: this.peers.size };
  }

  /** Drive the deadline. Returns the current state; transitions
   * draining -> forced (firing onForce once) when the deadline
   * has passed with peers still registered. */
  poll() {
    this.#assertEnabled('poll');
    if (this.state !== 'draining') return this.state;
    const at = this.#clock();
    if (at !== null && at >= this.deadline &&
        this.peers.size > 0) {
      this.#finish('forced', this.onForce, this.peers.size);
    }
    return this.state;
  }

  /** Admission check before join/send/handleFrame. Never creates
   * state. 'join' admits only an unregistered peer while open;
   * other kinds require a registered peer, and while draining
   * only completion kinds (retransmit/nack/end) are admitted. */
  tryAdmit(peerNodeId, kind) {
    this.#assertPeer(peerNodeId);
    if (!KINDS.includes(kind)) {
      throw new TypeError('kind must be one of ' + KINDS.join(', '));
    }
    const reject = (reason, stat) => {
      this.stats[stat]++;
      return { accepted: false, reason, state: this.state };
    };
    if (!this.enabled) return reject('disabled', 'rejectedDisabled');
    // A poll on the admission path keeps the deadline honest even
    // if the owner forgets to poll: past-deadline completion work
    // is rejected as terminal, not admitted against a stale state.
    // Callback errors from onForce propagate (state committed).
    if (this.state === 'draining') this.poll();
    if (this.state === 'drained' || this.state === 'forced') {
      return reject('terminal', 'rejectedTerminal');
    }
    if (kind === 'join') {
      if (this.state !== 'open') {
        return reject('draining', 'rejectedDraining');
      }
      if (this.peers.has(peerNodeId)) {
        return reject('already-registered', 'rejectedDraining');
      }
      if (this.peers.size >= this.maxPeers) {
        return reject('full', 'rejectedFull');
      }
    } else {
      if (!this.peers.has(peerNodeId)) {
        return reject('unknown-peer', 'rejectedUnknownPeer');
      }
      if (this.state === 'draining' &&
          !COMPLETION_KINDS.includes(kind)) {
        return reject('draining', 'rejectedDraining');
      }
    }
    this.stats.admitted++;
    return { accepted: true, reason: null, state: this.state };
  }

  snapshot() {
    const at = this.enabled ? this.#clock() : null;
    return {
      enabled: this.enabled,
      state: this.state,
      registeredPeers: this.peers.size,
      maxPeers: this.maxPeers,
      drainTimeoutMs: this.drainTimeoutMs,
      drainRemainingMs: this.state === 'draining' && at !== null
        ? Math.max(0, this.deadline - at) : null,
      ...this.stats,
    };
  }
}
