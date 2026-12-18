# Epoch drain coordinator (opt-in, unwired)

`EpochDrainCoordinator` (`src/epoch-drain-coordinator.js`) adds a
graceful-drain lifecycle to the epoch plane. It is opt-in
(`enabled` defaults to `false`), fail-closed, and not wired into
bootstrap-join or any default path; the default/wire behavior is
unchanged.

## Gap

Admission, budgets, fairness, quarantine, idle expiry, revocation
and egress for epoch sessions are bounded (epoch wires plus the
queued registry/gate slices), but stopping the epoch plane has no
lifecycle: the only options today are unregistering every session
at once or killing the process. Both discard reorder buffers and
retransmit state mid-epoch, so every admitted peer sees
unexplained tail loss at the same moment and its EPOCH_END/NACK
recovery has nothing left to answer it. A rolling restart becomes
a synchronized loss burst.

## Semantics

- States: `open -> draining -> drained | forced`. Terminal states
  are final; there is no `reopen()`. A restarted plane is a new
  coordinator instance, so admission cannot flap back on during
  shutdown.
- `beginDrain()` immediately stops new joins and new `data`/
  `cover` admission, while registered peers may still complete
  tail loss (`retransmit`, `nack`, `end`) until they unregister
  or the deadline passes. It is idempotent and never extends the
  deadline; racing shutdown hooks all observe the original one.
- The drain completes (`drained`, `onDrained(0)` fired once) when
  the last registered peer unregisters, or immediately if none
  are registered. If peers remain at `drainTimeoutMs` (default
  30 s, always finite, 1 ms–1 h), `poll()` — or any `tryAdmit()`
  call — transitions to `forced` and fires
  `onForce(remainingCount)` once; the owner then unregisters the
  remainder itself. No timers are started, so no handle leaks and
  nothing fires after the owner is gone.
- `tryAdmit(peerNodeId, kind)` is the admission check a composer
  calls before register/sendCells/registry `handleFrame`. Unknown
  peers are rejected in every state and create no state. `join`
  admits only an unregistered peer while `open`; the caller then
  calls `register()`.
- `register()` is bounded by `maxPeers` (default 32, mirroring the
  queued registries) and fails closed when full instead of
  evicting a live session.
- A backwards clock never fires the deadline early and never
  extends it (clamped to the maximum seen). An invalid clock
  refuses to start a drain rather than starting one with no
  trustworthy deadline.
- Callback errors propagate only after the state transition is
  committed, and a callback never refires, even under re-entrant
  `unregister()`/`beginDrain()`/`poll()` calls.
- Disabled is not a passthrough: `tryAdmit` rejects and
  `register`/`unregister`/`beginDrain`/`poll` throw.
  `snapshot()` exposes counts and state only, no peer IDs.

Entry points are local-only and take the transport-authenticated
(genesis-bound) peer id, exactly as the queued registries require;
there is no wire parser, so a remote peer cannot create state.

## Non-claims

- Not idle expiry (quiet-peer removal), not revocation (operator
  tombstone), not the transport's socket shutdown. It coordinates
  epoch-session lifecycle only and does not itself close sockets,
  unregister registry sessions, or persist anything.
- Local evidence only (in-process, synthetic IDs, fake clock). No
  WAN/NAT/public-network claim; the external 72 h canary remains a
  Lucas gate (hosts/cost/CA/genesis/TTL).

## Composition (future, routine/GPT decision)

A composer would call `tryAdmit(id, 'join')` before registry
`register()`, `tryAdmit(id, 'data'|'cover')` before `sendCells()`,
`tryAdmit(id, 'retransmit'|'nack'|'end')` on the recovery paths,
mirror registry unregister into `unregister()`, and drive
`poll()` from its shutdown path. Wiring and production
`drainTimeoutMs` are not done here.
