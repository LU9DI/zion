# Gossip forward scheduler authorizer + revocation (pre-registered criteria)

Gap (after `docs/peer-storage-authorizer.md`): `GossipForwardScheduler`
itself has no admission gate. Mesh-level gating covers only jobs
arriving through `GossipMesh`; a scheduler wired to any other caller
still lets a not-admitted origin/sender consume bounded queue slots
(global + per-origin) and token buckets, delivers copies to
not-admitted destinations, and a copy queued before revocation is
still delivered on a later `drain()`. There is no revocation
tombstone: queued copies for a revoked peer wait until deadline.

Scope: unit-proven, opt-in/default-off, no public network claim, no
wire change, behavior unchanged when `authorizePeer` is absent and no
tombstone was recorded. Synchronous exact-`true` contract as
elsewhere; `false`/non-`true`/Promise/throw fail closed. Wiring is
the operator's: `new GossipForwardScheduler({ ..., authorizePeer:
id => controller.isAdmitted(id) })` (e.g. via mesh `forwardBudget`).
The gate covers the event origin, the transport-authenticated sender
(when a valid node id), and every destination. A not-admitted
origin/sender drops the whole job pre-queue (no queue slot, no
bucket, no delivery); not-admitted destinations are removed
pre-queue, and a job left with none is dropped the same way.
Admission is re-checked at `drain()` before any bucket is keyed or
`deliver` is called, so an authorizer flip or revocation while a job
waits in the queue delivers nothing. The tombstone is in-memory (as
in the other authorizer slices); `revokePeer` also purges queued
jobs from that origin/sender and queued copies to that destination
immediately. Token buckets are kept, so revocation cannot reset
them. Drops are counted as `droppedNotAdmitted` in `snapshot()`.

Criteria registered before implementation
(test: `test/gossip-forward-scheduler-authorizer.test.js`):

1. A not-admitted origin or sender consumes no queue slot and no
   bucket: with `maxQueuedJobs: 1` and zero rate, its job is dropped
   (`droppedNotAdmitted`, `pendingJobs` 0) and an admitted job behind
   it still queues; a not-admitted destination receives no copy and
   creates no per-peer bucket, while an admitted destination of the
   same job is still served.
2. Revocation wins mid-queue: a job queued under zero rate, then
   `revokePeer` on its destination (authorizer still returning
   `true`), is purged immediately and a later affordable `drain()`
   delivers nothing; likewise `revokePeer` on the origin purges the
   whole queued job. An authorizer flip while queued also delivers
   nothing on drain and frees the queue slot.
3. Fail-closed authorizer (throw / non-`true` / Promise) queues and
   delivers nothing; a non-function `authorizePeer` throws
   `TypeError`; admitted peers and no-authorizer schedulers behave
   as before (existing suite passes unmodified).
