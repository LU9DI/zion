# Peer storage authorizer + revocation (pre-registered criteria)

Gap (after `docs/storage-audit-authorizer.md`): `PeerStorageService`
itself has no admission gate. Transport-level inbound gating covers
only peers arriving through that transport; a service wired to any
other caller still lets a not-admitted/revoked peer consume bounded
transfer slots and buffered bytes with `STORE_CHUNK`, drain the GET
byte budget and read stored chunks with `GET_CHUNK`, and burn
read+hash probe budget with `HAVE_CHUNK`. Outbound, `fetchChunk` /
`sendStoreChunk` / `probePeerHas` reveal the wanted/stored chunkId to
a not-admitted peer and consume pending-request slots. There is no
revocation tombstone: a peer revoked mid-transfer keeps its buffered
slot until TTL, and a GET already reading still sends.

Scope: unit/loopback-proven, opt-in/default-off, no public network
claim, behavior unchanged when `authorizePeer` is absent and no
tombstone was recorded. Synchronous exact-`true` contract as
elsewhere; `false`/non-`true`/Promise/throw fail closed. Wiring is
the operator's: `new PeerStorageService({ ..., authorizePeer:
id => controller.isAdmitted(id) })`. Inbound frames from a
not-admitted/tombstoned peer are dropped silently (no error oracle,
no slot/budget/store-read consumption), matching the peer-inbound
posture. Outbound calls refuse with `ZION_STORAGE_NOT_ADMITTED`
before any frame, pending slot, signed store request, or probe.
Admission is re-checked after the store read in `#serveGet` (before
any frame) and before persistence/receipt in `#acceptPart`, so a
mid-operation revocation/flip sends nothing and signs no receipt
(a chunk whose `put` already committed before the flip may remain
stored; it is never receipted or served to that peer). The tombstone
is in-memory (as in the other authorizer slices); `revokePeer` also
purges that peer's in-flight transfers (freeing buffered bytes) and
rejects its pending gets/probes immediately. Byte budgets are kept,
so revocation cannot reset them.

Criteria registered before implementation
(test: `test/peer-storage-authorizer.test.js`):

1. A not-admitted peer's `STORE_CHUNK`/`GET_CHUNK`/`HAVE_CHUNK` are
   dropped silently: no transfer slot, no buffered bytes, no store
   read/hash, no budget entry, no frames; with `maxTransfers: 1` an
   admitted peer behind it is still served.
2. Outbound `fetchChunk`/`sendStoreChunk`/`sendStoreChunkIfWanted`/
   `probePeerHas` to a not-admitted peer refuse
   `ZION_STORAGE_NOT_ADMITTED` with zero frames, no pending slot,
   and `requestFactory`/`peerHas` never called (no chunkId leak).
3. Revocation wins mid-flight: `revokePeer` (authorizer still
   returning `true`) purges a partial transfer and frees its
   buffered bytes, rejects pending gets/probes, and later frames
   from that peer are dropped; an authorizer flip during the store
   read of a GET sends no frames.
4. Fail-closed authorizer (throw / non-`true` / Promise) serves and
   sends nothing; a non-function `authorizePeer` throws `TypeError`;
   admitted peers and no-authorizer services behave as before
   (existing suite passes unmodified).
