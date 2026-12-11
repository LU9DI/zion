# Experimental peer storage protocol

This module is an integration step for local testing, not a public-network release.

## Flow

1. The owner encrypts data into a REAC1 envelope and computes SHA-256 over the complete envelope.
2. The sender creates a time-bounded `STORE_REQUEST` bound to the intended storage node, digest, and envelope byte count.
3. `PeerStorageService.sendStoreChunk()` splits the envelope into bounded base64 segments. Each frame is signed by the sender's Ed25519 identity.
4. The receiving service bounds transfer count and buffered bytes, checks consistent segment metadata, validates the envelope magic and digest, then persists the opaque bytes.
5. Only after persistence does the receiver send a signed `STORE_RECEIPT`. The sender validates it with `ReplicaReceiptTracker`.
6. `GET_CHUNK` requests the opaque envelope; the requester checks the returned digest before handing it to the owner's decryption layer.

## Guarantees and non-guarantees

- Storage nodes do not need the content-encryption key and do not decrypt the envelope.
- Signatures authenticate the peer identity and prevent undetected message modification. They do not prove the peer keeps the data after sending a receipt.
- A digest detects corruption only when the expected digest comes from a trusted manifest or request.
- The storage quota in `OpaqueReplicaStore` is application-level and currently serialized within one instance. It is not an OS-enforced quota and is not robust against a malicious process running as the same OS user.
- TCP messages are signed but the transport is not encrypted at the connection layer. Keep the listener on loopback and do not expose it to the internet.
- Peer discovery, NAT traversal, connection encryption, durable receipt tracking, proof-of-retrievability, repair orchestration, and verified Windows/macOS resource enforcement are not implemented.


## Capacity exhaustion (v0.15.0)

When the local replica quota has no room for a new unique envelope, the receiver responds with a signed `STORE_REJECTED` payload containing the matching `requestId`, `chunkId`, `code: CAPACITY_EXHAUSTED`, and a non-negative `availableBytes` estimate. The coordinator accepts this only from the node and for the chunk/request it is waiting on, marks the attempt as failed, and tries another ranked eligible node if available. This is not an eviction command; existing data is not discarded to make room.

## Fair-share transfer and read limits

`PeerStorageService` bounds each authenticated peer to a share of the global
transfer pool: by default at most half of `maxTransfers` concurrent partial
transfers and half of `maxBufferedBytes` buffered bytes per peer
(`maxTransfersPerPeer` / `maxBufferedBytesPerPeer`), so one peer holding
partial transfers until the TTL cannot starve the others. Serving `GET_CHUNK`
is likewise bounded: at most `maxConcurrentGets` reads in flight (half per
peer by default, `maxConcurrentGetsPerPeer`) and a per-peer token bucket of
served bytes (`getByteBudgetPerPeerPerMinute`, default 128 MiB/minute with a
one-minute burst; `0` disables it). The budget is charged from the stored
chunk size before the chunk is read when the store supports `chunkSize()`.
These are in-process, per-identity limits: they do not stop Sybil identities
or replace OS bandwidth quotas, and owners running higher per-peer
parallelism than the defaults must raise the per-peer caps together with the
global ones.

## MANIFEST operations

The protocol validator accepts `MANIFEST` only with the closed signed-manifest
v1 schema (exact fields, at most 4096 chunk descriptors, no duplicate chunk
ids, `totalBytes` equal to the chunk sum). That check is shape-only: it does
not verify the manifest signature or authorize its claimed owner, and there
is currently no `MANIFEST` handler in `src/`. A future handler must verify
the signature with `verifySignedManifest()` and apply its own authorization
before trusting any chunk id from a manifest; hashes alone do not prove who
authorized it. `verifySignedManifest()` enforces the same closed v1 schema
(exact manifest/chunk fields, unknown fields rejected even when owner-signed),
pins the owner key to Ed25519, and requires a canonical base64 64-byte
signature with bounded PEM/signature text, matching the peer envelope
verifier. A deterministic public vector lives in
`signed-manifest-v1-test-vectors.json` (exercised by
`test/signed-manifest-test-vectors.test.js`, including a seeded adversarial
mutation sweep); the seed there is a public test-only value.
