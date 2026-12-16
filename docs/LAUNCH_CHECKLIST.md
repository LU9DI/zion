# Zion — install, use, and launch checklist

Status: pre-launch. This checklist records what is verified and what
still blocks a public launch; it is not a launch announcement.

## Install and verify (local)

Requires Node.js 20+ (Rust stable only for the storage sidecar):

```sh
npm ci
npm run check        # syntax check, all JS modules
npm test             # full suite; Postgres/Rust integration skip
                     # unless ZION_POSTGRES_TEST_URL / sidecar set
npm run demo
npm run client:demo  # encrypted upload/download round-trip, local
npm run cloud:preview  # UI preview at http://127.0.0.1:4173 (demo data)
```

What this proves: encrypted chunk storage primitives, fair-share
quota logic, content-safety screening/quarantine, signed witness
recovery, and bounded peer transport behave as tested on this
revision. Locally verified: two real nodes over loopback TCP exchange have/want
probes (duplicate = 0 data frames), transfer a wanted chunk with a
verified receipt, fetch it back, and propagate a signed content
revocation that applies only where the operator trusts the revoker
(`test/live-two-node.test.js`; opt-in `allowHaveWant` /
`allowContentRevocation` on transport and service, off by default).
What it does not prove: a live public network. There is
no validated libp2p/Kademlia deployment, bootstrap network, or NAT
traversal yet; the cloud UI is a preview, not a connected service.

Signed peer discovery now exists opt-in (`allowPeerDiscovery`,
`docs/PEER_DISCOVERY.md`): A knowing only bootstrap B learns C via
peer exchange, dials C and fetches a chunk; announcements are
self-signed, IP-literal only, private ranges refused by default, and
per-subnet/per-introducer/book caps bound a 200-announcement Sybil
flood to 4 (one /24) / 32 (one introducer) accepted. Optional
`authorizePeer` (voucher admission, sync exact-true, fail-closed)
gates booking before slot accounting and purges revoked peers on
next use; `revokePeer` tombstones manually
(`docs/discovery-admission-authorizer.md`), dialing re-checks it
before any direct dial or relay fallback
(`docs/peer-dial-authorizer.md`), and inbound frames from a
not-admitted/tombstoned peer are dropped silently -- no PONG,
exchange answer, announce, NAT-probe or application delivery, with
the tombstone also winning outbound over a per-call authorizer
(`docs/peer-inbound-authorizer.md`), and the opt-in gossip mesh
gates attach, inbound sender/origin and every delivery the same way
(`docs/gossip-mesh-authorizer.md`), and the opt-in parallel chunk
fetcher never asks a not-admitted/revoked peer -- no wanted-chunkId
leak, no worker-slot consumption, revocation stops new dispatch
(`docs/parallel-fetch-authorizer.md`), and the opt-in gossip
event store refuses not-admitted/revoked origins (and peer-*
subjects) pre-slot, with `revokeOrigin` purging recorded hints
(`docs/gossip-relay-authorizer.md`), and opt-in DHT provider
discovery drops not-admitted/revoked providers pre-slot (no
multiaddr scan, mid-scan revocation honored)
(`docs/dht-provider-authorizer.md`), and replication (hence
replica maintenance and the erasure wire) never sends the envelope
to a not-admitted/revoked peer -- no replica-slot consumption,
send-time re-check, receipt after mid-send revocation discarded
(`docs/replication-authorizer.md`), and replica recovery never
asks a not-admitted/revoked peer -- no candidate-slot consumption,
dispatch-time re-check, envelope from a peer revoked mid-fetch
discarded unpersisted (`docs/replica-recovery-authorizer.md`), and
replica reconciliation never asks a not-admitted/revoked peer -- no
check-slot consumption, no fabricated observation, mid-fetch
revocation never recorded verified
(`docs/replica-reconciliation-authorizer.md`), and erasure
placement/repair never stores a shard on or fetches one from a
not-admitted/revoked peer -- no failure-domain slot consumption,
store-dispatch re-check, revoked holder counted missing and
replaced (`docs/erasure-placement-authorizer.md`), and replica
maintenance never uses a not-admitted/revoked peer as source or
destination -- no candidate-slot consumption, revoked holder stops
counting toward the target, receipt after mid-replicate revocation
not merged (`docs/replica-maintenance-authorizer.md`), and storage
audit sessions never issue to a not-admitted/revoked peer -- no
pending-slot consumption, verify-time re-check before signature/
Merkle work, revoke purges pending sessions persisted
(`docs/storage-audit-authorizer.md`), and the peer storage service
drops not-admitted/revoked STORE/GET/HAVE frames silently -- no
transfer slot, budget, or store read -- refuses outbound
fetch/store/probe pre-frame, and revoke purges in-flight transfers
and rejects pending gets/probes (`docs/peer-storage-authorizer.md`),
and the gossip forward scheduler drops not-admitted/revoked
origin/sender jobs pre-queue and never delivers a queued copy to a
revoked destination (`docs/gossip-forward-scheduler-authorizer.md`),
and the replica placement planner never ranks a not-admitted/revoked
node into a placement or failure-domain slot
(`docs/replica-scheduler-authorizer.md`);
`RelayBook` mirrors it
via `authorizeRelay`/`revokeRelay`
(`docs/relay-discovery-authorizer.md`), and selection/failover/
registration re-check it before dialing
(`docs/relay-selection-authorizer.md`). That is the
discovery mechanism only -- no public bootstrap list or NAT traversal.
Bootstrap join is now wired to the transport (`src/bootstrap-join.js`,
`test/bootstrap-join.test.js`): a fresh node joins via operator seeds,
populates its peer book only from the dialed bootstrap answering as
its announced identity, identity-verifies discovered peers by
PING/PONG before transfer, and reports undialable peers as
`unreachable-relay-required`. Still no hole punching; an
outbound-only (behind-NAT) node dials out and announces nothing.
Opt-in relay now exists (`src/peer-relay.js`, `test/peer-relay.test.js`):
two outbound-only nodes that never listen exchange signed,
destination-bound envelopes via an operator-chosen reachable relay
(registration cap, per-sender bandwidth budget, lease/renewal, no
store-and-forward, replay/forgery refused; per-destination inbound
and global egress caps plus budgets that survive re-registration/
reconnect in-window, `docs/relay-anti-flood-caps.md`; optional
`authorizeRegistration` gate enforces operator/voucher admission
before slot allocation, with immediate revocation,
`docs/relay-registration-admission.md`). Sends are E2E-sealed by
default (per-session X25519 + ML-KEM-768 hybrid when supported,
signed key advertisement the relay cannot substitute, bucket
padding, fail-closed) and relay selection/failover is diversity-capped
(`src/relay-selection.js`, `test/relay-e2e-selection.test.js`), and
relays are discoverable through signed capability announcements under
anti-Sybil caps feeding that selection (`src/relay-discovery.js`,
`test/relay-discovery.test.js`, opt-in, default off). The
relay still sees who talks to whom; no public relay is deployed and
nothing here is proven beyond loopback. Opt-in NAT probe now exists
(`src/nat-probe.js`, `probeNat`, `test/nat-probe.test.js`): a node
learns its bootstrap-observed endpoint and, only after a verified
dial-back, a candidate endpoint it may choose to announce via the
explicit `announceFromNatProbe()` (fresh proof only, expiry capped at
the proof's freshness window, private candidate refused without the
operator opt-in, failed re-probe withdraws it); failure classifies
`outbound-only-relay-required`. No hole punching, no auto-announce,
loopback-proven only.
Baseline (definitions from 2026-12-11, recorded 2026-12-15): voucher
admission, distributed state, distributed restoration; Reed-Solomon
and discovery are evolutions of that baseline, not replacements.
Next steps (recorded, not done): full chaos test (kill/revoke/
rebuild across processes), NAT/public bootstrap. mTLS 3-node flow with
opt-in rotation/revocation landed loopback-only
(`docs/mtls-lifecycle.md`, `test/mtls-3node-lifecycle.test.js`);
production issuance and revocation distribution remain open below and
mTLS is still not the default. Parser fuzzing beyond the seeded
mutation harness landed for the raw wire path (loopback, legacy
transport; `docs/parser-fuzz-wire.md`, `test/parser-fuzz-wire.test.js`):
garbage/truncated/bit-flipped/oversized frames never dispatch and the
server closes the socket, honest frames still dispatch after each batch. Erasure coding
primitive landed (`src/erasure-coding.js`, Reed-Solomon k=10/n=20,
`docs/ERASURE_CODING.md`): any 10 of 20 shards reconstruct a ciphertext
envelope (E2E test loses 9 shard dirs + corrupts 1, then decrypts);
shard placement in distinct failure domains, catalog shard-set metadata,
and repair-by-reconstruction landed (`src/erasure-placement-service.js`,
E2E test loses 9 holders + corrupts 1, repairs all 10 onto fresh domains);
shard store/fetch is wired into the peer wire protocol
(`src/erasure-wire.js` via `ReplicationCoordinator.erasureWire()`, shards
as opaque blobs over STORE_CHUNK/GET_CHUNK with receipts, quota/fair-share
and revocation enforcement; live 31-holder loopback E2E in
`test/erasure-wire.test.js` places 20, loses 10, reconstructs, repairs,
and fails closed after revocation on 11 holders). Loopback only -- not a
public-network durability claim.
Testnet3 harness landed (`docs/testnet3-harness.md`,
`npm run testnet3`): public profile validated for 3 nodes, then
3 public + 2 NAT processes live on loopback with join/handshake/
direct/relay/NAT/revocation measured, 72 accelerated soak epochs,
and provider-correlation (rho)/eclipse stress numbers. It exposed
and fixed two official-mode breaks (dial before genesis handshake
authentication; relay frames refused by the official validator).
Loopback/simulated NAT only -- no public deployment, CA, host, or
operator is defined; those remain owner decisions below.
Alpha preparation (`docs/alpha-operator-pack.md`, `npm run
alpha:stress`): Sybil/eclipse shapes measured on the real PeerBook
(caps accept 4 same-/24 and 32 one-introducer of 200, a fully
distributed Sybil accepts 200/200 under caps alone, and 0/200 with
the trust-manifest allowlist as authorizer), NAT direct-to-relay
fallback with no hole punching attempted, node/relay SIGKILL churn
with reconnection measured, an operator kill-switch manifest
(trusted=[operator], relay empty, all peers revoked, hot-applied;
construction with it fails closed), availability/authentication
metrics, and a fail-closed 3-host operator-pack preflight (distinct
subnets/providers/regions, one relay host, sequence plan, metric
gates). Churn exposed and fixed a stale relay E2E key cache that
silently dropped messages after a recipient restart
(`recipient-key-stale` refusal + one resealed retry). Still no
public deployment, CA, host, or operator; those remain owner
decisions below.
Canary 72h gate (`docs/canary-72h.md`): accelerated local soak now
injects faults during the 72 epochs (stranger probes 0/12 admitted,
node churn at epoch 24 recovered, admitted peer revoked at epoch 48
with post-revoke dials 0/2) against explicit criteria (control-plane
availability 108/108, reconnection max 947 ms local, zero
unauthenticated admitted). The external 72h canary plan (3 hosts,
private CA, hourly manifest re-issue, H24 revocation / H48 churn /
H72 kill-switch drills, abort criteria) is ready for the owner
decision; nothing public was deployed or spent.
Threat model: `docs/THREAT_MODEL.md`; vulnerability disclosure:
`SECURITY.md`. Crypto uses standard libraries only (Node/OpenSSL
Ed25519, AES-256-GCM, X25519/ML-KEM) -- no home-grown primitives.

## Launch checklist

- [ ] CI (`validate`) green on the release candidate commit,
      including real PostgreSQL integration and Rust sidecar tests
- [x] README states production gates honestly (no live-network,
      durability, or anonymity claim without evidence)
- [ ] Final license chosen and `LICENSE` added (owner decision;
      intentionally deferred, none applied yet)
- [ ] Live network: bootstrap peers, NAT traversal, and multi-operator
      deployment independently verified
- [ ] mTLS certificate issuance/rotation/revocation lifecycle
- [ ] Key lifecycle: rotation, recovery, and file-key sharing UX
- [ ] OS-level quotas (CPU/memory/disk/bandwidth) enforced, not only
      application-level accounting
- [ ] Sybil/eclipse/DDoS defenses validated under adversarial load
- [x] Default witness policy decided 2026-12-15: n=21/k=12, opt-in,
      reversible (`docs/WITNESS_DEFAULT_POLICY.md`)
- [ ] Security review of the exact release revision; release manifest
      signed (`npm run manifest:sign`)
- [ ] Version bump, changelog entry, and tagged release — only on
      explicit owner order

Until the unchecked items close, do not expose a public network or
store the only copy of important files on Zion.
