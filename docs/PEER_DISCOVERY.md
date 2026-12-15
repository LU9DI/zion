# Zion — signed peer discovery (bootstrap / peer exchange)

Status: opt-in, pre-launch. A node that knows ONE bootstrap peer can
learn other peers without any central directory: every peer signs its
own announcement (nodeId + IP-literal endpoint + expiry, Ed25519), and
peers exchange announcements they hold (`PEER_ANNOUNCE`,
`PEER_EXCHANGE_REQUEST`, `PEER_EXCHANGE_RESPONSE`). Relaying needs no
trust in the relay — the announcement signature travels with it, and
the receiving node's peer book decides locally what to keep.

## Pre-registered gate (written before implementation, 2026-12-15)

1. E2E: A knows only bootstrap B; B knows C. A exchanges with B,
   learns C, dials C directly and fetches a chunk byte-identical.
2. Rejected 100% in tests: tampered endpoint, forged signature,
   expired announcement, stale rollback to an older endpoint,
   hostname (non-IP-literal) endpoint, private/reserved address
   (unless the operator opts in with `allowPrivateAddresses`).
3. Sybil/eclipse bounds under flood: 200 announcements from one /24
   via one introducer accept at most `maxPerSubnet` (default 4);
   200 across distinct /24s via one introducer accept at most
   `maxPerIntroducer` (default 32); the book never exceeds
   `maxPeers` (default 256) and a full book rejects newcomers
   instead of evicting known peers.
4. Selection diversity: `select()` round-robins across subnets, so
   one subnet cannot fill a dial list while others are available.
5. Wire opt-in: default transport refuses discovery frames;
   `allowPeerDiscovery: true` required on both ends.

## Design rules

- Endpoints are IP literals only (no DNS names): a peer-supplied
  hostname is a rebinding/SSRF vector. Private, loopback, link-local
  and reserved ranges are refused by default; LAN/loopback operation
  is an explicit operator opt-in.
- Announcements live at most 1 hour; a newer announcement from the
  same node replaces the old one, an older/equal conflicting one is
  a rollback and is refused.
- Bootstrap/direct seeds are operator-chosen, so they are exempt
  from the per-subnet/per-introducer caps (not from signature,
  expiry, address policy, or `maxPeers`).
- Identity creation is still free: these caps BOUND one actor's
  share of a peer book and of any dial list; they do not make
  Sybil identities expensive. Admission vouchers / contribution
  proofs remain the layer for that.

## Bootstrap join and NAT (2026-12-15)

`src/bootstrap-join.js` (`createBootstrapNode`) wires discovery to the
live transport: the node's transport answers `PEER_EXCHANGE_REQUEST`
from its own book, books `PEER_ANNOUNCE` under the caps, auto-replies
`PONG`, and forwards all other frames to the application handler.
Pre-registered gate, all in `test/bootstrap-join.test.js`:

1. Fresh A knowing only bootstrap B (B's book seeded with C) joins,
   learns C into its `PeerBook`, dials C, and fetches a chunk
   byte-identical over that socket.
2. Fail closed: a bootstrap announcement pointing at an impostor
   endpoint (answers as a different identity) teaches A nothing; a
   dead bootstrap falls back to the next seed; an unsolicited
   `PEER_EXCHANGE_RESPONSE` never populates the book. Only the dialed
   bootstrap, answering A's requestId as its announced identity, may
   populate the book via `join()` (learned peers still enter as `pex`
   under the Sybil caps).
3. Dialing a discovered peer proves identity before transfer: fresh
   nonce `PING`, signed `PONG` echo from the announced nodeId on the
   same socket; mismatch/timeout destroys the socket.

NAT, honestly: there is NO hole punching. TCP simultaneous-open is
not attempted. What exists: (a) an outbound-only node behind NAT
joins and transfers by dialing out and simply omits
`selfAnnouncement` instead of announcing a private endpoint;
(b) `classifyReachability()` / `dialPeer()` report `direct`,
`private-endpoint`, `identity-mismatch`, or
`unreachable-relay-required` -- a peer that cannot be dialed directly
is reported as needing a relay/public endpoint, never silently
treated as reachable; (c) the opt-in relay below. Any hole-punching
transport remains future, separately gated work. Public
(non-loopback) endpoints still require mutual TLS in the transport;
loopback tests use the explicit `allowPrivateAddresses` opt-in and
prove nothing about real NATs.

## Relay for outbound-only nodes (2026-12-15)

`src/peer-relay.js`, wired into `createBootstrapNode` via
`relayOptions` (null = off, the default) + `onRelayMessage`; wire
types are opt-in on the transport (`allowRelay`, both ends). A
reachable node with `relayOptions: { serve: true }` accepts
registrations; outbound-only nodes `registerWithRelay(announcement)`
(identity-verified dial first) and keep the outbound socket alive
with half-lease renewal. `openPeerChannel()` tries direct dial first
and only then falls back to a relay session, reporting
`via: 'relay'` / `reachability: 'relay'`, never `direct`.
Pre-registered gate, all in `test/peer-relay.test.js`:

1. E2E loopback: A and C never listen; both register with relay R
   and exchange signed payloads both ways (40 KiB chunk byte-identical
   by hash); after C leaves, sends return `not-registered`.
2. No open relay / no forgery: unregistered sender, envelope signed
   by another identity, envelope bound to a different destination,
   nested control-plane payload (`RELAY_*`/`PEER_*`/handshake), and
   replayed envelope are all refused at the relay; an unsolicited
   `RELAY_DELIVER` (not on the recipient's registered socket from the
   relay identity it dialed) is dropped even with a valid envelope.
3. Bounds: registration cap (`relay-full`), per-sender
   messages/bytes-per-minute budget (`rate-limited`), envelope size
   cap, lease expiry frees the slot and `renew()` re-registers.
4. Default off: no `relayOptions` = `registerWithRelay` throws and
   the transport destroys sockets speaking relay frames.

### Relay E2E encryption (2026-12-15)

`session.send()` now seals by default. Each registration mints a
fresh X25519 keypair (plus ML-KEM-768 when the runtime supports it)
and advertises the public half in an advertisement signed by the node
identity; the relay stores/serves it (`RELAY_KEY_QUERY`, own bounded
budget, registered senders only) but cannot forge or substitute it --
the sender verifies signature, nodeId binding and expiry, so the
relay's only move is withholding, and withholding fails closed
(`e2e-key-unavailable`), never a plaintext downgrade. Payload + inner
type are padded to a size bucket (1/4/16/64 KiB) and sealed with
ephemeral X25519 [+ ML-KEM-768] -> HKDF-SHA-256 -> AES-256-GCM, AAD
binding protocol/suite/from/to/recipient-key; the outer signed
envelope still lets the relay check sender/destination/freshness/
replay/size without reading content. Deliveries report
`encrypted`/`suite`; `relayOptions: { requireE2E: true }` drops
plaintext deliveries, and `send(..., { encrypt: false })` is the only
(explicit) plaintext path, kept for compatibility. Gate:
`test/relay-e2e-selection.test.js` (relay-blind wire bytes, tamper and
plaintext-to-requireE2E dropped, substituted/expired advertisement
rejected, fail-closed send, hybrid suite when supported).

### Relay selection and failover (2026-12-15)

`src/relay-selection.js` + `registerWithRelayPool(candidates)`:
candidates are signed announcements (optionally with `introducedBy`);
selection excludes self/expired/private endpoints, dedupes by nodeId,
caps per-/24-subnet (default 1) and per-introducer (default 2) so one
neighbourhood or introducer cannot fill the failover set, demotes
relays in failure cooldown (exponential backoff, EWMA latency), and
breaks ties with a locally seeded hash so the order is not predictable
from the candidate list. `diversityOk: false` is reported when the set
cannot span the minimum distinct subnets -- never silently claimed.
Failover tries each selected relay at most once, bounded by
`maxAttempts`, records health, and returns every attempt.

Trust limits, honestly: the relay cannot forge, retarget, read sealed
payloads, or substitute a recipient key -- but it still sees who
talks to whom, timing, and padded size (metadata-graph hiding needs
onion routing; future work). Session keys are kept until
advertisement expiry, so forward secrecy holds only after expiry and
pruning, and JS cannot guarantee key erasure. No store-and-forward:
offline/expired destinations are refused, never queued. Identity
creation is free, so caps/selection bound one actor's share and
spread trust; they do not make relay abuse or Sybil relays expensive
-- voucher admission remains that layer. No payment or public relay
deployment exists; all of the above is loopback-proven only, not a
public-network claim.

### Relay discovery (2026-12-15)

`src/relay-discovery.js`: a serving relay signs a capability
announcement (`zion-relay-announcement-v1`, `serve`/`requireE2E`)
bound to its own signed peer announcement and expiring no later than
it; anyone may carry it, nobody can forge, retarget, or extend it.
Opt-in via `relayDiscoveryOptions` on `createBootstrapNode` (default
off; discovery alone never enables serving/registering, and mTLS/relay
defaults are unchanged). Wire frames `RELAY_DISCOVERY_ANNOUNCE/
REQUEST/RESPONSE` ride the `allowPeerDiscovery` opt-in; `join()` asks
the identity-verified bootstrap on the same socket (solicited
response only, failure never fails the join) and a serving node
announces itself on join / answers requests with its own announcement
first (`setSelfRelayAnnouncement`, renewable). Learned relays enter a
`RelayBook` under anti-Sybil/eclipse caps (default 64 total, 2 per
/24, 8 per introducer; operator entries cap-exempt, never
signature/expiry/address exempt; full book rejects newcomers, stale
rollback/conflict refused). `registerWithDiscoveredRelays()` feeds
book candidates (optionally `requireE2E` only) into the existing
diversity-capped selection/failover/health. Gate:
`test/relay-discovery.test.js` (tamper/forgery/expiry/private
rejected, flood caps, selection diversity, E2E loopback: A/C know
only bootstrap B, learn relay R through B, register via discovered
set, exchange sealed payload; `diversityOk: false` on one loopback
subnet, reported). Limits: caps bound share, identity creation is
still free (vouchers remain that layer); a discovered relay can
withhold/refuse and still sees the metadata graph; announcements are
only as fresh as their expiry (no revocation gossip); loopback only.

## Signed bootstrap manifest and mTLS identity binding (2026-12-15)

`src/bootstrap-manifest.js` is the distributable seed list: an operator
identity pinned out of band signs 1..8 individually peer-signed
announcements bound to one networkId, expiring within 7 days.
`joinFromManifest` verifies fail-closed (pin, network, expiry, operator
signature, each announcement, no duplicate nodeIds; subnet diversity
reported and optionally required) before dialing anything. The operator
can withhold/stale the list but cannot forge a peer announcement.

`src/tls-identity.js` + opt-in `requireTlsIdentityBinding` bind the mTLS
principal to the nodeId: certificates carry URI SAN `zion:node:<nodeId>`
(or CN=nodeId); own material is assessed at startup (validity window,
key match, binding; `use`/`rotate-soon`/`rotate-now` for rotation), and
each frame's signing nodeId must equal the peer certificate binding.
Default off; CA-only mTLS behavior is unchanged.

`src/bootstrap-key-lifecycle.js` adds operator key rotation/revocation
on top of the pin: a transition dual-signed by predecessor and
successor (network-bound, sequenced, linear from the pin, bounded
overlap where both may sign) lets `joinFromManifest`
(`operatorTransitions`) accept successor-signed manifests from an old
pin; a revocation (`operatorRevocations`) signed by the revoked key or
an ancestor kills that key and all descendants, fail-closed, with
recovery only via a new out-of-band pin. Clients that never receive
the transition/revocation objects cannot learn of them -- distribution
is the operator's job; no revocation gossip is implemented.

### NAT probe: observed endpoint + dial-back (2026-12-15)

`src/nat-probe.js` + `probeNat(seeds, {listenPort, wantDialback})`:
a node asks 1..8 signature-checked bootstraps what source endpoint
they observe; each must answer as its announced identity on the
solicited socket. Serving is opt-in (`natProbeOptions`, default off;
mTLS/relay defaults unchanged) and rides the `allowPeerDiscovery`
wire opt-in. With `wantDialback`, the bootstrap dials
observed-host:`listenPort` -- the host always comes from its own
socket, the request schema has no host field -- and requires a PONG
from the requester identity. Dial-back guards: per-identity/host
cooldown, concurrency cap, privileged ports refused, private observed
hosts refused unless the operator already allows private addresses.
Classification is honest: `inbound-verified` (only path to a
`candidateEndpoint`; nothing is announced/booked automatically, the
caller decides), `outbound-only-relay-required` (dial-back failed),
`endpoint-dependent-mapping-relay-required` (observed host/port differ
across bootstraps -- a symmetric-NAT-like hint, not a proof),
`private-observed`, `observed-untested`, `probe-failed`;
`privateObserved`/`mappingConsistent` are reported, never hidden.
Gate: `test/nat-probe.test.js` (loopback dial-back verified then
dialed by a third node, failure, default-off silence, multi-bootstrap
+ dead seed, guards, SSRF-inexpressible schema).

`announceFromNatProbe()` (explicit call; probing alone still announces
nothing) closes the loop: it signs/installs a self-announcement for
the candidate endpoint only from the node's own closure-held verified
probe, only while that proof is fresh (`maxProbeAgeMs`, default
15 min), with announcement expiry capped at the end of the freshness
window, and refuses a private/reserved candidate unless the operator
already allows private addresses. `join()` then offers it; a later
failed dial-back probe or an expired proof withdraws a
probe-installed announcement (an operator-supplied
`selfAnnouncement` is never touched). Re-probe to renew. This still
proves inbound reachability only at probe time from that bootstrap,
not durable public reachability. Limits: no hole
punching/STUN/TURN, no port-mapping (UPnP/PCP), a verified dial-back
proves inbound reachability only at that moment from that bootstrap,
and loopback tests prove no public reachability.

## Not claimed

No deployed public bootstrap list or operator, no NAT
traversal/hole punching (opt-in observed-endpoint/dial-back probe
only, loopback-proven), no public/deployed relay (loopback-proven
opt-in relay + signed relay discovery only), no
multi-operator deployment, no
eclipse proof under a real adversary with many subnets and introducers,
no certificate issuance/CA operation. Loopback tests prove none of
these; launch checklist items stay open.

Baseline note (recorded 2026-12-15, definitions from 2026-12-11):
Zion's architecture baseline is voucher-based admission, distributed
state, and distributed restoration. Reed-Solomon erasure coding and
this discovery/bootstrap layer are evolutions in service of that
baseline, not replacements for it; recovering the baseline does not
authorize architectural changes that contradict it.
