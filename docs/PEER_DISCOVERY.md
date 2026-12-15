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

NAT, honestly: there is NO hole punching and NO relay in this slice.
TCP simultaneous-open is not attempted. What exists: (a) an
outbound-only node behind NAT joins and transfers by dialing out and
simply omits `selfAnnouncement` instead of announcing a private
endpoint; (b) `classifyReachability()` / `dialPeer()` report
`direct`, `private-endpoint`, `identity-mismatch`, or
`unreachable-relay-required` -- a peer that cannot be dialed directly
is reported as needing a relay/public endpoint, never silently
treated as reachable. Relay (with bandwidth/privacy limits) and any
hole-punching transport remain future, separately gated work.
Public (non-loopback) endpoints still require mutual TLS in the
transport; loopback tests use the explicit `allowPrivateAddresses`
opt-in and prove nothing about real NATs.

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

## Not claimed

No deployed public bootstrap list or operator, no NAT
traversal/hole punching, no relay, no multi-operator deployment, no
eclipse proof under a real adversary with many subnets and introducers,
no certificate issuance/CA operation. Loopback tests prove none of
these; launch checklist items stay open.

Baseline note (recorded 2026-12-15, definitions from 2026-12-11):
Zion's architecture baseline is voucher-based admission, distributed
state, and distributed restoration. Reed-Solomon erasure coding and
this discovery/bootstrap layer are evolutions in service of that
baseline, not replacements for it; recovering the baseline does not
authorize architectural changes that contradict it.
