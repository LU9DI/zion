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

## Not claimed

No public bootstrap list, no NAT traversal/hole punching, no
multi-operator deployment, no eclipse proof under a real adversary
with many subnets and introducers. This is the minimum discovery
mechanism those steps build on; launch checklist items stay open.
