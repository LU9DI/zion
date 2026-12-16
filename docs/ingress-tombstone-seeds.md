# Ingress tombstone seeds (opt-in, default off)

Next authorizePeer/tombstone surface: the three ingress modules that had
runtime `revokePeer` but no construction-time `revokedNodeIds` seed, unlike
gossip-mesh/fetch/replica slices — `GossipForwardScheduler`, `PeerBook`
(peer-discovery) and `P2PBootstrapCoordinator`. An operator restarting with
a persisted revocation list previously had to replay `revokePeer` per id
(bootstrap: only for configured peers) and could race first use.

Criteria: optional `revokedNodeIds` (array snapshot copied, or live Set
referenced so external mutation revokes mid-operation; <=4096 ids, each
valid in the module's id format) tombstones win over an exact-true
`authorizePeer` at every existing admission re-check: scheduler
origin/sender/destination pre-slot, PeerBook announcement `revoked`
pre-slot + `admits`/`isRevoked`/prune, bootstrap peer never dialed.
Invalid/oversized/non-collection seeds throw TypeError at construction
(fail-closed, no partial admission). Absent = previous behavior exactly.
No wire change, no default-on.
