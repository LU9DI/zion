# Discovery/relay tombstone seeds (opt-in, default off)

Last runtime-only tombstone surfaces after storage seeds: the four
modules that had runtime revocation but no construction-time
`revokedNodeIds` seed — `DhtProviderDiscovery` (`revokeProvider`),
`GossipRelay` (`revokeOrigin`), `RelayBook` (`revokeRelay`) and the
relay endpoint (`revokeRegistration`). An operator restarting with a
persisted revocation list previously had to replay revocation per id
and could race first use (first DHT scan, gossip event, relay
announcement or registration).

Criteria: optional `revokedNodeIds` (array snapshot copied, or live Set
referenced so external mutation revokes at the next admission
re-check; <=4096 ids, each valid in the module's id format — provider
ids 1-256 chars no CR/LF/NUL for DHT, 64-hex node ids elsewhere, same
as the runtime revoke) tombstones win over an exact-true authorizer
(`authorizeProvider`/`authorizeOrigin`/`authorizeRelay`/
`authorizeRegistration`) at every existing admission re-check: DHT
pre-slot + return re-check (mid-scan live add drops collected
providers), gossip origin and peer-* subject pre-slot/pre-signature
and transition snapshot, RelayBook `revoked` pre-slot/all sources +
prune on use (live add purges a booked relay), relay registration
pre-slot/pre-budget, send/key-query destination checks, and a live
add landing while an async `authorizeRegistration` decision is
pending wins over its late `true`. Invalid/oversized/non-collection
seeds throw TypeError at construction (fail-closed, no partial
admission). Absent = previous behavior exactly. Runtime revocation
unchanged (still purges in-flight state immediately; a live-Set
external add takes effect at re-checks, it does not purge, and the
existing runtime capacity bounds still apply to new runtime revokes).
No wire change, no default-on.
