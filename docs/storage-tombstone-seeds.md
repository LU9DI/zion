# Storage tombstone seeds (opt-in, default off)

Next authorizePeer/tombstone surface after ingress seeds: the four storage
modules that had runtime `revokePeer` but no construction-time
`revokedNodeIds` seed — `PeerStorageService`, `ReplicationCoordinator`,
`StorageAuditSessions` and `ReplicaMaintenanceService`. An operator
restarting with a persisted revocation list previously had to replay
`revokePeer` per id and could race first use.

Criteria: optional `revokedNodeIds` (array snapshot copied, or live Set
referenced so external mutation revokes at the next admission re-check;
<=4096 ids, each valid in the module's peer-id format: 1-256 chars, no
CR/LF/NUL, same as `revokePeer`) tombstones win over an exact-true
`authorizePeer` at every existing admission re-check: storage
STORE/GET/HAVE + outbound fetch/store/probe, replication destination
pre-slot, audit issue/verify pre-slot/pre-verify, maintenance
source/destination/receipt-counting. A seeded audit peer's persisted
pending sessions are purged on state load. Invalid/oversized/
non-collection seeds throw TypeError at construction (fail-closed, no
partial admission). Absent = previous behavior exactly. Runtime
`revokePeer` unchanged (still purges in-flight state immediately; a
live-Set external add takes effect at re-checks, it does not purge).
No wire change, no default-on.
