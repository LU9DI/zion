# Session authority tombstone seed (opt-in, default off)

`SocialSessionAuthority` had runtime `revokeIdentity()` but no
construction-time seed: a restarted authority would issue challenges
and sessions for a persisted-revoked identity until the operator
replayed revocation, racing first use. Same pattern as the social
node's `revokedIdentityIds` and the peer tombstone seeds.

Criteria: optional `revokedIdentityIds` (array snapshot copied, or
live Set referenced so external mutation revokes at the next
re-check; <=4096 ids, each 1-128 chars without CR/LF/NUL, matching
`revokeIdentity`'s id bound) wins over directory admission:
`issueChallenge` refuses pre-lookup with the same
`identity_not_found` as an unknown id (no oracle, no challenge slot
consumed) and re-checks after the directory await;
`createSession` re-checks after its directory await, so a live add
landing mid-login wins over a valid proof (`INVALID_PROOF`, challenge
already consumed); `authenticateToken` refuses and purges a session
whose identity was live-added. Invalid/oversized/non-collection
seeds throw TypeError at construction (fail-closed). Absent =
previous behavior exactly. Runtime `revokeIdentity()` unchanged; a
live-Set external add takes effect at re-checks, it does not purge
pending challenges proactively. No wire change, no default-on.
