# Integrity recovery operator tombstone seed (opt-in, default off)

`IntegrityRecoveryController` was the last authorizer surface without
a tombstone: a revoked operator could still approve/install recovery
(after quarantine) if the injected authorizer adapter returned exact
true, e.g. after restart before revocation replay.

Criteria: optional `revokedOperatorIds` (array snapshot copied, or
live Set referenced; <=4096 ids, each 1-128 chars without CR/LF/NUL,
same bound as other seeds) wins over `authorizeRecovery` exact-true:
`approve` refuses pre-authorizer with the same generic refusal (no
oracle, authorizer never consulted; raw and trimmed id checked) and
re-checks post-await so a live add during authorization wins;
`install` re-checks the approved operator before and after
re-verification, failing closed (FAILED, no install/restart) on live
revocation between approval and install. Invalid seeds throw
TypeError at construction. Absent = previous behavior exactly. No
wire change, no default-on.
