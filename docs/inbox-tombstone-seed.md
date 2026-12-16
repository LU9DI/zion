# Inbox tombstone seed (opt-in, default off)

`SocialMessageInbox` was the last social layer without a revocation
seed: node and session authority refuse revoked identities, but the
durable queue itself would keep and re-serve persisted envelopes
from/to a revoked identity after restart, and accept new ones when
used without the node's guard.

Criteria: optional `revokedIdentityIds` (array snapshot copied, or
live Set referenced; <=4096 ids, each 1-128 chars without CR/LF/NUL,
same bound as node/session seeds) wins over queue admission:
`enqueue` refuses revoked sender/recipient with 403
`sender_forbidden`/`recipient_forbidden` before any slot/quota/
duplicate handling, re-checked inside the serialized mutation so a
live add landing while queued on the write chain wins; `init`
validates persisted records (fail-closed on corruption) then purges
tombstoned ones from memory and disk; `list` hides tombstoned
recipient/sender on live add, and prune drops them so the next
mutation persists the purge. Invalid/oversized/non-collection seeds
throw TypeError at construction. Absent = previous behavior exactly.
No wire change, no default-on.
