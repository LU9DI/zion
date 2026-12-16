# probeNat authorizer + revocation (pre-registered criteria)

Gap (after `docs/peer-dial-authorizer.md`, which left `probeNat` out of
scope as operator-chosen, and `docs/bootstrap-coordinator-authorizer.md`):
`probeNat` dials every signature-valid bootstrap announcement with no
voucher-admission re-check and no operator-tombstone check. A bootstrap
peer that was revoked (compromised anchor) or lost admission is still
contacted, its observed-endpoint/dial-back verdict still counts, and a
verified dial-back through it can install the self-announcement
`announceFromNatProbe` offers to `join()` — reachability evidence
sourced from an identity the operator already distrusts.

Scope: opt-in/default-off, no public bootstrap/relay decision, mTLS
untouched, behavior unchanged with no authorizer and no revocation.
Synchronous authorizer by contract (as elsewhere): exact `true`
admits; `false`, non-`true` (including a Promise), or a throw fail
closed. Non-function authorizer throws `TypeError` before any dial.
`probeNat` accepts a per-call `authorizePeer` like `dialPeer`:
`undefined` uses the book's configured authorizer, a function replaces
it for that call, explicit `null` disables the voucher check for that
call (operator-chosen bootstrap outside the voucher set). Unlike
`dialPeer`'s relay-registration path, there is no second gate here, so
an operator tombstone (`book.revokePeer`) wins over every per-call
form, including `null` and an admitting function.

Criteria registered before implementation
(test: `test/probenat-authorizer.test.js`):

1. A not-admitted bootstrap is never dialed: a dead endpoint reports
   `not-admitted`, never a dial error, and an admitted live bootstrap
   in the same batch still produces an observation. A per-call
   authorizer can admit a bootstrap the book's authorizer refuses.
2. A revoked bootstrap is never dialed even when the per-call
   authorizer admits it or is explicitly `null` (tombstone wins).
3. Admission withdrawn (or revocation landing) while a probe is in
   flight discards the observation: reported `not-admitted`, no
   candidate endpoint, nothing installed for `announceFromNatProbe`.
4. Authorizer that throws / returns a Promise / returns non-`true`
   fails closed for that bootstrap only; non-function authorizer
   throws `TypeError` before any dial.
5. No authorizer + no revocation = unchanged (existing `nat-probe`
   suite passes). A probe whose bootstraps are all refused keeps the
   existing state semantics (a `wantDialback` probe with no verified
   observation withdraws a probe-installed announcement, as a failed
   dial-back already does) — flagged for GPT review.
