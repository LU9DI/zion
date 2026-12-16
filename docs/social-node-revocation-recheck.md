# Social node revocation re-check + tombstones (pre-registered criteria)

Gap: `SocialMessageNode` authorized sender/recipient once, then verified
and enqueued with no re-check: revocation/withdrawal (or directory
deletion) landing during the authorizer/verify awaits still delivered.
No tombstone input existed, so an operator-revoked identity kept
sending/reading/acking whenever authorizers/session still admitted it.
Also `verifyEnvelope` was not awaited: an async verifier returning
`false` was a truthy Promise and bypassed signature checking.

Scope: loopback/unit-proven, opt-in/default-off, defaults unchanged
when no tombstones supplied and authorizers stay admitting.

Criteria (test: `test/social-node-revocation-recheck.test.js`):
1. `revokedIdentityIds` (array snapshot or live `Set`, malformed =>
   `TypeError`) tombstones sender and recipient on POST /messages
   (403, nothing enqueued), winning over admitting authorizers;
   tombstoned recipient cannot list or ack.
2. Withdrawal during verification (authorizer admits, then refuses on
   re-check; or tombstone lands in live Set during verify) => 403,
   nothing enqueued. Same re-check before inbox list and ack.
3. Async `verifyEnvelope` resolving `false` => 400 invalid_signature;
   resolving `true` still delivers.
4. No tombstones/admitting authorizers = unchanged (existing social
   node suites pass).
