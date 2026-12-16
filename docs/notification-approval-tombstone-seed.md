# Notification approval approver tombstone seed (opt-in, default off)

`NotificationRecoveryApprovalWorkflow` had no revocation surface at
all: a revoked approver could still durably record an
`authorize_manual_retry` decision bound to a case digest, and
decisions recorded before revocation kept reading as
`approvalValid: true` after restart.

Criteria: optional `revokedApproverIds` (array snapshot copied, or
live Set referenced; <=4096 ids, each non-blank, <=200 chars without
CR/LF/NUL, matching the approver bound) — `approve` refuses a seeded
approver (raw and trimmed) pre-casebook/pre-write with
`NOTIFICATION_APPROVAL_APPROVER_REVOKED`, nothing written; `read`
(and therefore `list`) returns `revoked-invalidated` /
`approvalValid: false` for decisions whose approver is seeded,
including live-Set adds after recording. Invalid seeds throw
TypeError at construction. Absent = previous behavior exactly. No
wire change, no default-on, no execution of delivery.
