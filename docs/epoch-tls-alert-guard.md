# EpochTlsAlertGuard (opt-in, unwired, default off)

TLS 1.3 alert discipline for the epoch plane, RFC 8446 §6/§6.1
spirit. One instance per connection. Disabled (the default) it
admits everything and records nothing, so default/wire behavior
is unchanged. No timers, clock, or RNG.

## Caller reports (wire order)

- `noteAlert({direction, level, description, protectionLevel,
  handshakeComplete})` — direction `sent|received`, level
  1=warning / 2=fatal, numeric AlertDescription code,
  protection `plaintext|handshake|early|application`.
- `noteData({direction, bytes})` — application-data records.
- `noteTransportClose({clean})` — final transport close;
  `clean:true` claims an orderly, non-truncated close.

Options (all boolean): `enabled` (default false),
`allowLegacyDescriptions` (false), `allowUserCanceled` (true),
`requireEncryptedAlerts` (false).

## Rules

- Level binding: `close_notify` (0) and `user_canceled` (90)
  are warning; all other descriptions are fatal.
- Unknown description codes denied; legacy/reserved codes
  (21, 30, 60, 100) denied unless explicitly allowed.
- Protection: pre-handshake-completion alerts are `plaintext`
  or `handshake` (never `early`/`application`); after
  completion only `application`. Reported completion may not
  regress. `requireEncryptedAlerts` also forbids `plaintext`.
- A fatal alert ends everything: no further alert or data.
- After `close_notify` in one direction, only the peer's
  answering `close_notify` is admitted; data may still flow
  from the peer until its own `close_notify` (half-close),
  never after `close_notify` in the same direction.
- `user_canceled` must be followed in the same direction by
  `close_notify`; no data after it in that direction.
- `clean:true` transport close requires a received
  `close_notify` (truncation guard); abrupt close is always
  recordable. Exactly one transport close; nothing after it.

Denials are fail-closed and unmutated (only the denials counter
moves). Invalid input shape/type throws unmutated. `reset()`
restores initial state (throws when disabled). `snapshot()`
exposes counts/flags only, never a description code.

## Limits

Verdict only: parses no wire, decrypts nothing, sends no
alert. The caller must report real wire events and abort on
denial. Not QUIC CONNECTION_CLOSE, not Finished/key-schedule.
No WAN/NAT claim; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring (`enabled:true` in the
handshake/record path) is a separate later decision.
