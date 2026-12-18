# EpochTicketAgeGuard (opt-in, default off, unwired)

PSK ticket-age freshness discipline for the epoch plane, in
the spirit of RFC 8446 sections 4.2.11.2 and 8.2. Nothing
wires this guard yet; `enabled` defaults to `false`, in which
case every event is admitted and nothing is recorded, so
default/wire behavior is unchanged. No timers, no RNG, no
clock.

## Why

The single-use session ticket table (night39), the early-data
send window with its replay-safe flag (night57) and the PSK
binder (night83) own adjacent layers — but none owns the
ticket-age arithmetic: the client reports an obfuscated age
(claimed age in ms plus a per-ticket age-add value, modulo
2^32), and the server, which knows when it issued the ticket,
checks the de-obfuscated claim against its own observed
elapsed time. That freshness check is the anti-replay gate
for early data: a replayed hello carries a stale claimed
age, so early data may only be accepted when claim and
observation agree within a small tolerance, while the PSK
itself may still serve a full (1-RTT) handshake when they do
not. Without that owner, wiring can be talked into accepting
early data from a replayed hello, honouring a ticket past
its advertised lifetime, or misreading the modulo-2^32 wrap
as a young ticket.

## Contract

One instance per resumption attempt. Report honestly, in
wire order:

1. `noteTicketIssued({ticketLifetimeMs, ticketAgeAdd})` —
   lifetime positive and at most `maxTicketLifetimeMs`
   (default 604800000 ms = 7 days, the RFC 8446 cap);
   `ticketAgeAdd` is a uint32.
2. `noteClientHello({obfuscatedTicketAge, serverElapsedMs,
   earlyDataOffered})` — claimed age is
   `(obfuscatedTicketAge - ticketAgeAdd) mod 2^32`. A claim
   at/past the lifetime, or a server-observed elapsed time
   at/past it, is denied. Otherwise the hello is admitted
   and flagged fresh iff
   `|claimed - serverElapsedMs| <= freshnessToleranceMs`
   (default 10000, the RFC 8446 section 8.2 tolerance). A
   non-fresh hello is admitted (PSK may serve 1-RTT) but its
   early data can never be accepted.
3. `noteEarlyDataDecision({accepted})` — acceptance only
   when early data was offered and the hello was fresh;
   rejection is always admissible after the hello.

Each event is noted at most once and in order (11 denial
reasons). Denials are fail-closed and unmutated (only the
denials counter moves); invalid input shape throws
unmutated, even when disabled. `snapshot()` exposes
counts/flags only — never age-add, obfuscated or claimed
ages. `reset()` restores initial state (throws when
disabled).

## Limits

Verdict only: parses no wire, decrypts no ticket, verifies
no binder, and is not a complete anti-replay system
(single-use tickets / hello recording remain the caller's
other layers). The caller must report the observed elapsed
time honestly; fictional reports give a fictional verdict.
No WAN/NAT claim; the external 72h canary remains a separate
gate. Wiring (`enabled=true` anywhere) is a separate later
decision.
