# Relay anti-flood caps (2026-12-16, loopback only)

Defects found by inspection of `src/peer-relay.js` (opt-in relay,
default off, no public relay deployed):

1. Only the *sender* was budgeted. N registered senders, each inside
   its own per-minute budget, could flood one destination and the
   relay's aggregate egress without bound (registrations × per-sender
   bytes). No per-destination or global forwarding cap existed.
2. Budgets lived on the registry entry: re-registration (keepalive
   `renew()`) reset the key-query counter (`keyCount` was not carried
   over), and socket close / lease expiry deleted the entry, so a
   reconnect inside the same minute reset the send budget too.

Pre-registered criteria (`test/relay-anti-flood-caps.test.js`, real
loopback sockets via `createBootstrapNode`, defaults otherwise
unchanged):

1. Per-destination inbound cap: with `maxInboundMessagesPerMinute: 2`,
   two senders deliver to C; a third sender (inside its own budget)
   is refused `rate-limited`; delivery to a different destination
   still succeeds (cap is per-destination, not a global lockout).
2. Global cap: with `maxGlobalMessagesPerMinute: 2`, two deliveries
   to different destinations succeed; the third is `rate-limited`
   even though sender and destination budgets allow it.
3. Byte caps bind the same way (inbound bytes), not only counts.
4. Budget persistence: with `maxMessagesPerMinute: 1`, A sends once,
   closes its session, re-registers on a fresh socket inside the
   window, and its next send is `rate-limited`; likewise an encrypted
   send's key query is not refunded by re-registration (second
   session's key lookup is `rate-limited`, fail-closed, no plaintext
   downgrade).
5. Honest path unaffected: existing `test/peer-relay.test.js` and
   `test/relay-e2e-selection.test.js` pass unchanged; relay stays
   opt-in/default-off, no public bootstrap/relay, mTLS untouched.

Design: new operator options `maxInboundMessagesPerMinute`,
`maxInboundBytesPerMinute`, `maxGlobalMessagesPerMinute`,
`maxGlobalBytesPerMinute`; defaults are fixed multiples of the
per-sender caps (inbound 4×, global 16×) so aggregate egress is
bounded regardless of registration count. Sender/key/inbound
counters move to a bounded per-identity budget map retained until
their minute windows expire (pruned on registration; a full map
refuses *new* identities `relay-full`, fail-closed, existing
registrations unaffected). All three budgets are checked before
replay-accept/forward and charged together on the forward attempt;
refusals share the `rate-limited` reason. Invalid-envelope attempts
remain bounded by the transport's pre-verification budgets, not
charged here. Identity creation is still free: caps bound one
relay's egress and one destination's inbound, not Sybil share.
