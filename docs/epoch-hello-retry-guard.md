# EpochHelloRetryGuard (opt-in, unwired)

Client-side HelloRetryRequest discipline for the epoch plane, in the
spirit of RFC 8446 §4.1.4 (carried into the QUIC handshake by
RFC 9001). `enabled` defaults to `false`; nothing is wired, no timers,
no clock, no RNG, default/wire behavior unchanged.

## Why

A server may answer the first ClientHello with a HelloRetryRequest
(HRR) asking for a key share in a different group and/or a cookie
echo, but the retry is tightly constrained. Negotiation (night42)
agrees version/capabilities, pending-handshake (night40) binds an
attempt to peer+epoch, retry (night65) validates QUIC Retry packets —
none owns the HRR state machine, so a second HRR, a group the client
never offered, or a cipher swapped after the retry would pass every
other guard.

## Semantics

One instance per handshake attempt. The caller reports `begin(...)`
(first ClientHello: offered groups, key-share groups, cipher suites),
`noteHelloRetry({selectedGroup, cookieBytes, cipherSuite})`
(`selectedGroup: null` = cookie-only), `noteSecondClientHello(...)`,
and `noteServerHello({selectedGroup, cipherSuite})`.

Fail-closed, unmutated denials: `already-begun`, `not-begun`,
`second-hello-retry`, `hello-retry-after-server-hello`,
`empty-hello-retry` (no group and no cookie), `cipher-not-offered`,
`group-not-offered`, `group-already-shared` (selected group already
had a key share), `cookie-too-large` (above `maxCookieBytes`,
default 4096), `no-retry-pending`, `offered-groups-changed`,
`key-share-mismatch` (second hello must carry exactly the selected
group's share, or the original shares unchanged for a cookie-only
retry), `cookie-mismatch`, `server-hello-before-retry-hello`,
`cipher-changed-after-retry`, `group-changed-after-retry`,
`group-without-key-share`, `already-completed`. Invalid shape throws
unmutated; `reset()` throws when disabled; `snapshot()` exposes
counts/flags only, no group/cipher identifiers. Disabled admits
everything and records nothing.

## Caller contract and limits

Report the real authenticated transcript values and the cookie length
only (never the cookie bytes); abort the handshake on any denial. The
guard parses no wire, holds no keys, verifies no MAC/signature.
No WAN/NAT claim; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
