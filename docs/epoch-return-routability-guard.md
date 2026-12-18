# Epoch return-routability guard (opt-in, unwired)

`EpochReturnRoutabilityGuard` issues and verifies stateless
return-routability cookies for the epoch plane: proof that an endpoint
can receive at the address it claims, obtained **before** any per-peer
state is allocated. Default off (`enabled: false`), unwired, no timers;
default behavior and wire are unchanged.

## Why

Every queued epoch guard starts after state exists: the
pending-handshake table allocates a slot per attempt, the session
registry registers established peers, session tickets credential a
known returning peer, and path validation bounds sends toward a
candidate endpoint of an established peer (promotion there is the
caller's assertion — no challenge crypto). Nothing owns the pre-state
window, so a spoofed-source flood can force pending-handshake/session
allocations, and any handshake response bytes, toward victims who
never asked, until those tables fill and honest joins are denied.

This is the classic fix (QUIC Retry / DTLS HelloVerifyRequest shape):
answer the first packet with a small cookie and allocate nothing; only
a peer that echoes the cookie has shown it receives at that endpoint.
Allocate pending-handshake state only after `verify` succeeds.

## Semantics

- **Disabled** (default): `issue`/`verify` return `{status:'disabled'}`
  and hold no state; `prune`/`rotate` throw. Supplying a secret while
  disabled throws (likely wiring mistake). Enabled requires a secret of
  32–1024 bytes (string = UTF-8, or Buffer; copied defensively).
- **`issue(endpointId, epoch, nonce, nowMs)`** is stateless — it records
  nothing, however many cookies go to however many spoofed endpoints.
  `endpointId` is an opaque caller ID (1–128 chars, no control chars)
  and never appears in the cookie or snapshot. `nonce` is caller
  supplied from its own CSPRNG (16–64 chars of `[A-Za-z0-9_-]`); this
  module generates no randomness. Cookie:
  `rr1.<issuedAtMs>.<nonce>.<hmac-sha256 hex>`, MAC over a
  length-prefixed encoding binding endpoint, epoch, nonce and issue
  time. Identical inputs yield the identical cookie; nonce reuse fails
  closed via single-use rather than double-spending.
- **`verify(endpointId, epoch, cookie, nowMs)`** checks in order:
  strict shape (`malformed`, including non-canonical timestamps),
  age (`not-yet-valid`, `expired` at or after `issuedAt + cookieTtlMs`,
  default 30 s), MAC under current then previous secret with
  `timingSafeEqual` (`invalid` — wrong endpoint/epoch/tampering are
  indistinguishable), single-use (`replayed`), redeemed-cache capacity
  (`redeemed-full`). Success records only `sha256(cookie)` until the
  cookie's own expiry. Epoch binding is exact; after rollover, issue a
  fresh cookie.
- **Bounds fail closed, never evict**: at most `maxRedeemed` (default
  4096) redeemed hashes; expired ones are swept before the bound is
  checked, and a still-full cache denies rather than accept a cookie it
  cannot mark spent. `prune(nowMs)` sweeps on the caller's poll.
- **Rotation**: `previousSecret` (constructor) verifies only, so
  in-flight cookies survive a rotation; `rotate(newSecret)` demotes
  current to previous and drops the older secret — a cookie survives at
  most one rotation.
- Clock regression and invalid inputs throw, mutating nothing.
  `snapshot()` is counts only: no endpoint IDs, nonces, cookies or
  secret material.

## Non-claims

A verified cookie proves only that something at the endpoint echoed
it — not identity, not authorization, not NAT traversal. This module
does not bound the size of the caller's cookie response (keep it no
larger than the triggering packet, or the reflection problem returns),
parse wire frames, or persist across restarts (redeemed hashes die
with the process; rotate the secret on restart if re-accepting a
still-live cookie once matters). No WAN/NAT/public-network claim;
evidence is local and synthetic. The external 72h canary remains
Lucas's gate (hosts/cost/CA/genesis/TTL).
