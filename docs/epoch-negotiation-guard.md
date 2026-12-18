# Epoch negotiation guard (opt-in, unwired)

`EpochNegotiationGuard` owns version/capability negotiation for the
epoch plane, with anti-downgrade pinning. Default off
(`enabled: false`), unwired, no timers; default behavior and wire are
unchanged.

## Why

Every queued epoch slice adds an optional, opt-in feature (SACK
blocks, delayed ACK, session tickets, return-routability cookies,
path validation, …) and the epoch-cell wire pins magic/version v1 —
but nothing owns how two peers agree on a version and a capability
set, or notices when that agreement gets weaker. Without this, a
peer, or a middlebox stripping hello fields, can silently force the
weakest common denominator — an old version, or a session without
capabilities both sides actually support — and every other guard
then runs in its degraded mode without anyone deciding that. The
pending-handshake guard binds an attempt to peer+epoch but
negotiates nothing; the epoch-acceptance guard decides which epochs
a receiver accepts, not which features a session runs; key-usage
takes the negotiated parameters as a caller contract.

## Semantics

- **Disabled** (default): `negotiate` returns `{status:'disabled'}`
  and holds no state; `forgetPeer`/`prune` throw.
- **Local profile** (constructor): `localVersions` (1–16 unique
  integers 1–255), `minVersion` selection floor (local versions
  below it are implemented but never selected; a floor above the
  highest local version throws), `localCapabilities` and
  `requiredCapabilities` (subset of local; a session without a
  required capability is refused, never silently degraded).
  Capability names are `[a-z0-9][a-z0-9-]{0,31}`, at most 64. The
  profile is copied defensively.
- **`negotiate(peerId, epoch, offer, nowMs)`** validates the offer
  strictly (exact keys; duplicate-free versions/capabilities;
  `criticalCapabilities` a subset of `capabilities`;
  `transcriptHash` lowercase sha256 hex of the caller's handshake
  transcript). Invalid input throws, mutating nothing. Denials, in
  checked order: `unknown-critical-capability` (must-understand
  capability we do not implement — ignoring it would be a silent
  semantic downgrade), `no-common-version`, `below-min-version`,
  `missing-required-capability`, `epoch-regression` (epoch below
  the pinned epoch — replaying an old hello must not reset the
  pin), `downgrade-version`, `capability-stripped`,
  `pin-table-full`. Selection is deterministic: highest common
  version, sorted capability intersection.
- **Pinning**: success pins `{version, selected capabilities,
  epoch}` per peer until `nowMs + pinTtlMs` (default 7 days).
  Equal-or-better selections refresh/upgrade the pin; denials never
  mutate, refresh or lower it. Only pin expiry (swept before bounds
  are checked) or explicit `forgetPeer()` (operator reset) lets a
  peer come back weaker. The table is bounded (`maxPinnedPeers`,
  default 1024) and fails closed: a new peer at capacity is denied
  rather than evicting someone else's pin, because eviction would
  reopen exactly the downgrade window pinning closes.
- **Binding**: success returns `binding`, a sha256 over a
  length-prefixed canonical encoding of peer, epoch, both profiles,
  the offer, the selection and the caller's `transcriptHash` (offer
  field order does not matter; any input/selection change changes
  it). The caller **must** authenticate this binding inside the
  handshake (finished MAC / signature over it, alongside the
  transcript) — that makes first-contact stripping detectable;
  pinning covers subsequent contacts even if a caller skips it.
- Clock regression and invalid inputs throw, mutating nothing.
  `snapshot()` is counts only: no peer IDs, capability names or
  bindings.

## Non-claims

This guard authenticates nobody: `peerId` must already be an
authenticated identity (genesis session / mTLS), or pinning is
per-claimed-name only. It parses no wire frames, generates no
randomness, and persists nothing — pins die with the process, so
after a restart the first contact is unpinned (the transcript
binding still applies). A peer that legitimately disables an
optional capability is denied until pin expiry or `forgetPeer`;
that friction is the fail-closed point, not a bug. No
WAN/NAT/public-network claim; evidence is local and synthetic. The
external 72h canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
