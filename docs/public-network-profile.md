# Public-network profile (opt-in, fail-closed)

`src/public-network-profile.js` is the single construction path for a
public Zion node. Before it, each safeguard was a separate opt-in, so a
public deployment could omit one and still start. The profile forces them
together and refuses every downgrade at construction, before any socket
opens. It changes no default: a directly constructed `PeerTransport`
keeps loopback/`legacy` behavior exactly, and not using the profile is
the previous behavior (the profile is reversible by construction).

## Forced, not optional

- `networkMode: 'official'` with a validated `protocolGenesis` and a
  verified `integrityGuard` (official mode already required both).
- mTLS material (`tlsOptions` with only `key`/`cert`/`ca`; smuggled
  `rejectUnauthorized`/`checkServerIdentity`/`minVersion` overrides are
  refused), CA parseable and in its validity window, own certificate
  bound to the nodeId, key matching, not expired
  (`requireTlsIdentityBinding: true` forced).
- Non-empty `trustedPeerIds` allowlist (no duplicates, never the own
  nodeId).
- Public bind only: `host` must be a public IP literal — loopback,
  private, reserved, wildcard, and hostnames are refused — with an
  explicit port. NAT-fronted/private binds are not blessed by this
  profile; public reachability remains an operator deployment decision.
- Bootstrap manifest verified against `pinnedOperatorNodeId`, bound to
  this genesis (manifest `networkId` is the bare hex of the genesis
  network id), unexpired, public-addressed seeds only, and every seed
  nodeId already in `trustedPeerIds`.
- Relay is a separate opt-in (`allowRelay`, default off). When on,
  `relayNodeIds` is required, must be a subset of `trustedPeerIds`, and
  `createPublicNetworkRelayEndpoint` forces that allowlist as
  `authorizeRegistration` plus `requireE2E: true`; caller overrides are
  refused. Discovery likewise stays opt-in (`allowPeerDiscovery`,
  default off); gossip/have-want/etc. are not exposed by the profile.

Explicit `networkMode: 'legacy'`, `requireTlsIdentityBinding: false`,
unknown options, or any missing safeguard throw at construction.

## API

- `validatePublicNetworkProfile(options)` — pure validation (no socket),
  returns a frozen descriptor with no key material.
- `createPublicNetworkNode(options)` — constructs (does not listen) the
  transport; returns `{ transport, profile, relayAuthorizeRegistration }`.
  Listening, dialing bootstrap seeds, and serving relay stay explicit
  caller steps.
- `createPublicNetworkRelayEndpoint(options, relayOptions)` — relay
  endpoint under the forced allowlist/E2E rules above.

## Not decided here

No CA/issuer, host/domain, operator pin, genesis parameters, or public
default is defined or shipped. The operator supplies material and pins;
choosing the CA that asserts `zion:node:<nodeId>` bindings, the public
hosts, bootstrap/relay governance, and whether public mode ever becomes
a default are operator decisions. Loopback tests prove construction
refusals only, nothing about public-internet reachability.

## Abuse slice: revocation seeds + subnet rate tier

Anchored in the repo inventory, not a new backlog:
`pesquisa/INVENTARIO-IDEIAS-2026-12-11.md` (mTLS certificate lifecycle
incl. revocation; Sybil/eclipse/DDoS defense), the unchecked
`docs/LAUNCH_CHECKLIST.md` items for both, and `docs/THREAT_MODEL.md`
("an attacker controlling many identities can still exhaust shared
resources within configured limits"; per-subnet caps already bound
discovery Sybil floods to one /24). Combined with the Gemini/GPT
public-network direction (falsifiable handshake/rate-limit/revocation
tests):

- `revokedNodeIds` / `tlsRevokedFingerprints` are profile options,
  validated and wired into the transport at construction — no
  post-listen window where a revoked identity/certificate is still
  admitted because `revokePeer`/`revokeTlsCertificate` was not yet
  called. Own nodeId, a revoked bootstrap seed, and a revoked pinned
  operator are refused. Tombstones still win over `trustedPeerIds`.
- A per-subnet pre-verification rate tier (`subnetRateLimiter` in
  `PeerTransport`, opt-in/default-off there) is forced on by the
  profile (default capacity 512, refill 250/s; an operator limiter may
  replace the budget, disabling it is refused). Bucket key is the
  source /24 (IPv4, incl. IPv4-mapped IPv6) or /64 (IPv6) via the
  existing `classifyHost` subnet; an unidentifiable source address
  fails closed. Identity/socket rotation inside one subnet therefore
  shares one budget instead of resetting per-peer/per-socket tiers.
- A per-subnet pre-handshake cap (`maxUnauthenticatedPerSubnet` in
  `PeerTransport`, opt-in/default-off there) is forced on by the
  profile (default 8, downgrade refused): at most that many inbound
  sockets per /24|/64 may be pending TLS handshake or attached
  without a verified identity/handshake ACK. The frame-tier limiter
  above only runs after a frame arrives, so without this cap one
  subnet could fill `maxConnections` with stalled TLS handshakes
  and starve honest peers. Outbound dials never count.
- Falsifiable coverage in `test/public-network-abuse.test.js`: revoked
  trusted identity refused at genesis handshake (with admitted
  control), untrusted identity and forged frame refused, fresh
  identity from an exhausted subnet refused, and `revokePeer`
  destroying an active authenticated session plus blocking its
  re-handshake. Loopback only; no public-internet or DDoS claim —
  distributed sources across many subnets remain bounded only by the
  global tier and the unchecked launch items above.

## Anti-rollback + eclipse (signed manifest sequence)

Same inventory anchors as above (Sybil/eclipse/DDoS in
`pesquisa/INVENTARIO-IDEIAS-2026-12-11.md` and the unchecked
`docs/LAUNCH_CHECKLIST.md` item; `docs/PEER_DISCOVERY.md` already
refuses stale rollback to an older endpoint and bounds one-/24 Sybil
floods), combined with Claude's suggestion of a signed manifest with
monotonic sequence, channel binding, and rollback/eclipse tests.
Channel binding already exists in the genesis handshake (TLS exporter
material signed into handshake/ACK; covered in
`test/peer-transport.test.js` / `test/voucher-handshake-binding.test.js`),
so this slice closes the remaining manifest gaps:

- `createBootstrapManifest({ sequence })` puts an optional monotonic
  sequence inside the operator signature;
  `verifyBootstrapManifest({ minSequence })` refuses an older or
  unsequenced manifest as `manifest-rollback` (tampering with the
  sequence fails the signature). No pin = previous behavior.
- The profile makes the pin mandatory (`bootstrapMinSequence`): a
  public node cannot be rolled back to a still-unexpired manifest that
  reintroduces a removed seed. The operator persists/advances the pin
  like the operator pin itself; the descriptor reports
  `bootstrapSequence`.
- Eclipse guard: the profile forces `requireSubnetDiversity`, so a
  multi-seed manifest confined to one subnet is refused
  (`single-subnet-bootstrap`); a single seed remains allowed and is
  reported honestly via `bootstrapSubnetCount: 1`.

## Signed trust manifest (allowlist/relay/revocation governance)

Anchored in the inventory (`pesquisa/INVENTARIO-IDEIAS-2026-12-11.md`:
mTLS certificate lifecycle incl. revocation) and the still-open
`docs/mtls-lifecycle.md` item "revocation distribution/freshness
(CRL/OCSP or signed denylist gossip)". Before this slice the profile
took `trustedPeerIds`, `relayNodeIds`, `revokedNodeIds` and
`tlsRevokedFingerprints` as raw, unsigned, non-expiring options.

- `src/trust-manifest.js`: `createTrustManifest` /
  `verifyTrustManifest` — one operator-signed document carrying all
  four lists, bound to the genesis networkId, TTL at most 7 days,
  mandatory monotonic `sequence`. Relay must be a trusted subset and
  never revoked; the operator cannot revoke itself; fingerprints are
  normalized and deduplicated. Verification re-validates every list.
- The profile requires `trustManifest` + `trustMinSequence` (pin =
  highest accepted sequence; older still-unexpired manifest refused
  as rollback, so it cannot re-admit a removed peer or drop a
  revocation) and refuses the four raw list options as unknown
  options. Own nodeId trusted/revoked, revoked seed/operator, and an
  own certificate fingerprint on the denylist are refused at
  construction. Descriptor reports `trustSequence`/`trustExpiresAt`.
- Distribution is still by file/config the operator ships; this is
  not gossip, CRL/OCSP, CA issuance, or a public default. Withholding
  a newer manifest fails closed at expiry. Coverage:
  `test/trust-manifest.test.js` (tamper/rollback/expiry/wrong
  pin/network, ungoverned lists) and the profile downgrade table.

## Hot-apply (live trust manifest swap, no restart)

Before this slice a successor manifest meant reconstructing the node,
so an urgent revocation waited for a restart. `createPublicNetworkNode`
now also returns `applyTrustManifest(manifest)` and
`trustManifestState()`:

- The candidate is fully verified before anything mutates (pinned
  operator, this network, unexpired, sequence strictly greater than
  the applied one; equal is replay, older is rollback). Any refusal
  returns `{ ok: false, reason, sequence }` and the previous manifest
  keeps governing untouched. Manifests trusting/revoking the own
  nodeId, revoking the own certificate, or carrying relay ids while
  relay is disabled are refused whole.
- On success, synchronously: new revocations tombstone peers and
  certificate fingerprints and destroy their live sessions, the
  trusted allowlist is replaced (removed peers' sessions torn down,
  added peers may handshake at once), and the relay allowlist behind
  `relayAuthorizeRegistration` is replaced. Bootstrap seeds are not
  re-checked — revoking/untrusting a seed applies like any peer.
- Revocations are one-way in-process: a later manifest dropping one
  does not re-admit that peer/certificate; lifting a revocation is a
  restart with the newer manifest, still sequence-pinned.
- If the applied manifest expires with no successor, admission fails
  closed (handshakes, frames, sends, relay registration refused; a
  quiet socket is fenced on its next frame/send, not proactively
  destroyed). Applying a valid higher-sequence manifest then recovers
  without restart. Persist `trustManifestState().sequence` across
  restarts as `trustMinSequence`, or a restart rolls back to the
  construction-time pin.
- Coverage: `test/trust-manifest-hot-apply.test.js` (session drop on
  revocation/removal, relay swap, refusal table keeping prior state,
  expiry fence + recovery). Distribution is still file/config the
  operator ships; this is not gossip, CRL/OCSP, or a public default.
