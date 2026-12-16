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
