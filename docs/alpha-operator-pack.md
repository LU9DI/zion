# Closed-alpha operator pack: 3 hosts (preparation, no deployment)

Preparation for a closed alpha on 3 public hosts + NAT clients,
measured locally by `npm run alpha:stress` (Sybil/eclipse, rho,
fallback decisions, pack preflight) and `npm run testnet3` (live
3 public-profile + 2 NAT processes, churn, kill-switch, availability).
Nothing here deploys, binds a public address, spends, or defines a
CA, host, provider, or operator: those remain Lucas decisions, and
the synthetic pack in the CLI is explicitly not a deployment.

## Pack shape (validated by `validateAlphaOperatorPack`)

Exactly 3 hosts, each a public IP literal (hostname, private,
loopback, and TEST-NET placeholders are refused, so a template can
never validate as deployable), in distinct subnets (/24 or /64),
distinct providers, and distinct regions — provider correlation
(rho) is a deployment property: at rho=0.9 the simulated
all-providers-down probability is ~50x the independent case
(`docs/testnet3-harness.md`), so same-provider hosts silently spend
the diversity the 3-host shape exists to buy. Exactly one host is
`bootstrap+relay`, the others `bootstrap`. The pack also pins the
operator nodeId, a trust-sequence plan whose kill-switch sequence
exceeds the initial sequence, and metric gates
(`minAvailability`, `maxReconnectMs`, `requireAuthRefusal: true`).

Per host, the operator supplies (out of band, never in this repo):
node identity, mTLS material with the `zion:node:<nodeId>` binding
from the chosen CA/issuer, the signed bootstrap manifest (2 seeds,
distinct subnets), the signed trust manifest (allowlist including
the NAT clients, relay list, revocations, TTL at most 7 days), and
the pinned operator id. The public-network profile
(`docs/public-network-profile.md`) refuses construction if any of
that is missing or downgraded; relay and peer discovery stay opt-in.

## Measured gates before any host is touched

- Sybil/eclipse (200 fresh identities, 2 honest bootstrap seeds
  booked first): same-/24 flood accepts 4 (subnet cap), distinct
  subnets via one introducer accepts 32 (introducer cap), fully
  distributed Sybil (distinct subnets and introducers) accepts
  200/200 under caps alone and fills the dial list — caps are not
  the alpha boundary. With the trust-manifest allowlist as the
  book's authorizer, the same distributed flood accepts 0/200
  (`not-admitted`, before slot accounting) and both honest seeds
  are retained. A closed alpha therefore runs allowlist-first;
  opening discovery to untrusted identities re-opens the 200/200
  number and is a separate decision.
- NAT: no hole punching is implemented and none is attempted.
  `decideDeliveryPath` sends inbound-verified endpoints direct and
  every other classification (outbound-only, endpoint-dependent
  mapping, private-observed, probe-failed) to relay, or fail-closed
  with no relay. The harness measures the chain: inbound direct to
  a NAT endpoint 0/2, decision `relay-fallback`, relay delivery
  35/35 encrypted.
- Churn: SIGKILL of a public node and of the relay node, restart
  with the same identity, rejoin/re-register, direct and relay
  recovery; direct delivery continues while the relay is down.
  This exposed a real bug: a sender caching the recipient's relay
  E2E advertisement for 30 s sealed to the dead session key after
  the recipient restarted, the relay reported success, and the
  message was silently dropped. The relay now refuses
  `recipient-key-stale` before replay/budget charging and the
  sender invalidates its cache and retries once, resealed to the
  current verified key.
- Kill-switch: an empty-trusted manifest cannot be created and a
  public transport refuses an empty allowlist, so the shutdown
  manifest is `trusted=[operator]`, `relay=[]`, every peer revoked,
  hot-applied at a higher sequence. Sessions of revoked peers drop,
  relay registration is refused, and construction with the
  kill-switch manifest fails closed (bootstrap seeds untrusted), so
  a restart stays shut until the operator issues a successor.
  Revocations are one-way in-process; lifting the kill-switch is a
  restart with a newer sequence-pinned manifest.
- Metrics: availability over non-chaos authenticated dials,
  reconnection time kill-to-authenticated-dial (node and relay),
  and authentication accounting where stranger refusals are counted
  separately and never averaged into a success rate. The harness
  report carries all three; the pack's metric gates are the alpha
  acceptance thresholds the operator sets before launch.

## Operator sequence (when Lucas authorizes hosts/CA)

1. Fill the pack with the 3 chosen hosts/providers/regions and run
   the preflight; any problem stops the launch.
2. Issue identities/certificates, sign bootstrap + trust manifests
   (sequence = plan initial), distribute out of band.
3. Start the relay host first, then the other two; verify join,
   handshake, direct, relay, and NAT-client relay delivery against
   the metric gates before admitting any alpha client.
4. Renew trust manifests before TTL expiry (expiry fails closed);
   persist the highest applied sequence per host as the restart pin.
5. Incident: hot-apply the kill-switch manifest (plan sequence) on
   every host; verify post-kill dials and relay registrations are
   refused; only then investigate.

The 72h canary gate (accelerated local equivalent with churn,
revocation, and stranger probes during the soak, plus the external
72h plan and thresholds) is `docs/canary-72h.md`.

Still open and not claimed here: real NAT/CGNAT and WAN behavior,
hole punching, public bootstrap diversity beyond 3 hosts,
certificate issuance/rotation operations, and any default-on public
mode. Loopback and simulated addressing prove the protocol and
governance paths, not internet deployment.
