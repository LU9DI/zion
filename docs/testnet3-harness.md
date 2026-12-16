# Testnet3 harness: 3 public-profile nodes + 2 NAT clients (local)

Measurable milestone toward a closed alpha on 3 VPS + 2 NAT clients,
without deploying anything: `npm run testnet3` validates the
fail-closed public-network profile for 3 nodes and then runs those 3
nodes plus 2 NAT clients as 5 separate local processes, measuring
join, handshake, direct delivery, relay delivery, NAT behavior and
relay fallback, node/relay churn (SIGKILL + restart), Sybil/eclipse
pressure, the operator kill-switch, availability/reconnection/
authentication metrics, revocation, stranger refusal, an
accelerated 72-epoch soak, and correlated provider-failure (rho)
stress. See `docs/alpha-operator-pack.md` for the 3-host pack these
numbers gate. Exit code is
non-zero if any gate fails; the report is JSON.

```sh
npm run testnet3   # defaults: 5 handshake rounds/pair, 30 direct +
                   # 30 relay messages/pair-flow, 72 soak epochs
node scripts/testnet3.mjs --handshake-rounds=2 --soak-epochs=3
```

## What runs

- Ephemeral operator, genesis, CA and per-node certificates
  (`zion:node:<nodeId>` SAN) in a tmp dir, deleted on exit; identity
  and TLS private keys reach child processes over stdin only, never
  argv or disk. Requires `openssl` (same as the profile tests).
- Profile phase: `validatePublicNetworkProfile` for each of the 3
  public nodes with public addresses in 3 distinct /24s, signed
  bootstrap manifest (2 seeds/node, subnet diversity 2), signed trust
  manifest (allowlist incl. the 2 NAT clients, relay list,
  revocation seed), relay opt-in. A sequence-2 trust manifest
  revoking node-c is also validated for node-a.
- Live phase: 5 child processes (`scripts/testnet3-node.mjs`) on
  loopback mirroring the profile's forced safeguards — official
  genesis, mTLS identity binding, trust-manifest allowlist and
  revocations, subnet rate tier, relay allowlist + E2E. Node-b
  serves relay; NAT clients d/e join via b, dial out, register with
  the relay, and exchange relayed E2E messages; inbound direct dial
  to a NAT-announced endpoint hits a dropping gateway (no port
  forwarding) and must fail.
- Soak: 72 epochs (1 simulated hour each: handshake + 2 direct +
  1 relay, fresh sockets) run back-to-back, with faults injected
  during it (stranger probes, node-c SIGKILL/restart at epoch 24,
  admitted canary peer revoked at epoch 48) against explicit canary
  criteria — see `docs/canary-72h.md`. This measures per-epoch
  success under reconnect churn — including the unauthenticated rate
  tier throttling handshake floods (capacity 16, refill 5/s per
  identity) — not 72 h of wall-clock ageing.
- Rho/eclipse stress: deterministic Gaussian-copula simulation,
  3 providers (one node each), marginal down probability 0.1/epoch,
  20,000 trials per rho in {0, 0.3, 0.6, 0.9}. Eclipse reads off the
  same rig: 2 seeds on 2 providers/subnets, so one compromised or
  failed provider holds at most half the seed set and cannot eclipse
  a node; isolation needs both seed providers down.

Churn also exposed a relay bug, now fixed: a sender caching the
recipient's E2E advertisement (30 s) sealed to the dead session key
after the recipient restarted; the relay reported success and the
message was silently dropped. The relay now refuses
`recipient-key-stale` before replay/budget charging and the sender
invalidates its cache and retries once resealed to the current
verified key (`test/alpha-stress.test.js`).

## Gaps this harness exposed and fixed

Running the public profile live for the first time found two
official-mode breaks that construction-only tests could not see:

1. `bootstrap-join` dialed and sent PING/exchange immediately after
   TLS connect, before the genesis handshake authenticated, and
   `send()` refused every frame. `PeerTransport.waitAuthenticated`
   now exists and join/dial/probe/dial-back await it.
2. The official protocol-operation validator had no `RELAY_*`
   schemas, so official mode refused every relay frame as
   `unsupported-operation` — a public-profile relay could never
   serve. Closed shape-only schemas were added; signature,
   admission, replay and budget checks remain in `peer-relay.js`.

## Measured run (2026-12-16, this repo, loopback, 1 KiB payloads; latencies are load-sensitive on one host)

| Metric | Result |
|---|---|
| Public profile validated | 3/3, bootstrap subnets/node = 2 |
| Join | 3/3 |
| Handshake (6 directed pairs × 5) | 30/30, median 12.5 ms, p95 400 ms (unauthenticated rate tier) |
| Direct delivery | 180/180, latency median 9 ms, p95 19 ms |
| Relay a→c via b | 30/30 received, 30/30 encrypted, median 4 ms |
| NAT clients | join 2/2, outbound dial 4/4, inbound direct 0/2, relay d→e 30/30 encrypted |
| Soak 72 epochs | dial 72/72, direct 144, relay 72, wall 27.8 s (≈9,333× acceleration) |
| Canary criteria (during soak) | control plane 108/108, churn@24 recovered 244 ms, revocation@48 post-dials 0/2, stranger probes 0/12 admitted, direct/relay 66.7%/33.3% |
| Stranger (valid cert, untrusted+revoked) | admitted 0/3 |
| Revocation of node-c | post-revoke dials 0/3, trust-manifest seq 2 validated |
| NAT fallback chain | direct 0/2, decision relay-fallback (no hole punch attempted), relay 35/35 encrypted |
| Churn node-c SIGKILL+restart | dead dial 0/1, rejoin ok, redial 2/2, relay recovered, reconnect 701 ms |
| Churn relay SIGKILL+restart | direct during relay loss 2/2, re-registrations 2/2, relay recovered, reconnect 835 ms |
| Sybil flood 200 (2 honest seeds first) | same-/24: 4 accepted; 1 introducer: 32; distributed caps-only: 200; distributed + allowlist: 0, honest retained 2/2 in all shapes |
| Kill-switch (trusted=[operator], relay=[], all revoked, seq 3) | hot-applied, relay registration refused, construction with it refused, live post-kill dials 0/2; empty-trusted manifest refused at creation |
| Availability / auth | 110/110 non-chaos dials (1.0), reconnect median 768 ms p95 835 ms, auth 30 successes + 3 refusals, 0 unaccounted |

Rho stress (down prob. 0.1/provider/epoch, 20,000 trials):

| rho | empirical rho | P(all 3 providers down) | P(≥2 up) | P(node isolated, both seeds down) |
|---|---|---|---|---|
| 0 | 0.005 | 0.0011 | 0.972 | 0.010 |
| 0.3 | 0.131 | 0.0065 | 0.949 | 0.021 |
| 0.6 | 0.324 | 0.0220 | 0.927 | 0.038 |
| 0.9 | 0.647 | 0.0546 | 0.908 | 0.067 |

Reading: at rho=0.9 the all-down probability is ~50× the
independent case and node isolation ~6.6× — provider diversity only
pays if failures are actually uncorrelated, which is a deployment
property (distinct providers/regions/ASNs), not a code property.

## Delta from a public alpha (honest list)

- Live bind/dial on 127.0.0.1: the profile refuses loopback/private
  binds by design, so public addresses exist only in the signed
  bootstrap manifest. No public socket is opened.
- NAT is simulated addressing (inbound drop), not real NAT/CGNAT,
  hole punching, or mapping expiry.
- Ephemeral CA/operator/genesis and a no-op integrity guard; single
  host, so no WAN latency or live subnet diversity.
- The 72 h soak is accelerated epochs, not wall-clock ageing of
  leases, certificates, or manifests.

Blockers that remain operator (Lucas) decisions: CA/issuer for
`zion:node:<nodeId>` bindings, the 3 public hosts/domains and
operator pin, bootstrap/relay governance, and whether public mode
ever becomes a default. Nothing here deploys or spends.
