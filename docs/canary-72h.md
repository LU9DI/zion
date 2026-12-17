# Canary 72h: accelerated local equivalent + external plan

Gate (Gemini): before any public alpha, a 72h canary must prove
control-plane availability, reconnection, zero unauthenticated
admissions, and churn/revocation behavior **during** the soak, not
only around it. This file records the local accelerated equivalent
(measured, loopback) and the external 72h plan ready for Lucas's
decision. Nothing here deploys, binds a public address, or spends.

## Local accelerated equivalent (`npm run testnet3`)

72 epochs, 1 simulated hour each (authenticated handshake + 2 direct
+ 1 relay, fresh sockets), back-to-back (~28 s wall, ~9,300x). Faults
are injected during the soak, mirroring the external drills:

- Stranger probe (valid CA cert, untrusted + revoked identity) every
  6 epochs: 12 attempts.
- Churn at epoch 24: SIGKILL node-c, dead dial must fail, restart
  same identity, rejoin, relay re-register, redial.
- Revocation at epoch 48: an admitted canary peer (joined and dialed
  OK pre-soak) is revoked on node-a; its next dials must fail while
  honest epochs continue.

Explicit criteria (`src/canary-criteria.js`,
`CANARY_LOCAL_THRESHOLDS`, fail-closed on missing metrics):

| Criterion | Threshold | Measured 2026-12-16 (loopback) |
|---|---|---|
| Control-plane availability (join+handshake+relay-register+soak dials, non-chaos) | ≥ 0.99 | 108/108 = 1.0 |
| Soak epoch success (dial+direct+relay per epoch) | = 1.0 | 72/72 epochs, direct 144, relay 72 |
| Reconnection (kill→authenticated dial, max of soak churn + node churn + relay churn) | ≤ 5,000 ms | 947 ms max (soak churn 244 ms) |
| Unauthenticated/stranger admitted (whole run) | = 0 | 0/15 attempts (3 pre-soak + 12 during) |
| Churn during soak recovered | required | yes (dead dial 0, rejoin+redial OK) |
| Revocation during soak effective | required | yes (pre 1/1, post 0/2, honest epochs unaffected) |
| Direct vs relay share (soak deliveries) | reported | 66.7% direct / 33.3% relay |

Report fields: `canary72h` (pass/checks/thresholds/measured) and
`soak72h.{epochsOk,strangerProbes,churnDuringSoak,
revocationDuringSoak,directShare,relayShare}`; gate `canary72h`
fails the harness exit code. Overall availability stayed 110/110
non-chaos dials with the faults interleaved.

Honest limits: acceleration compresses socket churn, not wall-clock
ageing — certificate/manifest/lease expiry, clock skew, NAT mapping
expiry, WAN loss/latency, and provider-correlated failure (rho,
`docs/testnet3-harness.md`) are **not** proven locally. That is
exactly what the external canary exists to measure; the local pass
only says the protocol/governance paths survive the drills.

## External 72h canary plan (decision: Lucas)

Prerequisites, all operator decisions, none taken here:

1. **Hosts**: 3 public hosts, distinct providers **and** regions
   (rho=0.9 makes all-down ~50x likelier; same-provider hosts spend
   the diversity). Public IP literals (profile refuses hostnames),
   distinct /24 or /64. One host `bootstrap+relay`, two `bootstrap`
   (`docs/alpha-operator-pack.md` preflight refuses anything else).
2. **CA/issuer**: certificates must carry SAN `URI:zion:node:<nodeId>`
   — a public CA will not issue that, so this is an operator private
   CA (offline root, per-host leaf, rotation = new leaf + restart,
   revocation via trust manifest). Who holds the root key and the
   operator identity key is a governance decision.
3. **Cost**: 3 small VPS x 72h prorated (hourly billing; destroy
   after) + optional domains (not required: IP literals). No other
   spend. Exact provider/price is Lucas's pick; budget cap to set
   before launch.
4. **Governance**: genesis, operator pin, bootstrap/relay allowlist,
   sequence plan incl. kill-switch sequence, who may issue a
   revocation/kill-switch manifest during the window.

Operational constraint found in preparation: signed announcements
live 1h and the rig plan refuses a bootstrap manifest outliving
them, so a 72h run needs hourly re-plan/re-issue (sequence+1,
trust hot-apply via SIGHUP, bootstrap swap = restart) **or** a
deliberate announcement-TTL change reviewed before launch. The
canary must not silently stretch TTLs to fit the calendar.

Runbook sketch (after Lucas authorizes hosts/CA/cost):

- H-1: pack preflight green; issue identities/certs/manifests;
  firewall: peer port only between the 3 hosts, health loopback
  only (read via SSH tunnel, never exposed).
- H0: start relay host, then the other two; verify join/handshake/
  direct/relay + 2 NAT clients against the criteria below before
  admitting anyone else. Record run ID on all hosts.
- Hourly: scrape `/healthz` + `/metrics` per host; re-issue
  manifests before expiry; log sequence applied per host.
- H24 drill: revoke the canary peer (trust manifest seq+1, SIGHUP);
  its dials/relay registration must fail, honest traffic unaffected.
- H48 drill: kill -9 one public node, restart same identity;
  measure kill→authenticated-dial and relay recovery.
- H72: kill-switch drill last (trusted=[operator], relay=[],
  all revoked): post-kill dials/registrations refused on every
  host; then destroy hosts and publish the report.
- Abort early on: any unauthenticated admission, any manifest
  rollback accepted, control-plane availability < 0.99 over a
  rolling 6h window, or a host compromise suspicion (kill-switch
  first, investigate after).

External acceptance thresholds (same evaluator, operator-set):
control-plane availability ≥ 0.99 over 72h non-drill attempts,
soak (hourly probe) success ≥ 0.99, reconnection ≤ 60 s,
unauthenticated admitted = 0, churn + revocation drills effective,
direct/relay share and latency/loss reported per host. A pass is
evidence for a closed alpha decision — it does not by itself make
public mode a default.

Still only Lucas: CA/root-key custody, the 3 hosts/providers/
regions and budget cap, genesis/governance, announcement-TTL
policy, and whether public mode ever becomes default.

## Controlled-failure data-plane gate (local/emulated, 2026-12-17)

The accelerated equivalent above drills the control plane; the
shaping pipeline (`docs/traffic-fingerprinting.md`) proves
fingerprint resistance fault-free. `src/canary-fault-gate.js`
(`npm run canary:fault-gate`, gate pre-registered on issue #198
before the code) closes the gap between them: 72 emulated epochs
(1 simulated hour each, compressed clock) x chat/control through
the opt-in epoch+codec pipeline into a per-direction reorder
receiver, with deterministic faults injected **during** the soak —
reorder (reverse blocks of 8 per direction), exact duplicates
(cover duplicates plus one data-cell duplicate per direction per
epoch), a corrupt data cell every 6th epoch (must reject, clean
cell still delivers), loss of a data cell every 8th epoch (stream
stalls fail-closed past the gap, retransmission recovers within
the epoch), and sender-side non-monotonic clock / invalid frame /
over-cap probes (atomic reject, queue unchanged).

Measured 2026-12-17 (deterministic, local): epochs ok 144/144
(chat+control), frames byte-exact in order 864/864, unshaped
emissions 0 (every wire cell 4096 B), partial/duplicate
deliveries 0, rejectable faults rejected 28/28, data duplicates
dropped 279/279, max buffered 2 (window 64), wire bytes per epoch
identical chat vs control under the same fault schedule
(163,840 B/epoch) despite different payload sizes. Evaluator
`evaluateCanaryFaultGate` is pure and fail-closed (missing metric
= fail), same shape as `src/canary-criteria.js`.

Honest limits: this is emulation of the shaped data plane, not
the external canary — no WAN loss/latency distribution, NAT,
certificate/manifest expiry, clock skew, or provider-correlated
failure is proven, retransmission is emulated by re-feeding the
withheld cell (no ARQ is wired into transport), and the pipeline
remains opt-in/unwired with no crypto claim. Hosts/cost/CA/
genesis/TTL for the real 72h run remain Lucas-only, unchanged.
