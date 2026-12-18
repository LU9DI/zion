# Zion N1–N4 netns/netem + external 72h canary (zero cost)

Two layers, so nothing waits on two extra physical PCs:

1. **Now, free:** N1–N4 in 3 network namespaces + `tc netem` on one
   `ubuntu-latest` runner (`.github/workflows/netns-netem.yml`,
   `scripts/netns-netem.mjs`). Kernel-level delay/loss/duplicate/
   reorder/partition with fragment recovery. Best verdict is
   `pass-with-restrictions`: one host proves no distinct host, ISP,
   NAT or jurisdiction.
2. **Later, on Lucas approval:** external 72h canary on 3 real hosts
   in distinct networks (below). Muse creates no account and
   touches no card/billing; deploy commands are ready to run.

## Profiles (pre-registered)

| stage | profile | full | CI-scaled |
|---|---|---|---|
| N1 clean LAN | no qdisc | 3 min | 20 s |
| N2 WAN intercontinental | `delay 120ms 30ms loss 1%` | 10 min | 40 s |
| N3 mobile degraded | `delay 200ms 80ms loss 5% duplicate 1% reorder 2%` | 10 min | 40 s |
| N4 churn/partition | node 3 `loss 100%`, then restore N2 | 45 s | 15 s |

Blocking gate, fixed before measuring: **0 corrupted bytes** and
**100% fragment recovery after N4** in every stage, partition
actually observed, error rate ≤1% outside N4, cost US$ 0. Evidence
is the `evidence_manifest/v1` JSON artifact of the run
(`netns-netem-manifest.json`); regenerate, do not quote from here.
Run full profile via workflow_dispatch `full=true`, or locally:
`sudo node scripts/netns-netem.mjs --full --out manifest.json`
(cleanup of namespaces/bridge always runs).

## External 72h canary hosts (Lucas gate, not launched)

- Node 1: Lucas PC, residential ISP.
- Node 2: Oracle Cloud Always Free (ARM, budget alert at R$0).
- Node 3: GCP e2-micro Always Free (check external IPv4/egress
  beyond free quota first) **or** a phone on 4G/5G, distinct ASN,
  for a shorter external run before any permanent cloud node.

Ready-to-run per host, only after Lucas approves hosts/cost/CA/TTL:

```bash
git clone <zion-repo> && cd zion && git checkout <approved-sha>
node --version   # >= 20
# node identity/CA material arrives out-of-band from Lucas; never in git
ZION_CANARY_NODE=<1|2|3> ZION_CANARY_PEERS=<ip1,ip2,ip3> \
  node scripts/netns-node.mjs serve 4711
# hourly ledger + evidence_manifest/v1 per existing canary tooling;
# abort on any cost > 0, corrupted byte, or unrecovered fragment
```

No account creation, card, billing change or deploy happens without
Lucas approving that exact step.
