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
(`netns-netem-manifest.json`), judged by the same porteira as every
other run kind: `validateEvidenceManifest` with
`runKind: 'netns-netem'` (zero cost exactly, registered profiles only,
ledger == metrics.stages, config/ledger/metrics artifact hashes
recomputed from the bound sections, `licenseSpdx: null`, forced
restrictions — ceiling is `pass-with-restrictions`, never `pass`).
The consolidated N1–N4 record bound to the PR #245 merge SHA and
input hashes lives in
`docs/evidence-manifest-n1-n4-consolidated.json` (per-stage rows stay
in the workflow artifact; they are never fabricated into prose).
The harness validates its own manifest before exiting, so a green
workflow run is a validated manifest, not just a green script.
Run full profile via workflow_dispatch `full=true`, or locally:
`sudo node scripts/netns-netem.mjs --full --out manifest.json`
(cleanup of namespaces/bridge always runs).

## External 72h canary: approval packet (Lucas gate, NOT launched)

Nothing here creates an account, registers a card, spends, or deploys.
Zero cost is the default (`budgetCapUsd: 0`); the US$ 60 hard ceiling
only enters with Lucas approving the exact amount, provider and
window. Any card/upgrade/charge demand on the zero route = stop
(kill criterion 10), never pay to keep a host alive.

Proposed topology (3 distinct networks, 72h):

| node | host | network | target cost | confirm before H0 |
|---|---|---|---|---|
| 1 | Lucas PC | residential ISP | 0 | on for 72h, NAT/IP, firewall peer port only to nodes 2–3 |
| 2 | Oracle Always Free | Oracle cloud | 0 | account already exists? signup may demand a card; capacity/region; idle reclaim |
| 3a | GCP e2-micro free tier | Google cloud | 0 | account already exists? signup may demand a card; eligible region; external IPv4/egress may leave the free quota |
| 3b | phone on 4G/5G (alternative to 3a) | mobile carrier, distinct ASN | 0 | battery, data, carrier NAT; shorter run or declared restriction |

If Oracle/GCP require a card to open the account and Lucas does not
approve that exact step, the zero route is PC + phone + a volunteer
machine in a third network, or the canary waits. Diversity is never
relaxed to fit a free tier.

CA and identity: root CA **offline**, off all 3 hosts, in Lucas
custody; SHA-256 fingerprint recorded in the authorization before
H0; per-host leaf >= 96h delivered out-of-band (never in git/chat);
renewal started >= 24h before expiry; revocation via trust manifest;
suspected root compromise = total kill + new CA for any rerun.

Kill criteria (response <= 15 min, kill-switch then shut down;
evidence is never retroactively "fixed"): unauthenticated admission
>= 1; accepted manifest rollback; availability < 0.99 over a rolling
6h window; suspected host compromise; suspected CA compromise;
cost > 0 on the zero route (or > approved cap on a paid route);
secret in log/evidence; `corruptedBytes > 0`; unrecovered fragment
after a drill; machine owner revokes consent; card/upgrade demanded
to keep a host alive. Full thresholds/drills: `docs/canary-runbook.md`,
`docs/external-canary-72h.md`, `docs/canary-evidence-ledger.md`.

**Do not expose `scripts/netns-node.mjs` externally.** It is an
unauthenticated fragment probe for namespaces on one host (binds
`0.0.0.0`, no peer identity); it is not the canary node. The external
canary runs the authenticated relay-first node from the runbook,
peer port firewalled to the other two hosts, health loopback-only
via tunnel, hourly ledger 0..71, manifest re-issue <= 45 min.

Per host, only after approval (placeholders, nothing executed):

```bash
git clone <zion-repo> zion-canary && cd zion-canary
git checkout <approved-full-sha>   # frozen, clean tree
node --version                     # >= 20
# identity/CA leaf arrives out-of-band; never via git/chat
# start the authenticated canary node per docs/canary-runbook.md with
# the approved runId, peers = the other two hosts, relay-first;
# record H0, hourly ledger and cumulative cost (= 0 on zero route)
```

Emergency stop per host: stop the node process, close the peer port
in the firewall, preserve logs/ledger for the final manifest.

Decisions only Lucas can make, in order: (1) topology 3a GCP vs 3b
phone and the 72h window with the PC on; (2) Oracle/GCP accounts
already exist, or approve opening one and any card registration, or
keep the no-cloud zero route; (3) strict zero vs paid cap <= US$ 60
(exact amount); (4) offline CA root custody + fingerprint for the
authorization; (5) frozen canary SHA + runId; (6) license —
`licenseSpdx` stays `null` until the final dual-license decision.
