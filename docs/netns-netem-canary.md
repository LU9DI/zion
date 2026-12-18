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

## External canary: 100% R$0 architecture (Lucas decision, NOT launched)

No card, no Oracle/GCP account, no cloud signup at all. Three real
distinct networks/ASNs, absolute zero cost:

| node | host | network | cost | notes |
|---|---|---|---|---|
| 1 | Lucas PC | residential fiber/Wi-Fi | R$0 | listen + probe; peer port firewalled to nodes 2-3 |
| 2 | phone/device on 4G/5G, Wi-Fi OFF | mobile carrier, distinct ASN | R$0 | light script (e.g. Termux + Node); battery/data declared |
| 3 | GitHub Actions `ubuntu-latest` runner, windows <= 5h | runner network | R$0 | temporary client/relay-test only; OR a third PC on another network |

Node 3 windows respect the 6h Actions job cap (`timeout-minutes: 300`).
R$0 rule: dispatch a window only while it runs on included/free Actions
minutes with nothing billed; if a window would be charged, do not run
it — use the third-PC alternative or wait. Any card/charge demand
anywhere = stop, never pay to keep the canary alive.

### Light node script (nodes 1 and 2, also node 3 client)

`scripts/canary-zero-cost-node.mjs` — zero dependencies, no heavy
install. Dry-run by default (launches nothing); execution requires
`--execute` plus `ZION_CANARY_TOKEN` (>= 32 chars, shared out-of-band,
never committed). HMAC-authenticated messages, monotonic sequence per
session (replay refused), bounded message size, fragment SHA-256
integrity. Local JSONL log records latency, drops, reconnects with
backoff, local-address (IP) changes, and fragment integrity; after a
drop/IP change the same fragment is resent until acked (recovery).
Gate logic in `src/canary-zero-cost.js`, tests
`test/canary-zero-cost.test.js`.

```bash
# node 1 (PC) and node 2 (phone 4G/5G, Wi-Fi off) — only on Lucas go:
ZION_CANARY_TOKEN=<out-of-band> node scripts/canary-zero-cost-node.mjs \
  --execute --role=node1-pc --port=9472 --peers=<node2-host>:9472 \
  --duration-min=<window> --distinct-asns=3 \
  --out=canary-node1.jsonl --manifest-out=evidence-manifest.json
# node 2: same with --role=node2-phone
```

### Node 3 workflow specification

`docs/canary-zero-cost-workflow.yml` is the reviewed specification
(`workflow_dispatch`, `timeout-minutes: 300`, `ubuntu-latest`, node3
client/relay-test only, uploads JSONL + `evidence_manifest/v1` artifact
at the end of every window). It is intentionally NOT under
`.github/workflows/` yet: the Muse GitHub app lacks Workflows
permission, so activation is a Lucas/GPT copy step after approval.
Nothing is dispatched by this document.

### Blocking criteria (fail-closed, fixed before launch)

- `corruptedBytes == 0` — a single corrupted byte fails the run.
- Fragment recovery 100%: every fragment sent is recovered/acked,
  including resends after drops.
- Recovery after drop / 4G IP change 100%: every drill (real drop or
  IP change, plus at least one deliberate drill per node pair)
  recovers; zero drills recorded = fail (unproven, not passed).
- Unauthenticated admitted == 0; replay refused.
- Cost exactly R$0, no card used, no cloud account created.
- Three distinct ASNs attested by the operator before H0.
- Hours recorded honestly, always as two separate numbers:
  accumulated hours across windows AND longest continuous hours, with
  session count and gaps. "72h accumulated in windows" is a different
  claim from "72h continuous" and is never reported as continuous
  (`summarizeSessions` claim label enforces this; a mismatched claim
  fails the gate). Reaching 72h accumulated via <= 5h Actions windows
  takes at least 15 windows; continuous 72h requires nodes 1+2 (and a
  third PC instead of Actions) actually up for 72h unbroken.

Best possible verdict is `pass-with-restrictions` (Actions windows,
phone carrier NAT/battery, residential uptime, `licenseSpdx: null`).
Kill criteria from the previous packet still apply: unauthenticated
admission, corrupted bytes, unrecovered fragment, secret in log,
owner revokes consent, or any charge/card demand — stop first,
preserve logs, never retroactively fix evidence.

Decisions only Lucas can make: (1) launch window and node 2 device/
data plan; (2) node 3 = Actions windows vs third PC, and confirming
Actions minutes are free for this repo; (3) token custody out-of-band;
(4) frozen canary SHA + runId; (5) license — `licenseSpdx` stays
`null` until the final dual-license decision.
