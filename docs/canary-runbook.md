# External 72h canary runbook (relay-first) — ready, not launched

Decision recorded 2026-12-16: relay-first alpha approved (NAT delivery
via relay, measured 35/35 encrypted locally; direct NAT/hole-punch is a
later isolated slice, never an alpha claim). External canary = 3 hosts,
72h, chaos at H24/H48, kill-switch H72. **Nothing launches, spends, or
binds public until Lucas authorizes the exact hosts/providers/regions,
budget cap, and CA/root custody** — `scripts/canary-chaos.mjs` refuses
execution without that authorization file plus `ZION_CANARY_EXECUTE=1`.

## Authorization file (operator-supplied, never committed)

```json
{
  "approvedBy": "Lucas",
  "runId": "<unique>",
  "budgetCapUsd": 0,
  "caFingerprintSha256": "<64 hex of operator private CA>",
  "deliveryPolicy": "relay-first",
  "hosts": [
    {"name":"a","provider":"<p1>","region":"<r1>","role":"bootstrap+relay","healthUrl":"http://127.0.0.1:9101/healthz"},
    {"name":"b","provider":"<p2>","region":"<r2>","role":"bootstrap","healthUrl":"http://127.0.0.1:9102/healthz"},
    {"name":"c","provider":"<p3>","region":"<r3>","role":"bootstrap","healthUrl":"http://127.0.0.1:9103/healthz"}
  ]
}
```

Health URLs are SSH-tunnel loopback only; the validator refuses public
health endpoints, same-provider/region hosts, missing budget/CA, and
any policy other than relay-first.

## Timeline

- H-1: pack preflight (`docs/alpha-operator-pack.md`), issue identities/
  certs (SAN `URI:zion:node:<nodeId>`, operator private CA), manifests;
  firewall: peer port only between the 3 hosts, health loopback only.
  Announcement TTL is 1h: hourly manifest re-issue (seq+1, SIGHUP) is
  part of the run; do not silently stretch TTL.
- H0: relay host first, then the other two; verify join/handshake and
  relay-first delivery incl. 2 NAT clients before admitting anyone.
  Record run ID on all hosts. NAT clients must deliver via relay;
  direct promotion only per relay-first policy (authenticated session +
  operator approval + verified reachable + inbound-verified).
- Hourly: probe health/metrics per host, re-issue manifests before
  expiry, log applied sequence per host, stranger probe (must refuse).
- H24 chaos: `node scripts/canary-chaos.mjs --drill h24-revoke --auth <file>`
  (dry-run), then `--execute --receipts <run>.jsonl` with env gate;
  revocation manifest seq+1 + SIGHUP, revoked dials/registration
  refused, honest relay delivery unaffected; plus shutdown of one
  non-relay bootstrap — repair is unattended (service-manager restart,
  same identity, rejoin + relay re-register, no manual fix), measured
  shutdown→authenticated relay delivery (`h24RepairMs` ≤60s).
- H48 chaos: `--drill h48-churn --execute --receipts <run>.jsonl`;
  kill -9 the relay node: NAT traffic fails closed while down (no
  silent direct), auto-repair restart same identity + relay
  re-register, record kill→authenticated relay delivery
  (`reconnectMs` <15s, `h48RepairMs` ≤60s).
- Receipts sem intervenção: every execute/probe appends a hash-chained
  JSONL receipt automatically (`--receipts` is required to execute;
  append refuses a broken chain). Verify anytime:
  `--verify-receipts <run>.jsonl` (one receipts file per runId;
  never reuse a file across runs). Gates require chain valid, ≥3
  receipts, and both repair times; missing/tampered receipt = fail.
  The script holds no keys and does no SSH/kill/manifest issuance —
  shutdown/repair are pre-authorized host service-manager actions,
  receipts/probes/gates are the unattended part.
- H72: `--drill h72-killswitch` last; collect logs/metrics with run ID,
  destroy hosts, evaluate: `--evaluate metrics.json` (exit 1 = fail;
  metrics must include h24/h48RepairMs + receiptsChainValid/Count
  from `--verify-receipts`).

## Gates (fail-closed, `evaluateCanaryGates`)

Control-plane availability ≥0.99, hourly probe ≥0.99, reconnect <15s (strict),
unauthenticated admitted = 0, relay-first NAT delivery ≥0.99,
revocation and churn drills effective, H24+H48 shutdown auto-repair
≤60s each, receipt chain valid (≥3). Missing metric = fail.

## Abort early

Any unauthenticated admission, accepted manifest rollback, control-plane
<0.99 over rolling 6h, or host-compromise suspicion: kill-switch first,
investigate after, destroy hosts within budget cap.

## Still only Lucas

Exact 3 hosts/providers/regions + budget cap, CA/root-key custody,
genesis/governance, announcement-TTL policy, public-as-default. A pass is evidence for a closed-alpha decision, not public default;
merge of this prep requires Zion validation + CodeQL green on the
final head (no merge on a red validate, even if early/infra).

## Operator pass/fail criteria (72h external, relay-first)

Preflight pack and host/CA/governance checklist live in
`docs/alpha-operator-pack.md`; local accelerated equivalent and
thresholds in `docs/canary-72h.md` — not duplicated here. This run
passes only if every gate below holds on recorded metrics
(`--evaluate`, fail-closed; missing metric = fail):

| Criterion | Pass |
|---|---|
| Control-plane availability (join/handshake/relay register) | >= 0.99 |
| Hourly probe success | >= 0.99 |
| Relay-first NAT delivery share | >= 0.99 |
| Unauthenticated admitted | = 0 |
| Reconnect (kill -> authenticated relay delivery) | < 15s |
| H24 chaos: revocation effective + non-relay shutdown auto-repair | yes, <= 60s |
| H48 chaos: relay kill -9 fail-closed + auto-repair | yes, <= 60s |
| Hash-chained receipts | valid chain, >= 3 |
| H72 kill-switch | dials/registrations refused everywhere |

Any unauthenticated admission or accepted manifest rollback aborts
the run immediately (kill-switch first). A pass is evidence for a
closed-alpha decision only; direct NAT remains a later isolated
slice, never claimed from this run.
