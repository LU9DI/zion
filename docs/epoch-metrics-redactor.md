# Epoch metrics redactor (opt-in, unwired)

`src/epoch-metrics-redactor.js` — export boundary above the epoch
`snapshot()` shapes. Nothing calls it yet; no default or wire
behavior changes.

## Why

Registry snapshots (queued multi-peer session/nack registries) carry
a `perPeer` map keyed by `peerNodeId`; single-peer wire snapshots
(`EpochCellWire`, `EpochEndWire`, `EpochNackWire`) carry exact
counters for exactly one peer. In-process that is fine. Exported to
logs, a canary report or a shared dashboard, it leaks the peer
graph and per-peer activity. This layer is what an exporter should
call first.

## Behavior

- Opt-in: `new EpochMetricsRedactor({ enabled: true })`; disabled
  (the default) throws instead of passing raw snapshots through.
- Allowlist per kind (`cell`, `end`, `nack`, `session-registry`,
  `nack-registry`): only known counters survive. `perPeer`, peer
  IDs (not even hashed — a hash of a node ID is still a stable
  identifier), `maxPeers`, timestamps and unknown fields are
  dropped.
- k-anonymity suppression: exact aggregate counters only when the
  snapshot covers at least `minPeers` peers (default 5, range
  2..1024; 1 is rejected). Below that, peer count renders as
  `<minPeers>` and every counter is coarsened to a decade bucket
  (`0`, `1-9`, `10-99`, `100-999`, `1000-9999`, `10000+`).
  Single-peer wire snapshots cover one peer by construction and
  are always bucketed.
- Fail closed: malformed snapshots (non-object, non-boolean
  `enabled`, negative/fractional/non-finite counter, `peers`
  disagreeing with the `perPeer` map size, registry snapshot with
  neither) throw and produce no partial output. `redactAll` fails
  the whole export if any entry is bad.
- Output is frozen: `{ kind, enabled, peers, suppressed,
  counters }`.

## Non-claims

Bucketing plus suppression is not differential privacy: no noise is
added, and repeated exports of a large cohort still show exact
aggregate movement over time. Local tests use in-process snapshots
only — no WAN/NAT claim, and the external 72h canary remains a
Lucas gate (hosts/cost/CA/genesis/TTL). Wiring an exporter to call
this, and choosing production `minPeers`, are future decisions.
