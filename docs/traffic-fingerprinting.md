# Traffic fingerprinting experiment (opt-in shaping, synthetic)

Pre-registered gate (issue #198, frozen before implementation): a passive
classifier seeing only frame size, direction and inter-arrival time over
3 classes (chat / bulk / control) should exceed 85% accuracy unshaped;
with opt-in padding + cadence shaping it must fall to ≤45% (chance 33%)
with bulk byte overhead ≤12%, without touching relay-first/fail-closed
paths. This is a measurement harness (`src/traffic-shaping-experiment.js`,
`scripts/fingerprint-experiment.mjs`), not wired into transport or relay.
Bucket padding for message content already existed (`bucket-v1`); this
slice measures metadata fingerprinting, which buckets alone do not hide.

Method: deterministic seeded synthetic traces (train 60/class, held-out
test 100/class, disjoint seeds), nearest-centroid classifier on
size/direction/inter-arrival aggregates. Shaped mode = constant-rate
cells (4096 B, one per direction per 100 ms slot, fixed window, cover
cells filling idle slots, fail-closed cap instead of truncation).

## Measured (2026-12-16, `node scripts/fingerprint-experiment.mjs`)

| metric | gate | measured | verdict |
|---|---|---|---|
| baseline accuracy | >85% | 100.0% | pass |
| shaped accuracy | ≤45% | 33.0% (chat .45 / bulk .14 / control .40) | pass |
| bulk overhead (total wire) | ≤12% | 309.8% | **fail** |
| chat / control overhead | — | 13,310% / 101,468% | cover cost |

Frontier sweep (window slots → accuracy / bulk overhead):
30 → 63.3% / 96.8%; 60 → 48.0% / 117.9%; 120 → 33.0% / 309.8%.
No swept point satisfies accuracy and overhead together.

## Honest conclusion

The gate as frozen is not met. Under total-wire accounting the two
sub-gates conflict for one-way bulk: hiding class needs a common,
class-independent wire volume (symmetric cover), which puts a ~100%
floor on bulk overhead before window quantization; shrinking the window
forces extension to fit bulk payload, leaking class via volume
(63.3% at 30 slots). Padding-only overhead on bulk payload cells is
small (header 16/4096 ≈ 0.4% + last-cell quantization), but reporting
that as "the" overhead would move the criterion, so it is not claimed.

Decision needed before any production shaping (routine/GPT, not Lucas):
either re-register the gate with explicit accounting (padding-only vs
total-wire, per-direction vs symmetric cover) or drop shaping for bulk
and scope it to chat/control metadata, accepting bulk remains
identifiable. Shaping stays opt-in and unwired until then. Canary
blockers unchanged and Lucas-only: hosts/cost/CA/genesis/TTL.
