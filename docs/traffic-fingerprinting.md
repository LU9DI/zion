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

## Scoped shaping follow-up (decision branch from the negative result)

Scope constant-rate cover to chat/control only (16-slot window instead
of 120) and give bulk padding-only treatment (aggregate per direction
into 4096 B cells on the 100 ms cadence, no cover, fail-closed cell
cap). Same traces, classifier and held-out split as above. Gate for
this branch, stated before measuring: bulk total-wire overhead ≤12%,
chat and control recall each ≤65% (confused with each other; baseline
100%), bulk recall ≥90% pinned as identifiable. Overall accuracy is
explicitly not claimed ≤45%, because bulk is not hidden.

Measured (deterministic, `node scripts/fingerprint-experiment.mjs`):
overall accuracy ~66% (chat ~54% / bulk ~99% / control ~46%); bulk
overhead ~1.8% (header + per-direction last-cell quantization);
chat/control wire 131,072 B per session window vs 983,040 B for the
120-slot full shaping (−87% cover bytes at equal confusion; chat
overhead ~1,688%, control ~13,442% on their tiny payloads). Sweep of
small-class window 8/16/30/120 slots keeps chat/control recall ≤65%
throughout, so 16 slots (65,280 B/direction capacity) is not a tuned
edge. Limitation unchanged: synthetic fixed windows do not model real
session duration, so production cover cost scales with session length
and shaping stays opt-in and unwired pending a routine/GPT decision.
Canary blockers unchanged and Lucas-only: hosts/cost/CA/genesis/TTL.

## Duration-aware epoch cover (session-length follow-up)

The scoped result's limitation was session duration: always-on cover
for a 10-minute chat/control session costs 49,152,000 B on the wire
(6000 slots x 2 directions x 4096 B), scaling linearly with length.
Epoch cover instead emits cover only in scheduled bursts -- 10 slots
(1 s) per 10 s cycle at a class-independent seeded phase (10% duty) --
and queues real payload to the next burst, spilling forward if a
burst's per-direction capacity (40,800 B) is exceeded, fail-closed
past a 1 MiB queue cap. Bulk stays padding-only/identifiable as in
the scoped result; this slice is chat/control only, opt-in, unwired.

Gate stated before measuring: wire reduction >=85% vs always-on over
600 s, chat and control recall each <=65% (same passive features,
train 60/class, held-out 100/class, long bursty-chat vs 1 s-heartbeat
control traces), p95 delivery latency <= cycle + burst (11 s).

Measured (deterministic, `node scripts/fingerprint-experiment.mjs`):
wire 4,915,200 B/session (-90.0% vs always-on), chat recall 48%,
control recall 54% (chance 50%), latency p50 ~6.0 s / p95 ~10.5 s /
max ~11.0 s. Sweep: 5 s cycle (20% duty) wire 9,830,400 B, p95
~5.7 s; 20 s cycle (5% duty) wire 2,457,600 B (-95%), p95 ~20.0 s;
20-slot burst at 10 s cycle doubles wire with no recall benefit.
Recall stays <=65% across the sweep, so the tradeoff is purely
wire vs latency, not confusion. Honest cost: ~6 s median added
latency is unsuitable for interactive chat as-is; epoch cover fits
delay-tolerant control/metadata first, and any production use still
needs a routine/GPT decision. Canary blockers unchanged and
Lucas-only: hosts/cost/CA/genesis/TTL.

## Opt-in fail-closed wiring adapter (scoped shaping)

Gate pre-registered on issue #198 before the code: the scoped/epoch
results above are measurement harnesses, so this slice adds the
smallest wiring-ready surface (`createScopedShaper`) without wiring it
into relay/transport or changing any default. Disabled is an exact
passthrough (zero cells, frame object unchanged). Enabled chat/control
flushes exactly 131,072 B (16 slots x 2 directions x 4,096 B fixed
cells; payload size never expands the window) and enabled bulk is
padding-only with overhead <=12% on the synthetic bulk traces.
Unknown class, invalid frame, or over-cap payload throws atomically --
nothing queued, nothing emitted, no unshaped fallback a caller could
leak through. Measured by `runWiringExperiment` (100 held-out traces
per class) and pinned in tests; the #206/#207/#208 gates are unchanged.
Production wiring or any default still needs a routine/GPT decision. Canary
blockers unchanged and Lucas-only: hosts/cost/CA/genesis/TTL.


## Opt-in fail-closed epoch-cover adapter (stateful, clock-driven)

The epoch result above is a trace harness; `createEpochShaper` is the
stateful surface a transport could drive with a clock, without wiring
it into relay/transport or changing any default. Disabled is exact
passthrough. Enabled is chat/control only (bulk stays padding-only via
the scoped adapter): payload queues and fixed cells are emitted only
inside scheduled bursts on `advance(nowMs)` -- cover is emitted even
with an empty queue, so wire cost follows session length, never
payload. Invalid frame, bulk/unknown class, invalid clock, or
over-cap queue throws atomically with no unshaped fallback. A frame
arriving after its burst was emitted, or spilling past a burst's
per-direction capacity, rides the next burst with room: latency
grows, wire does not. Delivery is reported per frame with latency to
burst end; stepwise and single-jump `advance` emit identical wire.

Measured through the adapter (`runEpochWiringExperiment`, 100 held-out
long traces per class, advance past session end + one cycle to flush
spill): wire 4,997,120 B/session (61 bursts; the harness's 60-burst
4,915,200 B plus one flush burst), reduction 89.8% vs always-on
(gate >=85%), latency p50 ~6.0 s / p95 ~10.5 s / max ~11.0 s for both
classes (gate p95 <=11 s), passthrough and delivery both 100%.
Honest cost unchanged: ~6 s median added latency fits
delay-tolerant control/metadata first, not interactive chat.
Production wiring or any default still needs a routine/GPT decision.
Canary blockers unchanged and Lucas-only: hosts/cost/CA/genesis/TTL.


## Opt-in fail-closed cell codec (framing layer)

The adapters above emit synthetic `{tMs,dir,bytes}` cells; a transport
also needs real payload bytes framed into fixed cells and reassembled
at the receiver. `createCellCodec` is that layer only, unwired, no
default change, no crypto claim: padding is seeded filler and CRC-16
detects corruption without authenticating, so confidentiality and
authenticity still belong to the transport's encryption. Frames are
length-prefixed into a contiguous stream packed across 4,096 B cells
(16 B header); the encoder emits only full cells and buffers the
partial tail until `flush()`, so small frames never each cost a cell.
Cover cells are exactly one cell, indistinguishable by size, and
yield nothing at the decoder. Data cells must arrive in seq order;
any bit flip, truncation, duplicate/gap seq, or malformed header
throws with no partial delivery and decoder state unchanged.

Gate pre-registered in code before measuring: disabled exact
passthrough; byte-exact round-trip for frame totals 1 B..1 MiB incl.
cell boundaries, split frames and interleaved cover; every wire cell
exactly 4,096 B; overhead <=1% at >=1 MiB (derived bound: header
0.39% + worst final-cell waste 0.39%); all sampled single-bit flips
rejected. Measured (`runCellCodecExperiment`, deterministic):
round-trip 8/8 sizes, overhead 0.78% at 1 MiB, 16/16 flips rejected.
Honest cost: final-cell quantization dominates small payloads
(6.25% at 64 KiB, 1.56% at 256 KiB, reported not gated), and in-order
delivery means a lost cell stalls the stream until retransmission --
ordering/recovery policy is the transport's, still a routine/GPT
decision before any wiring. Canary blockers unchanged and Lucas-only:
hosts/cost/CA/genesis/TTL.

## Opt-in fail-closed epoch+codec pipeline (composition)

The epoch adapter emits synthetic cells and the codec frames real
bytes, but nothing composed them. `createEpochCellPipeline` is that
glue only, unwired, no default change, no crypto claim (codec
header/flags are plaintext; confidentiality/authenticity still belong
to transport encryption): per-direction codec state, payload+4 stream
accounting so a burst's data cells never exceed its slots, cover
cells filling every remaining slot, so wire per burst is fixed
whether the queue is empty or full. Scheduling, capacity, spill and
latency come from the epoch adapter unchanged, so the wire schedule
-- and therefore classifier recall -- is identical by construction
and not re-measured. Invalid frame/clock/dir, bulk/unknown class,
non-monotonic send clock, or over-cap queue throws atomically with
no unshaped fallback; disabled is exact passthrough.

Gate pre-registered in code before measuring: byte-exact round-trip
for every frame of the long chat/control traces through a separate
receiver, wire reduction >=85% vs always-on, p95 latency <=11 s.
Measured (`runEpochCellPipelineExperiment`, 3 held-out long traces
per class, advance past session end + one cycle): wire 4,997,120
B/session (reduction 89.8%, identical to the epoch adapter),
round-trip 100% both classes, cover ratio 99.7% chat / 98.9%
control, latency p50 ~5.7-6.0 s / p95 ~10.5-10.6 s / max ~11.0 s.
Honest cost unchanged: ~6 s median latency fits delay-tolerant
control/metadata first, and a lost data cell still stalls that
direction's stream (codec in-order rule) -- ordering/recovery and
any production wiring remain routine/GPT decisions. Canary blockers
unchanged and Lucas-only: hosts/cost/CA/genesis/TTL.

## Opt-in fail-closed reorder/dedupe receiver

The codec decoder requires in-order cell seq and throws on
duplicate/gap, but a datagram transport reorders and duplicates.
`createReorderReceiver` re-sequences cells (bounded window, default
64) before the unchanged codec decoder: exact duplicates are
dropped and counted, cover passes through, and a conflicting
duplicate, beyond-window cell, or malformed/CRC-bad cell throws with
state unchanged. Disabled is exact passthrough; unwired, no crypto
claim. Measured (`runReorderExperiment`): 65 cells carrying 256 KiB,
reversed in blocks of 16 plus 10 exact duplicates, round-trip
byte-exact, max buffered 15, all 65 delivered once, gate passes.
