# Netem impairment harness (deterministic emulation, opt-in)

Residual gap: loss/reorder/duplicate recovery was proven slice by
slice (reorder receiver, retransmit sender, `nackThrough` tail loss,
authenticated EPOCH_END/EPOCH_NACK wires), but never under a combined
network-impairment profile — loss *and* jitter *and* reordering *and*
duplication *and* a bandwidth limit at once, with retransmits facing
the same impairment. There was no netem-style harness in the repo.

`src/netem-impairment.js` adds one. It is a pure measurement harness:
no sockets, no timers, no wire/default change, nothing wired into
bootstrap-join or transport. Cells from the existing cell codec cross
a seeded virtual-time channel into the existing reorder receiver;
recovery runs only through `nackThrough(endSeq)` ->
`createRetransmitSender.handleNack()`, and retransmitted cells cross
the same impaired channel again.

## Channel model

Per cell, in offer order: bandwidth serialization spaces sends
(`4096*8/bandwidthBps` seconds); arrival adds `baseDelayMs`, uniform
jitter in `[-jitterMs, +jitterMs]`, and a deterministic block-reorder
term (earlier cells in a `reorderSpan` block delayed more, so
reordering is guaranteed, not seed luck). Loss combines a seeded
`lossRate`, a deterministic `dropEvery`, and burst loss
(`burstEvery`/`burstLen`); duplication combines `dupRate` and
`dupEvery`. Invalid profiles (unknown keys, rates outside [0,1],
burst length >= period, non-positive bandwidth, ...) throw before
any cell moves.

## Profiles

| profile | impairment |
|---|---|
| `clean` | none; 100 Mbps, 5 ms |
| `lossy` | 3% loss + every 9th dropped, dup every 13th, 30±10 ms, 10 Mbps |
| `jitter-reorder` | 40±15 ms, reorder span 16, dup every 17th, 10 Mbps |
| `constrained` | 128 kbps serialization, 80±20 ms, 1% loss + every 21st |
| `harsh` | 8% loss + bursts of 3/23, dup every 11th, 60±25 ms, reorder span 8, 2 Mbps |
| `blackout` | 100% loss (fail-closed control) |

## Pre-registered gate

Frozen before measuring: every non-blackout profile recovers
byte-exact in order within its round cap; emitted frames are an
exact prefix of the originals after every single receive (no
partial/duplicate emission mid-recovery); blackout exhausts its
rounds, emits nothing, and reports `recoveredExact: false` (never
faked); loss/reorder/duplication are measurably present
(drops/inversions/dups > 0); the constrained profile's virtual
duration is >4x clean; exact replay under the fixed seed
(20261217). `test/netem-impairment.test.js` pins the gate in CI.

## Evidence manifest

`node scripts/netem-experiment.mjs` prints the manifest JSON
(per-profile cells offered/dropped/duplicated, inversions, max
displacement, virtual duration, recovery rounds, retransmitted
cells, prefix invariant, recovered-exact) and exits non-zero if the
gate fails. The manifest is the measured evidence; regenerate it
rather than quoting numbers from this file.

## Limits

Virtual-time emulation only: no real sockets, NAT, clock skew, MTU
discovery, or public-network behavior is proven, and no such claim
is made. This does not replace the external 72h canary, which stays
a Lucas gate (hosts/cost/CA/genesis/TTL) and was not launched.
