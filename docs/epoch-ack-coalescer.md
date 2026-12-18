# Epoch ACK coalescer (opt-in, unwired, default off)

Receiver-side delayed-ACK timing for the epoch plane:
`EpochAckCoalescer` in `src/epoch-ack-coalescer.js`. It decides
**when** a cumulative ACK is due; it sends nothing, parses no
wire frames, generates no selective-ACK blocks, and starts no
timers.

## Why

Queued slices coalesce NACKs and the sender-side retransmit
ledger consumes cumulative ACKs, but nothing decides when the
receiver emits one. Acking every delivered cell spends egress
budget on control traffic; acking too rarely stalls the
sender's window/credit and inflates its RTO samples.

## Semantics

- **Disabled (default):** fail-safe, never withholding — every
  `noteDelivered()` returns `ack: true, reason: 'disabled'`, so
  default behavior and the wire are unchanged. State-mutating
  registration/poll/flush calls throw while disabled.
- **Enabled:** an ACK is due immediately on out-of-order,
  gap-filled, or end-of-epoch delivery, when pending cells
  reach `ackEveryCells` (default 8), or on a duplicate
  cumulative seq (the earlier ACK was probably lost).
  Otherwise it is deferred until `poll()` reaches the deadline
  armed by the first pending cell (`maxDelayMs`, default 50).
- Cumulative seq regression and oversized delivery batches
  (`maxBatchCells`, default 4096) throw without mutation.
  Unknown peers throw and create no state; the peer table is
  bounded (`maxPeers`, default 256) and evicts nobody. Clock
  regression per peer throws without mutation.
- `unregister()` refuses a peer with a pending ACK; `flush()`
  emits it, `abandon()` is the explicit counted discard.
- `snapshot()` returns counts only — no peer IDs, no seqs.

## Caller contract

Register only authenticated peers (with the cumulative seq
already delivered, default `-1`); report only authenticated
in-order delivery advances; poll at least every `maxDelayMs`
while a deadline is armed; send the ACK promptly when told.
Egress/pacing guards still apply to the ACK itself. Flush
before shutdown — pending ACKs are not persisted.

## Non-claims

Not a sender, timer, SACK generator, congestion or flow
control, or wire format. No WAN/NAT/public-network claim;
local evidence only. The external 72h canary remains a
separate gate.
