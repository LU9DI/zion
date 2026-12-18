# Epoch sequence allocator (opt-in, unwired)

`EpochSequenceAllocator` (`src/epoch-sequence-allocator.js`) owns the
sender-side invariant the receiver-side epoch guards assume: within
one epoch a peer's seqs are strictly increasing, never reused, and
never wrap past the seq space (default u32) back into used values —
a wrap or same-epoch reset would make fresh cells indistinguishable
from duplicates/replays above the reorder layer.

- Default `enabled: false`: allocates and records nothing; the
  caller keeps its legacy path. Default behavior and wire format
  are unchanged; nothing is wired to this module yet.
- `allocate(peerId, epoch)` returns `{allocated, seq, epoch, reason}`
  with reason `disabled | allocated | epoch-exhausted |
  epoch-regression | table-full`.
- A strictly greater epoch rolls over (seq restarts at `startSeq`);
  a smaller epoch fails closed instead of resurrecting a used seq
  space; exhaustion fails closed instead of wrapping — roll the
  epoch to recover.
- Bounded memory: at most `maxPeers` (default 256) tracked peers;
  a full table rejects unknown peers rather than evicting (eviction
  could reissue seqs). `snapshot()` is counts-only, no peer IDs.

Non-claims: not persistence (restart forgets state — persist
epoch/next or bump the epoch on boot), not authentication, not
wire ordering, and no WAN/NAT/public-network claim. Evidence is
local unit tests only; the external 72h canary remains a separate
gate (hosts/cost/CA/genesis/TTL).
