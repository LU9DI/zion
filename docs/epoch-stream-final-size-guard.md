# Epoch stream final-size guard (opt-in, unwired)

`EpochStreamFinalSizeGuard` (`src/epoch-stream-final-size-guard.js`)
is an opt-in, default-off, unwired accounting guard for inbound
stream final-size consistency on the epoch plane, in the spirit of
QUIC stream final size (RFC 9000 sections 4.5, 19.4, 19.5). It
changes no default behavior and no wire format; nothing calls it
yet. Wiring (frame call sites, connection teardown on latch) is a
separate, later slice.

## Why

Neighbouring guards bound how many streams exist (max streams),
receiver credit (flow credit), message assembly (reassembly) and
duplicate cells (duplicate suppression). None remembers that a
stream's final size, once announced by a FIN or a reset, is fixed
forever. A peer that moves the final size, or delivers data past
the end it declared, passes every one of those budgets while
corrupting any consumer that sized buffers, hashes or completeness
checks from the first announcement.

## Semantics

One instance per peer/connection. Stream keys are caller-chosen
opaque strings (1..128 chars); only counts ever leave the guard.

- **Disabled (default):** holds no state; every method returns
  `{ status: 'disabled' }`; `reset()` throws.
- **`observeData(key, endOffset)`** — exclusive end of a received
  chunk. Accepted; the per-stream max end offset advances
  (reordering, repeats and post-FIN gap filling up to the final
  size are fine). Ending beyond a known final size latches
  `failed` (`data-beyond-final-size`). Data for a reset stream is
  denied unmutated (`stream-reset`): in-flight chunks sent before
  the reset can legitimately arrive after it.
- **`observeFin(key, finalSize)` / `observeReset(key, finalSize)`**
  — the first terminal announcement fixes the final size. Same
  kind + same size is an idempotent duplicate; opposite kind +
  same size is denied unmutated (`terminal-conflict`); a different
  size latches `failed` (`final-size-changed`); a first size below
  data already received latches `failed`
  (`final-size-below-data`). A FIN stream is complete when its max
  end offset equals the final size.
- **Bounded table:** at most `maxStreams` entries (default 1024,
  max 2^20). New streams past the bound are denied unmutated
  (`stream-table-limit`); entries are never evicted silently,
  because forgetting a final size reopens the hole.
- **`forget(key)`** — caller-driven removal of terminal streams
  only (reset, or FIN-complete), freeing a table slot. Open,
  FIN-incomplete and unknown keys are denied unmutated.
- **Failure latch:** while `failed`, mutating methods return the
  latched reason and count only `rejectedAfterFailure`; good
  frames never clear it. Only `reset()` does.
- **Invalid input** (types, ranges, unknown options) throws and
  mutates nothing, including while failed. `snapshot()` returns
  counts/flags only — no stream keys, offsets or content.

## Non-claims

Decides only: stores no payload, parses no wire, enforces no
flow-control credit, delivers nothing, runs no timers. A buggy
peer and a hostile peer get the same safe latch. No WAN/NAT/
public-network claim; whether final sizes fit real streams is a
canary question, and the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
