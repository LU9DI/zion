# EpochHandshakeDoneGuard (opt-in, unwired, default off)

HANDSHAKE_DONE confirmation semantics for the epoch plane, in the
spirit of RFC 9000 §19.20 and RFC 9001 §4.9.2. Frame admission
(night60) only knows HANDSHAKE_DONE is a 1-RTT frame type; nobody
owned who may send it, when, how often, or what receipt means.
Without that owner a peer can confirm a handshake that never
completed, force early handshake-key discard (wedging
retransmission of handshake flights), or keep handshake keys/state
alive by replaying the signal.

## Semantics

One instance per connection, local `role` (`server` default or
`client`), caller-supplied monotonic ms timestamps, no timers.

- Disabled (default): admits everything, records nothing,
  `canDiscardHandshakeKeys()` is true, `reset()` throws. Default
  behavior and wire format unchanged.
- `noteHandshakeComplete({atMs})` records local completion;
  repeats are counted idempotent duplicates.
- `trySendHandshakeDone({atMs})`: server-only, only after
  completion, retransmission allowed while unacknowledged up to
  `maxDoneSends` (default 16, 1..1024), never after
  `noteHandshakeDoneAcked({atMs})`. Fail-closed denials:
  `client-must-not-send`, `handshake-incomplete`,
  `already-acknowledged`, `send-budget-exhausted`.
- `receiveHandshakeDone({atMs})`: client-only. First receipt
  confirms the handshake (even before a local completion note);
  duplicates are admitted, counted, and inert. A server receiving
  one latches a violation, returns
  `closeCode: 'PROTOCOL_VIOLATION'`, and every later call is
  denied (`violated`) until `reset()`.
- `canDiscardHandshakeKeys()` / `noteKeysDiscarded({atMs})`:
  server may discard once its handshake completes; client only
  after HANDSHAKE_DONE receipt. Early discard is denied
  (`keys-not-discardable-yet`); repeats are counted duplicates.
  The guard holds no key material and discards nothing itself.
- Exact-keys input validation; invalid shape/range/timestamp
  ordering throws unmutated. `snapshot()` is counts and boolean
  flags only — no timestamps, IDs, payload, or keys.

## Caller contract / non-claims

Feed completion from the authenticated handshake; route every
HANDSHAKE_DONE send/receipt/ack through the guard; close with
PROTOCOL_VIOLATION on a violation verdict. Frames must already be
decrypted/authenticated by the caller — the guard authenticates
nothing. Not a handshake, not frame admission, not key
management. No WAN/NAT/public-network claim: evidence is
local/synthetic until the external 72h canary gate (Lucas's call:
hosts/cost/CA/genesis/TTL).
