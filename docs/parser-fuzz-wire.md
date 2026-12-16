# Wire parser fuzz — raw socket (pre-registered criteria)

Scope: loopback only, legacy (non-genesis) transport, single host. Extends
the seeded operation-validator mutation harness
(`test/protocol-fuzz.test.js`) to the real inbound path: newline framing,
JSON parse, envelope/signature verification in `PeerTransport`. Proves
nothing about public-network, TLS/mTLS, or adversarial-load behavior;
rate-limit and Slowloris bounds are covered elsewhere.

Criteria registered before implementation
(test: `test/parser-fuzz-wire.test.js`):

- F1: Seeded batches of raw garbage over fresh TCP sockets — random bytes,
  truncated/bit-flipped signed frames, valid JSON with wrong envelope
  shapes, duplicate keys, deeply nested JSON, empty lines, and a line
  exceeding `maxFrameBytes` — never dispatch to `onMessage`, never crash
  or wedge the transport, and the offending socket is closed by the server.
- F2: After every fuzz batch, an honest signed `PING` frame on a fresh
  socket is still dispatched exactly once (liveness preserved).
- F3: A bit-flipped copy of an honest frame (payload, signature, or
  timestamp byte) is never dispatched; the unmodified original still is.
- F4: Pipelining many invalid frames on one socket dispatches none of
  them and does not affect a subsequent honest connection.
