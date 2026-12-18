# EpochSpinBitGuard

Opt-in, unwired, default-off guard for the latency spin bit
on the epoch plane, in the spirit of RFC 9000 section 17.4.
Nothing imports it yet; enabling it changes no default
behavior and no wire format. No timers, no clock, no RNG.

## Why

Heartbeat, delivery-rate and congestion-window guards own
active liveness/latency accounting, ECN validation owns
congestion marks, packet-number and frame-admission guards
own header shape. None of them owns the one header bit
whose whole job is passive RTT measurability: which value
we put on outgoing 1-RTT packets, how a peer's value may
change ours, or what a peer flipping the bit on nearly
every packet means. Without that owner an implementation
bug (flipping per packet instead of per RTT, or letting a
reordered packet flip the value back) silently destroys
the signal for every on-path observer, and a hostile peer
can spray edges far faster than any RTT to poison passive
latency measurement.

## Semantics

- `spinMode: 'spin'` (default): a server echoes the last
  accepted peer value, a client inverts it — one edge per
  RTT. Before any peer packet, the outgoing value is
  `initialSpinBit` (default 0; a client caller should
  supply a random initial bit, the guard holds no RNG).
- `spinMode: 'zero'` always sends 0 and
  `spinMode: 'random'` sends a caller-supplied
  `randomBit` per packet (required there, forbidden in
  the other modes): the two explicit ways to disable
  measurability. Incoming accounting runs in every mode.
- `observeIncoming({spinBit, packetNumber})` accepts only
  a packet number larger than every previously accepted
  one; stale/reordered packets are ignored
  (`stale-packet`, not a violation, unmutated), so
  reordering can never flip the outgoing value back. The
  first accepted packet is the baseline, never an edge.
- Edge-flood bound: at most `maxEdgesInWindow` (default
  56) edges among the last `edgeWindowPackets` (default
  64) accepted incoming packets. A conforming peer flips
  at most once per RTT and a random-disabled peer only
  ~half the time, so flipping on nearly every packet is
  forged edges: `spin-edge-flood` violation, unmutated.
  `maxEdgesInWindow == edgeWindowPackets` disables the
  bound.
- Violations reaching `maxViolations` (default 8) latch
  `failed`; later calls are denied `guard-failed` until
  `reset()`. The caller maps `failed` to its close path.
- Disabled (default): no state, every call returns
  `disabled`, `reset()` throws. Inputs are exact-keys
  validated, invalid shape throws unmutated, and
  `snapshot()` exposes counts/flags only (no packet
  numbers, no IDs).

## Limits

Accounting only: no header parsing (the caller extracts
the spin bit and full packet number of 1-RTT packets),
no RTT measurement (the observer's job), no close
decision. The flood bound is this slice's policy in the
RFC 9000 shape — a very sparse flow (about one packet
per RTT) can legitimately flip on most packets, so tune
or disable the bound for such profiles at wiring; the
default only trips on near-every-packet flipping over a
full window. Packet numbers are JS safe integers, so the
caller passes the decoded value within that range. No
WAN/NAT claim; the external 72h canary gate is untouched.
