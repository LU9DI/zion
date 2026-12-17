# Dynamic endpoint port rotation (opt-in, unwired)

A relay/bootstrap endpoint on one fixed port is free to block or probe
forever once discovered. `src/dynamic-port-experiment.js` derives the
listen/dial port per time epoch (default 1 h) from a shared secret via
HMAC-SHA256 over `zion-dynamic-port-v1:<nodeId>:<epoch>`, reduced into
the IANA ephemeral range 49152–65535. Operator and clients holding the
secret agree on the current port with no extra round trip; anyone
without it faces the full 16,384-port range again every epoch.

## Contract

- **Opt-in only.** `enabled: false` (default) returns the configured
  fixed port exactly; rotation inputs are ignored.
- **Fail-closed.** Enabled mode throws on a missing/short secret
  (< 32 bytes), an invalid or too-small (< 1024 ports) range, a
  privileged range start (< 1024), or an out-of-bounds epoch length
  (60 s–24 h). There is no silent fallback to the fixed port — that
  would re-expose the static endpoint rotation exists to hide.
- **Rollover grace.** The accept set is the current epoch's port plus
  the previous epoch's (clock-skew tolerance), size ≤ 2. Stale and
  future-epoch ports are rejected by `acceptsPort`.
- **Unwired.** Nothing binds a socket, opens a public service, or
  changes defaults. Secret distribution (e.g. inside a signed
  bootstrap manifest / relay announcement) and relay/bootstrap wiring
  are separate decisions. Canary hosts/cost/CA/genesis/TTL remain
  Lucas-only.

## Gate (pre-registered in `DYNAMIC_PORT_GATE`, synthetic secrets)

Measured by `node scripts/dynamic-port-experiment.mjs` and pinned in
`test/dynamic-port-experiment.test.js`:

- ≥ 650 distinct ports over 720 hourly epochs (30 days), no port
  stuck for more than 2 consecutive epochs;
- same-secret agreement 100% over 10,000 epochs; wrong-secret match
  rate ≤ 0.1% (chance ≈ 0.006%);
- a blind scanner probing 50 ports/epoch hits in ≤ 1% of epochs
  (accept-set of 2 counted), i.e. ≥ 100 expected epochs (measured ≈164) to first hit,
  versus 1 epoch for a fixed port after first discovery.

## Limits / not claimed

Rotation raises blind-scanning cost; it does not hide the endpoint
from anyone who holds the secret, observes a live connection, or
scans the whole range within one epoch. It is a complement to, not a
replacement for, relay-first/fail-closed transport and the shaping
work in `docs/traffic-fingerprinting.md`.
