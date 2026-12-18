# Epoch stateless-reset guard (opt-in, unwired)

`EpochStatelessResetGuard` (`src/epoch-stateless-reset-guard.js`) is a
single owner for the stateless-reset path of the epoch plane, RFC 9000
§10.3 style. It is **disabled by default and unwired**: no default
behavior or wire format changes until a caller opts in.

## Why

When a peer restarts and loses session state, a stateless reset
carrying a handshake-issued token is its only teardown signal. Two
failure modes must not be improvised per caller:

- accepting a reset without checking the token — any forged reset
  kills an honest session (trivial DoS);
- answering unknown-connection traffic with unbounded or oversized
  resets — reflection/amplification and reset loops (a reset
  answering a reset forever).

## Semantics

One instance per peer/session. The caller owns peer identity, token
issuance, actual teardown and any timer; the guard has no timers and
is caller-clocked (`nowMs`).

- **Disabled (default):** holds no state; `arm`/`disarm`/
  `evaluateInbound`/`tryOutbound` return `{status:'disabled'}` and
  accept/account nothing; `reset()` throws.
- **`arm(token)`** (local only): stores only the SHA-256 digest of the
  expected token (16–64 bytes); raw token never retained. Re-arming
  rotates the expectation.
- **`evaluateInbound(token, nowMs)`**: fail-closed. Not armed →
  `rejected-not-armed`. Constant-time digest match → `accepted`
  exactly once (guard disarms; replay rejected). Mismatch →
  `rejected-mismatch`, expectation stays armed. Attempts are
  window-bounded (default 64/60 s); excess → `rate-limited` without
  hashing, never disarming.
- **`tryOutbound({triggerBytes, resetBytes, triggerWasReset}, nowMs)`**:
  `triggerWasReset` → `blocked-reset-loop`; `resetBytes >
  triggerBytes` → `blocked-amplification`; window budget (default
  10/60 s) exhausted → `blocked-rate`; otherwise `allowed`. Blocked
  decisions mutate only counters.
- Windows roll only on the caller clock reaching the window end;
  clock regression never refills a budget. Inbound/outbound windows
  are independent.
- Invalid input throws, mutating nothing. `snapshot()` is counts
  only plus `armed` — no token, digest, peer IDs or timestamps.

## Non-claims

Decides only: sends nothing, parses no wire, issues no token,
authenticates nobody beyond token equality. Token generation quality
(CSPRNG, per-connection uniqueness, binding to the connection ID) is
the handshake's responsibility — a guessable token defeats this
guard. No WAN/NAT/public-network claim; whether resets are needed on
real paths is a question for the external 72h canary, which remains
Lucas's gate (hosts/cost/CA/genesis/TTL).
