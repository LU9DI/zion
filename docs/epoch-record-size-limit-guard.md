# EpochRecordSizeLimitGuard (opt-in, unwired, default off)

TLS `record_size_limit` discipline for the epoch plane, in the
spirit of RFC 8449. One instance per connection. Nothing in the
default path constructs or consults it; enabling it is a separate,
later decision.

## Why

Neighbours own adjacent layers — the record header and its
absolute fragment caps, extension presence by name, path-MTU /
datagram size, padding — but none owns the negotiated
per-direction record-size limit. Without this owner, a limit
below the RFC 8449 floor (64) or above the TLS 1.3 ceiling
(2^14+1), an unsolicited server announcement, an announcement in
the wrong message, a mid-connection renegotiation, a late
announcement after protected records, or a record larger than
the receiver's announced cap all pass unchecked.

## Contract

- Options: `enabled` (default `false`), `role`
  (`'client'` default | `'server'`). Disabled admits everything
  and records nothing, so default/wire behavior is unchanged.
- `noteAnnouncement({direction, message, limit})` — `direction`
  is `'local' | 'peer'`, `message` is
  `'client-hello' | 'encrypted-extensions'`, `limit` is the
  announcer's cap on records sent **to** the announcer. The
  client announces only in ClientHello, the server only in
  EncryptedExtensions, and only after a client announcement. At
  most one announcement per direction, none after a protected
  record, `limit` in `[64, 16385]` (out-of-range denied
  fail-closed rather than clamped — a stricter local policy).
- `noteRecord({direction, recordLength, protectedRecord})` —
  inbound records are capped by the local announcement, outbound
  by the peer announcement; with no announcement the absolute
  ceiling 16385 applies.
- Denials are fail-closed and unmutated (only the denials counter
  moves). Invalid shape/type (caller bug) throws unmutated.
  `reset()` restores the initial state and throws when disabled.
  `snapshot()` exposes counts/flags only, never a limit value.
- No timers, no clock, no RNG.

## Caller duties and non-claims

Report each announcement and record length honestly, in wire
order, and abort on any denial. The guard parses no wire,
fragments nothing, and sends no alert; fictional reports give a
fictional verdict. It is not the record layer, not extension
presence, not MTU, and not padding. No WAN/NAT claim: evidence
is local/synthetic until the external 72h canary gate, which
stays Lucas's call (hosts/cost/CA/genesis/TTL).
