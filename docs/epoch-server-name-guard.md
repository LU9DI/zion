# EpochServerNameGuard (opt-in, unwired, default off)

SNI (`server_name`, RFC 6066 section 3; offered in ClientHello,
acknowledged empty in EncryptedExtensions per RFC 8446) discipline
for the epoch plane. One instance per connection attempt. Nothing
is wired: with `enabled` false (the default) every report is
admitted and nothing is recorded, so default/wire behavior is
unchanged. No timers, no clock, no RNG.

## Why

Queued neighbours own adjacent layers — extension
placement/solicitedness (which only positions the `server_name`
extension by name), ALPN offer/select, signature algorithms,
hello-retry echo — but none owns the SNI value or its routing
binding. Without this guard, an IP literal, a wildcard, an
underscore/empty-label/trailing-dot name, two `host_name` entries,
an unknown name type, a second ClientHello switching the
requested host after HelloRetryRequest, an acknowledgement for a
name never offered, or routing to a different virtual host than
the one requested passes every other guard.

## API

- `new EpochServerNameGuard({ enabled, requireOffer, requireAck,
  allowSingleLabel, allowDefaultHostWhenAbsent, maxEntries = 4,
  maxNameLength = 253, maxLabels = 32, allowedSuffixes = [] })`
- `noteOffer({ entries })` — the ServerNameList of each
  ClientHello as `[{ type, value }]`; `[]` means no SNI offered.
  A second offer is admitted only after `noteHelloRetryRequest()`
  and must repeat the identical normalized name.
- `noteHelloRetryRequest()` — at most once, after the first offer.
- `noteServerAck({ present })` — EncryptedExtensions ack presence.
  Admitted only if a name was offered; `requireAck` makes a
  missing ack after an offer a denial.
- `noteServedName({ hostName })` — the virtual host actually
  routed to (`null` = default host). Must equal the offered
  normalized name; a named host with no offer is denied unless
  `allowDefaultHostWhenAbsent`.
- `reset()` — back to the initial state (throws when disabled).
- `snapshot()` — counts/flags only; never the offered/served name
  or the allowlist contents.

## Name discipline

Peer-controlled names are denials, never throws: empty, over
`maxNameLength`, trailing dot, IP literal (dotted-quad,
all-numeric labels, bracketed/colon form), too many labels,
empty/over-63 labels, non-LDH characters (underscore, wildcard,
space, non-ASCII — IDN must arrive as A-labels), labels starting
or ending with a hyphen, and single-label names (unless
`allowSingleLabel`). Uppercase is admitted and normalized to
lowercase for every comparison. With `allowedSuffixes` set, the
offered name must equal a suffix or be a subdomain of one
(label-boundary match).

Entry-list discipline: at most `maxEntries` entries, only type
`host_name` (unknown types denied fail-closed), at most one
`host_name`, no duplicates. `requireOffer` makes an empty offer a
denial.

All denials are fail-closed and unmutated (only the denials
counter moves) and checked in a fixed order. Invalid input shape
(caller bug) throws unmutated.

## Caller contract and limits

Report the real ServerNameList, the real ack presence and the
real routed virtual host; abort the handshake on any denial. The
guard parses no wire, resolves no DNS, checks no certificate SAN,
does no ECH, and sends no alert. It is stricter than RFC 6066 in
one place: unknown name types are denied rather than ignored
(allowlist for the epoch plane). No WAN/NAT/public-network claim;
the external 72h canary remains a separate gate.
