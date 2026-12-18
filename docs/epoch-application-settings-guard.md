# EpochApplicationSettingsGuard (opt-in, default off, unwired)

TLS Application-Layer Protocol Settings (ALPS) discipline for
the epoch plane, in the spirit of draft-ietf-tls-alps (the
`application_settings` extension and its legacy codepoint
variant; ALPS is a draft, not an RFC, and the variant labels
here are abstract — no codepoint is asserted). Nothing wires
this guard yet; `enabled` defaults to `false`, in which case
every event is admitted and nothing is recorded, so
default/wire behavior is unchanged. No timers, no RNG, no
clock.

## Why

ALPN offer/selection (night77) decides which protocol was
negotiated, TLS extension placement (night80) decides where
extensions may appear, and hello-retry (night75) owns the
retry sequence — but nothing owns the settings binding: the
client lists the ALPN protocols it accepts settings for, and
the server may send settings in EncryptedExtensions only for
the protocol actually selected, only if that protocol was in
the client's settings list, and only under the same extension
variant the client offered. Settings bytes are opaque and
protocol-defined, so applying one protocol's settings to
another is a cross-protocol confusion, and mixing the legacy
and current variants silently disagrees about what was
negotiated.

## Contract

One instance per connection attempt. Report honestly, in
wire order:

1. `noteClientHello({variant, offeredProtocols})` — `variant`
   is `current`, `legacy` or `absent`; a present variant
   needs a non-empty, duplicate-free list (at most
   `maxOfferedProtocols`, default 16), `absent` needs none.
2. `noteSecondClientHello(same)` after a HelloRetryRequest —
   must repeat variant and list exactly; a retry does not
   renegotiate settings scope.
3. `noteAlpnSelection({selectedProtocol})` — the ALPN outcome
   (`null` = none selected). Whether the selection itself was
   legal is night77's call; here it is only the binding
   target.
4. `noteEncryptedExtensions({settingsVariant,
   settingsProtocol, settingsBytes})` — the server's settings
   extension (`absent` = none sent). Present settings require
   a client offer, an exact variant match, a selected
   protocol, settings for that protocol, that protocol in
   the client's settings list, and `settingsBytes` at most
   `maxSettingsBytes` (default 16384). Omitting settings is
   admissible unless the optional local policy
   `requireSettingsWhenOffered` (default `false`, not a draft
   requirement) is on and the selected protocol was offered.

Each event is noted at most once and in order. Denials are
fail-closed and unmutated (only the denials counter moves);
invalid input shape throws unmutated, even when disabled.
`snapshot()` exposes counts/flags only — never protocol names
or settings content. `reset()` restores initial state
(throws when disabled).

## Limits

Verdict only: parses no wire, reads no extension encoding,
never sees settings content (length only). The caller must
report honestly, in wire order; abort the handshake on
denial. No WAN/NAT claim; the external 72h canary remains a
separate gate. Wiring (`enabled=true` anywhere) is a separate
later decision.
