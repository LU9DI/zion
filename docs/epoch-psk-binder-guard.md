# EpochPskBinderGuard (opt-in, unwired, default off)

Pre-shared-key offer/selection discipline for the epoch plane, in
the spirit of RFC 8446 §4.2.11 (`pre_shared_key` identities and
binders), §4.2.9 (`psk_key_exchange_modes`) and §4.3.1
(`selected_identity`). One instance per connection. Disabled
(the default) admits everything and records nothing, so
default/wire behavior is unchanged. No timers, no clock, no RNG.

## Why

Queued neighbours own adjacent layers — extension placement
(night80, which only positions `pre_shared_key` last and checks
`psk_key_exchange_modes` is present, by name), session tickets
(nights 39/64, the resumption credential), early data (night57,
the 0-RTT window), key schedule (night79) — but none owns the
identity/binder/selection binding: duplicate identities, a
binder count or length that disagrees with the identities/hash,
an unknown or duplicated key-exchange mode, a retry offer that
silently swaps the identity set, a server selecting an index
never offered or a PSK whose binder did not verify, or a
`psk_dhe_ke` selection with no (EC)DHE share would pass every
other guard.

## API

- `new EpochPskBinderGuard({ enabled = false, allowPsk = true,
  requireDhe = false, maxIdentities = 8, maxIdentityBytes = 1024 })`
- `noteOffer({ phase, modes, identities, binderLengths, hash })`
  per ClientHello carrying `pre_shared_key`; `phase` is
  `'initial'` or `'retry'` (second ClientHello after a
  HelloRetryRequest), `identities` are hex strings,
  `binderLengths` one byte length per binder in identity order,
  `hash` is `'sha256' | 'sha384' | 'sha512'`.
- `noteSelection({ selectedIndex, binderValid, mode,
  dheSharePresent })` once for the ServerHello outcome;
  `selectedIndex: -1` means no PSK selected.
- `reset()` (throws when disabled), `snapshot()` — counts/flags
  only, never an identity.

Verdicts are `{ admitted, reason }`; denials are fail-closed and
unmutated (only the denials counter moves), checked in a fixed
order. Invalid shape/type (caller bug) throws unmutated.

## Rules

- Offer: `allowPsk` gates any offer; one initial offer, then at
  most one retry carrying the identical identity list (same
  order, case-insensitive) and identical mode set. 1..`maxIdentities`
  identities, each non-empty even-length hex of at most
  `maxIdentityBytes`, unique case-insensitively. Exactly one
  binder per identity, each exactly the hash length (32/48/64).
- Modes: 1..2 of `psk_ke` / `psk_dhe_ke`, no duplicates;
  `requireDhe` demands `psk_dhe_ke` be offered (no PSK-only,
  no-forward-secrecy offers).
- Selection: at most once, only after an offer; index `-1` or an
  offered index. A selected PSK requires `binderValid === true`
  and an offered mode; `psk_dhe_ke` requires `dheSharePresent`,
  `psk_ke` forbids claiming one. No selection requires
  `mode === null` and `binderValid === false`.

29 denial reasons: `psk-not-allowed`, `offer-after-selection`,
`duplicate-offer`, `retry-without-offer`, `duplicate-retry-offer`,
`modes-empty`, `duplicate-mode`, `unknown-mode`,
`dhe-mode-required`, `identities-empty`, `too-many-identities`,
`invalid-identity`, `identity-too-long`, `duplicate-identity`,
`unknown-hash`, `binder-count-mismatch`,
`binder-length-mismatch`, `retry-identity-mismatch`,
`retry-mode-mismatch`, `selection-without-offer`,
`duplicate-selection`, `selected-index-out-of-range`,
`mode-without-selection`, `binder-valid-without-selection`,
`binder-invalid`, `mode-required`, `mode-not-offered`,
`dhe-share-required`, `spurious-dhe-share`.

## Caller contract and limits

Report the real identities, binder lengths and modes from the
wire, verify the selected binder cryptographically yourself, and
abort on any denial. The guard parses no wire, derives no
binder, decrypts no ticket, sends no alert; fictional reports
give a fictional verdict. Not extension placement (night80), not
ticket issuance/lifetime (nights 39/64), not early-data
admission (night57), not key derivation (night79). No WAN/NAT
claim; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
