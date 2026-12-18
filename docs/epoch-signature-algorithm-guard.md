# EpochSignatureAlgorithmGuard (opt-in, unwired)

Client-side signature-algorithm negotiation discipline for the epoch
plane, in the spirit of RFC 8446 §4.2.3 (`signature_algorithms` /
`signature_algorithms_cert`), §4.4.2/§4.4.3 (Certificate /
CertificateVerify) and RFC 8701 (GREASE). `enabled` defaults to
`false`; nothing is wired, no timers, no clock, no RNG,
default/wire behavior unchanged.

## Why

Negotiation (night42) pins version/capability agreement, hello-retry
(night75) owns the retry sequence including which group gets a key
share, ALPN (night77) owns the protocol offer/select sequence,
key-update/key-usage own traffic keys after the handshake — none owns
which signature scheme the peer may use. A server signing
CertificateVerify with a scheme never offered, falling back to a
SHA-1/MD5-era scheme, using `rsa_pkcs1_sha256` in CertificateVerify
(forbidden in TLS 1.3), presenting a certificate signed outside
`signature_algorithms_cert`, selecting a GREASE value, or sending
CertificateVerify before/without Certificate would pass every other
guard.

## Semantics

One instance per connection attempt. The caller reports
`noteOffer({schemes, certSchemes})` (client's `signature_algorithms`
in preference order; `certSchemes` is the
`signature_algorithms_cert` list, or `null` when absent — then
`signature_algorithms` also governs certificates, per RFC 8446),
then either `noteCertificate({scheme})` +
`noteCertificateVerify({scheme})`, or `noteNoCertificate()` for a
PSK-only handshake.

Schemes are uint16 codepoints, opaque beyond three classes: weak
legacy schemes (MD5/SHA-1/SHA-224 RSA/DSA/ECDSA rows), `rsa_pkcs1_*`
(legal in certificates, forbidden in CertificateVerify), and GREASE
values (`0x0a0a`…`0xfafa`, may be offered, never selected, not
selectable, repeated GREASE legal). Server preference is legal — any
selectable offered scheme may be chosen; the verdict carries its
0-based rank among selectable entries.

Denials are fail-closed and unmutated (only the denials counter
moves), in fixed order per call: `already-offered`, `offer-empty`,
`offer-too-large` (over `maxOffered`, default 16, range 1–64,
counting GREASE entries), `duplicate-offer`, `offer-no-selectable`
(GREASE-only), `cert-offer-empty`, `cert-offer-too-large`,
`duplicate-cert-offer`, `cert-offer-no-selectable`, `no-offer`,
`already-certificate`, `already-certificate-verify`,
`already-no-certificate`, `certificate-not-expected` (Certificate or
CertificateVerify after a PSK-only note), `certificate-pending`
(CertificateVerify before Certificate), `weak-scheme`,
`grease-selected`, `pkcs1-not-allowed-for-certificate-verify`,
`scheme-not-offered-for-certificate`, `scheme-not-offered`.

Exact-keys validation; invalid shape/type throws unmutated. A locally
offered weak scheme, or `rsa_pkcs1_*` in `schemes`, is a caller bug
and throws; the same codepoints from the peer are denied. Disabled
admits everything and records nothing; `reset()` throws when
disabled. `snapshot()` exposes counts/flags only — never scheme
values.

## Limits

Verdict only: parses no wire, sends no alert, verifies no signature
or certificate chain. Caller must report the real authenticated
offer/selections and abort on any denial. Not version/capability
negotiation, not ALPN, not key-share/group selection, not
certificate path validation. No WAN/NAT claim; the external 72h
canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
