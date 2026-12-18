# EpochCertificateCompressionGuard (opt-in, unwired, default off)

TLS certificate-compression discipline for the epoch plane, in the
spirit of RFC 8879 (`compress_certificate`). One instance per
connection. Nothing in the default path constructs or consults
it; enabling it is a separate, later decision.

## Why

Neighbours own adjacent layers — extension presence by name,
signature-algorithm negotiation, CertificateRequest client-auth
discipline, OCSP stapling, record size limits — but none owns
certificate compression. Without this owner, a
CompressedCertificate using an algorithm the receiver never
offered (or with no offer at all), an offer in the wrong message
for the role, a duplicate/empty/unknown-algorithm offer, a second
certificate from the same sender, a "compressed" certificate no
smaller than the original, or a tiny payload claiming a huge
uncompressed length (decompression bomb) all pass unchecked.
Certificate chains are among the largest handshake flights, so
this also protects relay/epoch bandwidth honestly.

## Contract

- Options: `enabled` (default `false`), `role` (`'client'`
  default | `'server'`), `maxUncompressedBytes` (default
  1048576, in `[1, 16777215]`), `maxExpansionRatio` (default
  100, in `[1, 1000]`). Disabled admits everything and records
  nothing, so default/wire behavior is unchanged.
- Known algorithms: `zlib`, `brotli`, `zstd`.
- `noteOffer({direction, message, algorithms})` — the client
  offers only in ClientHello, the server only in
  CertificateRequest; at most one offer per direction, none
  after the certificate it applies to, non-empty distinct known
  algorithms only.
- `noteCertificate({direction, compressed, algorithm,
  compressedLength, uncompressedLength})` — at most one
  certificate per sender. Plain certificates carry no algorithm
  and equal lengths. Compressed certificates must use an
  algorithm from the receiver's offer, be strictly smaller than
  the original, fit `maxUncompressedBytes`, and stay within
  `maxExpansionRatio`.
- Denials are fail-closed and unmutated (only the denials counter
  moves). Invalid shape/type (caller bug) throws unmutated.
  `reset()` restores the initial state and throws when disabled.
  `snapshot()` exposes counts/flags only — never an algorithm
  name or a length.
- No timers, no clock, no RNG.

## Caller duties and non-claims

Report each offer and certificate honestly, in wire order, and
abort on any denial. The guard parses no wire, decompresses
nothing, and sends no alert; fictional reports give a fictional
verdict. One certificate per sender and the expansion-ratio bound
are stricter local policies, stated as such. It is not extension
presence, not signature algorithms, not CertificateRequest
discipline, and not OCSP. No WAN/NAT claim: evidence is
local/synthetic until the external 72h canary gate, which stays
Lucas's call (hosts/cost/CA/genesis/TTL).
