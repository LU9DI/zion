# EpochEncryptedClientHelloGuard (opt-in, default off, unwired)

Encrypted Client Hello (ECH) discipline for the epoch plane,
in the spirit of draft-ietf-tls-esni (ECH is a draft, not an
RFC; the offer labels here are abstract — no codepoint is
asserted). Nothing wires this guard yet; `enabled` defaults
to `false`, in which case every event is admitted and nothing
is recorded, so default/wire behavior is unchanged. No
timers, no RNG, no clock.

## Why

SNI discipline (night81), TLS extension placement (night80),
hello-retry (night75) and the ALPS settings binding (night95)
own adjacent layers — but nothing owns the ECH
offer/acceptance binding. The client offers an encrypted
inner hello under one config (outer name = the config's
public name), a GREASE offer that only keeps the extension
exercised, or no offer; the server either accepts — proved
by a valid acceptance signal, never by assertion alone — or
does not, and may then hand back retry configs, which the
client may only trust once the outer certificate (for the
public name) is verified. Without that owner, wiring can be
talked into treating a rejected or GREASE offer as accepted
(inner names/parameters silently exposed or misbound),
trusting retry configs from an unverified outer endpoint (a
redirection primitive), or letting a hello-retry swap the
config under an in-flight offer.

## Contract

One instance per connection attempt. Report honestly, in
wire order:

1. `noteClientHello({offerKind, configId, payloadBytes,
   outerNameIsPublicName})` — `offerKind` is `real`,
   `grease` or `absent`. A real offer needs a `configId`
   (0..255), a non-empty payload of at most
   `maxPayloadBytes` (default 16384) and the outer name
   equal to the config's public name; GREASE needs a config
   id and capped payload and claims no public name; `absent`
   carries none of the three.
2. `noteSecondClientHello(same)` after a HelloRetryRequest —
   must repeat `offerKind` and `configId` exactly (payload
   is re-encrypted, so its length may change).
3. `noteServerHello({accepted, signalValid})` — acceptance
   is admitted only for a real offer with a valid acceptance
   signal: never without an offer, never for GREASE, never
   on an invalid signal; a valid signal without acceptance
   is a contradiction. Non-acceptance is admissible unless
   the optional local policy `requireEchAcceptance`
   (default `false`, not a draft requirement) is on and the
   offer was real.
4. `noteEncryptedExtensions({retryConfigCount,
   outerCertificateVerified})` — retry configs (at most
   `maxRetryConfigs`, default 8) only after a non-accepted
   real or GREASE offer and only once the outer certificate
   is verified; never after acceptance, never without an
   offer.

Each event is noted at most once and in order. Denials are
fail-closed and unmutated (only the denials counter moves);
invalid input shape throws unmutated, even when disabled.
`snapshot()` exposes counts/flags only — never config ids,
names or payload content. `reset()` restores initial state
(throws when disabled).

## Limits

Verdict only: parses no wire, decrypts nothing, checks no
HPKE suite, fetches no configs, never sees inner-hello
content (payload length only). The caller must report
honestly, in wire order; abort the handshake on denial. No
WAN/NAT claim; the external 72h canary remains a separate
gate. Wiring (`enabled=true` anywhere) is a separate later
decision.
