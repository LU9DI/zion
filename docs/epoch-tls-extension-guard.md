# EpochTlsExtensionGuard (opt-in, unwired, default off)

TLS 1.3 extension discipline for the epoch plane, in the spirit of
RFC 8446 §4.2 (plus RFC 9001 `quic_transport_parameters`). Neighbouring
guards judge individual extension *values* (ALPN, signature
algorithms, transport parameters, hello-retry group/cookie echo,
early-data/session-ticket admission); this guard owns the extension
layer itself. Only extension names cross the API — never values. The
caller maps every GREASE value (RFC 8701) to the name `grease`.

## Usage

```js
import { EpochTlsExtensionGuard } from '../src/epoch-tls-extension-guard.js';
const guard = new EpochTlsExtensionGuard({ enabled: true });
// Report each handshake message's complete extension list, in order.
// Abort the handshake on any { admitted: false, reason }.
guard.noteMessage({ message: 'client-hello',
  extensions: ['server_name', 'supported_versions', 'supported_groups',
    'key_share', 'signature_algorithms', 'alpn',
    'quic_transport_parameters'] });
guard.noteMessage({ message: 'server-hello',
  extensions: ['supported_versions', 'key_share'] });
guard.noteMessage({ message: 'encrypted-extensions',
  extensions: ['server_name', 'alpn'] });
guard.snapshot(); // counts/flags only
```

Options: `enabled` (default `false` — admits everything, records
nothing, `reset()` throws), `maxExtensionsPerMessage` (default 32,
4..64), `maxGreasePerMessage` (default 4, 0..16), `maxSessionTickets`
(default 8, 1..64). No timers, no clock, no RNG. One instance per
connection attempt; `reset()` restores the initial state.

## Rules (enabled only)

- Sequence: ClientHello first; at most one HelloRetryRequest then
  exactly one second ClientHello; ServerHello once;
  EncryptedExtensions once after ServerHello; CertificateRequest once
  after EncryptedExtensions and before Certificate; Certificate once
  after EncryptedExtensions; NewSessionTicket repeatable (capped)
  after EncryptedExtensions.
- Placement per RFC 8446 table 3 for the 18 registry extensions;
  `grease` only in ClientHello (never selected back). Unknown names
  denied fail-closed — an allowlist for the epoch plane, stricter
  than RFC 8446 for unknown ClientHello extensions.
- No duplicates within a message (grease excepted, capped);
  per-message count capped.
- Solicitedness: ServerHello / HelloRetryRequest /
  EncryptedExtensions / Certificate extensions must have been offered
  in the latest ClientHello (`cookie` in HelloRetryRequest excepted).
  CertificateRequest (server requirements) and NewSessionTicket
  (`early_data` signals future 0-RTT use of the ticket) are exempt.
- Coherence: `supported_versions` required in ClientHello,
  ServerHello, HelloRetryRequest; `pre_shared_key` last in
  ClientHello and accompanied by `psk_key_exchange_modes`;
  `early_data` in ClientHello only with `pre_shared_key` and never in
  the second ClientHello; `cookie` never in the first ClientHello;
  ServerHello carries `key_share` and/or `pre_shared_key`;
  HelloRetryRequest carries `key_share` and/or `cookie`;
  CertificateRequest carries `signature_algorithms`.
- Second ClientHello extension set (grease aside) may differ from the
  first only by `cookie`, `key_share`, `early_data` (RFC 8446 §4.1.2).
- 19 fail-closed, unmutated denial reasons: `client-hello-pending`,
  `message-out-of-order`, `session-ticket-limit`,
  `too-many-extensions`, `unknown-extension`,
  `extension-not-allowed-in-message`, `duplicate-extension`,
  `grease-limit`, `unsolicited-extension`, `pre-shared-key-not-last`,
  `supported-versions-missing`, `psk-modes-missing`,
  `early-data-without-psk`, `early-data-in-second-hello`,
  `cookie-in-first-hello`, `second-hello-extension-changed`,
  `server-hello-key-exchange-missing`, `hello-retry-empty`,
  `signature-algorithms-missing`. Invalid input shape throws
  `TypeError` unmutated.

## Limits

Verdict only: parses no wire, inspects no extension value, sends no
alert. Simplified RFC 8446: fixed registry (extensions outside it are
denied, not ignored), one Certificate message, no post-handshake
CertificateRequest distinction, no value-level judgement (neighbour
guards own those). Caller must report the real complete extension
lists and abort on denial. Default/wire behavior unchanged while
unwired; no WAN/NAT claim — the external 72h canary remains Lucas's
gate (hosts/cost/CA/genesis/TTL).
