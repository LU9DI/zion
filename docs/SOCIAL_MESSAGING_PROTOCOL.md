# Zion social messaging protocol — experimental v1

`src/social-message-protocol.js` is a cryptographic building block for private messages. It is not a complete messaging service and does not itself deliver, store, synchronize, or acknowledge messages across peers.

## Envelope

1. Sender identity has separate Ed25519 signing and X25519 encryption key pairs.
2. For each message, the sender generates an ephemeral X25519 key pair and derives a shared secret with the recipient's X25519 public key.
3. HKDF-SHA-256 derives an AES-256-GCM key using the message salt and protocol-specific context.
4. AES-256-GCM encrypts UTF-8 plaintext and authenticates routing metadata (`version`, message ID, sender ID, recipient ID) as associated data.
5. The sender signs the canonical envelope using Ed25519. The recipient verifies the signature before decrypting.
6. The receiver can provide a trusted signing public key from a separately verified profile. Without that check, the signature proves possession of the private key corresponding to the key embedded in the envelope, not that the key truly belongs to the claimed username.
7. `SocialMessageReplayGuard` offers a bounded duplicate filter with `snapshot()`/`restore()` (validated fail-closed: exact shape, bounded IDs, no duplicates, no future-dated or over-capacity entries), so a caller can persist replay state across restarts inside the TTL window. The guard does no I/O itself; durability depends on the caller persisting the snapshot transactionally.

## Current limits and security status

- Maximum plaintext: 64 KiB per message.
- Key management, secure backup/recovery, key rotation/revocation, identity registration, profile-key binding, durable replay state, delivery receipts, offline queues, synchronization, and P2P transport are not implemented here.
- No ratchet or group messaging is implemented. This is not a claim of forward secrecy for stored conversation history: compromise of the recipient's long-term encryption key can expose recorded envelopes addressed to that key.
- JavaScript strings and private-key objects cannot be reliably zeroized by this module. Protect the process and key storage.
- The code has regression tests but has not undergone independent cryptographic review. Do not use it as a production security guarantee or expose it as a public messaging service yet.
- Canonical serialization is defined for the JSON-compatible values emitted by this module. Published vectors plus the strict conformance checks above pin v1; a cross-language implementation still needs its own interoperability testing before production use.

## Tests

Run `node --test test/social-message-protocol.test.js` and `npm test` from the repository root.

## Next required integration steps

1. Establish and verify user identity/profile keys. The local directory (`docs/SOCIAL_IDENTITY_DIRECTORY.md`) now pins the registration wire format with strict v1 conformance (closed field set, Ed25519/X25519 only, canonical proof) and a deterministic public vector (`docs/social-identity-registration-v1-test-vectors.json`); distributed trust bootstrap, rotation/revocation and recovery remain open.
2. Define a versioned, canonical wire format and cross-implementation test vectors. Deterministic v1 vectors for the envelope and acknowledgement now live in `docs/social-message-v1-test-vectors.json` (exercised by `test/social-message-test-vectors.test.js`); note the HKDF salt input is the UTF-8 bytes of the hex salt string and the AES-GCM AAD is `1:<id>:<senderId>:<recipientId>`. Strict v1 wire conformance is now enforced by the verifier/decryptor: closed envelope and acknowledgement field sets (unknown fields rejected even when signed), Ed25519 signing and X25519 encryption keys only, hex salt, and canonical base64 nonce/tag/ciphertext/signature with bounded key/signature text.
3. Add authenticated peer transport and a bounded offline mailbox/queue with explicit retention policy.
4. Persist replay protection and delivery state transactionally. The replay guard now exposes snapshot/restore for the caller to persist; transactional storage and delivery state remain open.
5. Add block/report/rate-limit controls and protect against spam, key substitution, replay, metadata leakage, and denial of service.
6. Commission independent protocol and implementation review before public release.
