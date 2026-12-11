# Peer message envelope v1 — canonical serialisation and test vectors

Published so an independent implementation can check the exact bytes Zion
signs, instead of reading `src/peer-security.js`
(`docs/BITCOIN_SECURITY_PRINCIPLES.md`: canonical serialisation "requires test
vectors before interoperability"; `docs/WHITEPAPER.md` section 12: keep public
test vectors). Machine-readable vectors:
[`peer-message-v1-test-vectors.json`](peer-message-v1-test-vectors.json),
exercised by `test/peer-message-test-vectors.test.js`. The Ed25519 seed in the
vector file is a public test-only value; never use it as a real identity.

## Signed body

The signature covers the UTF-8 canonical serialisation of exactly this object
(no `publicKeyPem`, no `signature`):

```json
{"nodeId":"<64 hex>","nonce":"<32-128 hex>","payload":{...},"timestamp":<ms>,"version":1}
```

- `nodeId` is the lowercase hex SHA-256 of the DER-encoded SPKI Ed25519
  public key.
- `signature` is Ed25519 over the canonical bytes, base64-encoded in the
  envelope. Ed25519 is deterministic, so the vector signatures reproduce
  exactly from the test seed.

## Canonical serialisation rules (as implemented in v1)

- Objects: plain objects only (prototype `Object.prototype` or `null`);
  keys sorted by UTF-16 code unit (JavaScript default string sort — note the
  `key-ordering` vector: `"10" < "2" < "Z" < "a" < "á"`), serialised as
  `{"key":value,...}` with no whitespace. Keys use JSON string escaping.
- Arrays: order preserved, `[value,...]`, no whitespace.
- Strings: JSON string escaping (`JSON.stringify` semantics); non-ASCII
  characters are emitted as raw UTF-8, not `\uXXXX` escapes.
- Numbers: finite only, `JSON.stringify` formatting (for example `1e+21`,
  `1e-7`, `0.1`); `NaN` and infinities are rejected. Integers above
  `Number.MAX_SAFE_INTEGER` lose precision before serialisation — protocol
  fields must stay within safe-integer range.
- `null` and booleans: literal `null` / `true` / `false`.
- `undefined`, functions, symbols, bigints and non-plain objects (for example
  `Date`) are rejected with `TypeError`; they have no stable JSON form.

## Limits of these vectors

They pin the peer envelope v1 only. The social message envelope
(`docs/SOCIAL_MESSAGING_PROTOCOL.md`, next-step 2) still needs its own
versioned wire format and vectors; its encryption currently uses
non-injectable randomness, so a deterministic vector needs an API decision
first. Passing these vectors proves byte-level agreement on the cases shown,
not interoperability of a deployed network and not production readiness.
