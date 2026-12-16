# mTLS certificate lifecycle (opt-in, loopback-proven)

Pre-registered next step (`docs/LAUNCH_CHECKLIST.md`): "mTLS 3-node flow
with production-like cert lifecycle". This slice lands rotation and
revocation enforcement; it does **not** make mTLS the default, does not
issue certificates, and is not CRL/OCSP distribution or a public-network
claim.

## What exists

- Identity binding (`src/tls-identity.js`, opt-in
  `requireTlsIdentityBinding`): cert carries URI SAN
  `zion:node:<nodeId>` (or CN=nodeId); frames signed by another nodeId
  over a CA-valid cert are fenced. Own material is assessed at startup
  (validity window, key match, binding, rotate-soon window).
- Rotation: `transport.rotateTlsMaterial(tlsOptions)` assesses the new
  material first (validity, key match, binding when required, revoked
  fingerprint refused) and throws keeping the old material on any
  problem. On success it swaps the server secure context and the
  material used for new outbound dials, without restart. Established
  sessions are not torn down; revoke the old fingerprint explicitly if
  it must stop speaking immediately.
- Revocation: operator denylist of SHA-256 certificate fingerprints,
  via constructor option `tlsRevokedFingerprints` (default empty =
  previous behavior) or `transport.revokeTlsCertificate(fingerprint)`
  at runtime. Runtime revocation destroys live sessions presenting
  that certificate; future inbound accepts and outbound dials presenting
  it are refused (fail-closed, including an unidentifiable peer cert
  while a denylist is configured). A rotated certificate for the same
  nodeId has a different fingerprint and is unaffected. Starting with
  one's own certificate on the denylist is refused.

## Evidence

`test/mtls-3node-lifecycle.test.js`: three loopback nodes, all with
binding required, mesh PINGs; invalid rotation refused with old
material still serving; valid rotation serves/dials without restart;
revoking the old fingerprint does not fence the rotated node; revoking
a peer kills the live session and refuses reconnects while a node
without that denylist entry keeps talking to it; constructor denylist
fences inbound; own revoked cert refuses startup.

## Still open (launch checklist stays unchecked)

Production issuance (who runs the CA, proof of nodeId possession at
issuance), revocation distribution/freshness beyond the signed, TTL-bounded
trust manifest the public profile now requires
(`src/trust-manifest.js`; no CRL/OCSP or denylist gossip),
automated renewal scheduling, and any non-loopback
or multi-operator evidence. mTLS remains opt-in; making it default is
an owner decision.
