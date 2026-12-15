# Zion — install, use, and launch checklist

Status: pre-launch. This checklist records what is verified and what
still blocks a public launch; it is not a launch announcement.

## Install and verify (local)

Requires Node.js 20+ (Rust stable only for the storage sidecar):

```sh
npm ci
npm run check        # syntax check, all JS modules
npm test             # full suite; Postgres/Rust integration skip
                     # unless ZION_POSTGRES_TEST_URL / sidecar set
npm run demo
npm run client:demo  # encrypted upload/download round-trip, local
npm run cloud:preview  # UI preview at http://127.0.0.1:4173 (demo data)
```

What this proves: encrypted chunk storage primitives, fair-share
quota logic, content-safety screening/quarantine, signed witness
recovery, and bounded peer transport behave as tested on this
revision. What it does not prove: a live public network. There is
no validated libp2p/Kademlia deployment, bootstrap network, or NAT
traversal yet; the cloud UI is a preview, not a connected service.

## Launch checklist

- [ ] CI (`validate`) green on the release candidate commit,
      including real PostgreSQL integration and Rust sidecar tests
- [x] README states production gates honestly (no live-network,
      durability, or anonymity claim without evidence)
- [ ] Final license chosen and `LICENSE` added (owner decision;
      intentionally deferred, none applied yet)
- [ ] Live network: bootstrap peers, NAT traversal, and multi-operator
      deployment independently verified
- [ ] mTLS certificate issuance/rotation/revocation lifecycle
- [ ] Key lifecycle: rotation, recovery, and file-key sharing UX
- [ ] OS-level quotas (CPU/memory/disk/bandwidth) enforced, not only
      application-level accounting
- [ ] Sybil/eclipse/DDoS defenses validated under adversarial load
- [ ] Default witness policy decided (open decision, not assumed)
- [ ] Security review of the exact release revision; release manifest
      signed (`npm run manifest:sign`)
- [ ] Version bump, changelog entry, and tagged release — only on
      explicit owner order

Until the unchecked items close, do not expose a public network or
store the only copy of important files on Zion.
