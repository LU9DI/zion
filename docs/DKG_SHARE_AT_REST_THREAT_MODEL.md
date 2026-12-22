# DKG share-at-rest threat model (issue #262, item 3)

Status: **written threat model only. Item 3 is NOT closed.**
Stale shares / share-at-rest for DKG remain open. This document records
what must be true before anyone claims otherwise, and what evidence is
missing. No seeds were invented for this document.

## What is missing (blocking evidence)

- The 3 old DKG seeds/shares referenced by the follow-up are **absent
  locally**; they were not available to this change, so no stale-share
  test against real old material could run.
- There is no DKG share implementation in `src/` at the time of
  writing (no `*dkg*` / threshold-share module; `fair-share-policy.js`
  and `epoch-fair-share-gate.js` are quota/fairness, not secret
  sharing). Any share-at-rest claim today would be about code that
  does not exist in this repository.

## Assets and adversaries

Assets: DKG secret shares at rest, share metadata (epoch, index,
threshold, group public key), and the mapping share -> node identity.
Adversaries: (a) disk/backup thief with the share file but not the
node's other keys; (b) co-tenant/process with read access to the data
directory; (c) operator of a decommissioned node retaining an old
share ("stale share") after rotation/resharing; (d) network peer
replaying an old share or old epoch transcript.

## Requirements before closing item 3

1. **Encryption at rest**: shares stored only encrypted under a key
   that is not stored beside them (node identity key or operator
   passphrase/KMS), AEAD with the share metadata (epoch, index,
   threshold, group key id, nodeId) as associated data, so a share
   cannot be transplanted to another epoch/node undetected.
2. **Epoch binding + stale-share rejection**: every share carries its
   DKG epoch and transcript hash; verification/signing paths reject
   shares from non-current epochs fail-closed (no silent fallback to
   an older epoch), and resharing/rotation provably invalidates the
   previous epoch's shares for new operations.
3. **Zeroization and copies**: plaintext shares exist only in memory
   for the operation, are wiped after use, and are never written to
   logs, backups, snapshots, or the repository. Backup/restore of the
   encrypted share file must be tested, including refusal of a
   tampered or wrong-epoch restore.
4. **Threshold honesty**: compromise of fewer than threshold shares
   (including stale ones from prior epochs, if epochs share a secret)
   must not reconstruct; if resharing keeps the same secret, stale
   shares count toward the threshold forever and must be treated as
   live secrets, not garbage.
5. **Tests with real vectors**: stale-share rejection, tampered
   at-rest file, wrong-epoch restore, and below-threshold
   reconstruction failure, run against the actual DKG implementation
   and, for the historical material, the 3 old seeds — which must be
   supplied by the operator through a secure channel, never committed.

## What can be done without the seeds

This threat model, plus (when DKG code lands) unit tests with fresh
locally generated shares for requirements 1-4. What cannot be done:
proving the 3 historical shares are stale/invalid, or that no copy of
them remains usable. Until the operator supplies or attests
destruction of that material, item 3 stays open and canary/promotion
claims must not cite it as closed.
