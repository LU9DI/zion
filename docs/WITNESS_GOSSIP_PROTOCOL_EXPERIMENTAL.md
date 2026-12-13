# Witness gossip protocol (experimental, Research Preview)

Status: **experimental, opt-in only**. Not wired into any default path.
No maturity, security, or production claim. Witness remains opt-in and
the quorum policy remains an open decision.

## What exists

`src/witness-gossip-protocol-experimental.js` integrates the mechanism
approved in PRs #165–#169 into one executable multi-node protocol:

- Operator-signed fork announcements travel as JSON wire objects
  (`encodeForkAnnouncement`); only operator signatures enter a node's
  local view — witness-signed forks are uncorroborated and can never
  force abstention.
- Finite-contact gossip: each honest opted-in node contacts `fanout`
  seeded-random peers per round for `rounds` rounds and exchanges known
  announcements. Malicious nodes never relay and cosign every fork;
  opted-out nodes neither relay nor cosign.
- An honest node that knows a conflicting operator announcement
  abstains; otherwise it cosigns through the real `WitnessCosigner`
  (anti-rollback state included).
- Cosignatures assemble into a quorum certificate verifiable standalone
  (`verifyQuorumCertificate`, one vote per witness), and a split view
  yields attributable operator equivocation evidence.
- Transport is in-memory: no network, persistence, or peer discovery is
  claimed. Demo: `npm run demo:witness-gossip`.

The N=13, k=8 point (perfect gossip: quorum 0.9198, conflict 0.0056) is
**fragile** under the guard from PR #168, and finite contacts never
"qualify", so a run refuses unless the caller passes
`acknowledgeExperimental: true`.

## Experiment (thresholds fixed before running)

Executable finite-contact protocol at N=13, k=8, optIn=1,
malicious=0.25, fanout=2, rounds=4, seeded, real Ed25519
cosignatures/certificates every trial (2000 single-fork + 3000
split-view + 500 no-gossip control trials, in
`test/witness-gossip-protocol-experimental.test.js`).

Pass iff all of:

- P(honest quorum, single fork) > 0.90
- P(conflicting quorums, split view) < 0.01
- mean honest split detection ≥ 0.95
- positive control fanout=0: P(conflicting quorums) > 0.10

Verdict: **PASS** on all pre-fixed thresholds (seeded, deterministic):
P(honest quorum) = 0.9305 > 0.90 (exact perfect-gossip reference
0.9198); P(conflicting quorums) = 0.0070 < 0.01 (perfect gossip
0.0056 — the finite-contact cost is visible); mean honest split
detection = 0.9940 ≥ 0.95; no-gossip control conflict = 0.326 > 0.10;
mean contacts/trial = 77.95. This does **not** qualify N=13,k=8: the
point remains fragile to neighborhood shifts (PR #167/#168) and
witness stays opt-in.
