# Default witness policy — decision record

Status: decided 2026-12-15 (owner: "prossiga com witness"), reversible.
Implementation: `src/witness-policy.js`
(`DEFAULT_WITNESS_POLICY`, `resolveWitnessPolicy(overrides)`),
tests: `test/witness-policy.test.js`.

## Choice

| Field | Default |
|---|---|
| Witness set / threshold | **n=21, k=12** cosignatures |
| Participation | **opt-in per node** (opted-out: no relay, no cosign) |
| Gossip | fanout=2, rounds=6 (12 finite contacts) |
| Model assumptions | optIn=1, malicious fraction 0.25 (< 1/3) |
| Split view | honest witness **abstains** on operator-signed fork |

## Why this point

It is the minimal neighborhood-robust point already measured in this
repo (`scanWitnessGossipRobustRegion`,
`docs/WITNESS_GOSSIP_PROTOCOL_EXPERIMENTAL.md`): base plus the guard
neighborhood (optIn −5pp, +1 malicious witness, 2% abstention) all keep
honest-quorum probability > 0.90 and conflicting-quorum probability
< 0.01, under both finite contacts=12 and perfect gossip (worst quorum
0.9356, worst conflict 0.00843). The smaller studied points are fragile
under the same guard (13/8; 16/9 with +1-malicious conflict 0.0334), so
they are not defaults.

## Limits (unchanged)

- Finite-contact gossip never "qualifies"; the guard warning stays
  visible in `resolveWitnessPolicy()` output and acknowledgement is
  still required before running a round.
- This is a starting configuration for opted-in deployments, not a
  production/security claim, and it is not wired into non-witness
  default paths. Transport is still in-memory in the gossip protocol;
  no network/persistence/discovery claim.
- If fewer than 21 witnesses are actually available, do not silently
  scale k down: pass explicit overrides and read the guard result
  (a fragile override is reported as fragile).

## Reversing / reconfiguring

Any field can be overridden (`resolveWitnessPolicy({ n, k, ... })`),
and `{ enabled: false }` disables the policy entirely. Changing the
default itself is a one-object edit in `src/witness-policy.js` plus
this record.
