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

## Cycle: disconnect/recovery robustness (thresholds fixed BEFORE running)

Question: do honest nodes that are unavailable during gossip, then
reconnect and anti-entropy sync (fanout=2 peers) before deciding,
recover split detection without creating conflicting quorums, and does
a restarted node recover its operator-announcement view from exported
state (re-validated on import)? N=16, k=9, optIn=1, malicious=0.25,
fanout=2, rounds=4, each honest node independently unavailable during
gossip w.p. 0.30, seeded, real Ed25519 (1000 single-fork + 2000
split-view + 500 no-recovery control trials).

Pass iff all of: P(honest quorum, single fork, after recovery) > 0.90;
P(conflicting quorums, split view, after recovery) < 0.01; mean split
detection among recovered honest nodes >= 0.95; no-recovery control
mean detection among unavailable honest nodes <= 0.05 (they only ever
saw their own view). Verdict recorded below only after measurement.

Verdict: v1 (recovery contacts wasted on unavailable/malicious peers)
**FAILED** conflict = 0.0105 >= 0.01. Fix, thresholds unchanged:
recovery retries other peers until 2 successful syncs (<=8 attempts).
v2 **PASS**: P(honest quorum) = 0.977 > 0.90; P(conflicting quorums)
= 0.007 < 0.01; mean recovered detection = 0.9928 >= 0.95; no-recovery
control detection = 0 <= 0.05. Unavailable nodes neither receive,
relay, nor cosign; exported announcement state re-validates every wire
on import (tampered/foreign rejected, counted). Still opt-in,
in-memory; no persistence/network claim, N=16,k=9 not thereby qualified.

## Cycle: parameter guards N=13,k=8 vs N=16,k=9 + reproducible demo (thresholds fixed BEFORE running)

Audit note: under the existing neighborhood guard neither point is
"qualified" (perfect gossip: 13/8 = 0.9198/0.0056 fragile; 16/9 =
0.9729/0.0075, +1-malicious neighborhood conflict 0.0334, also
fragile). Guards must say so, reject structurally unsafe parameters
(k <= n/2, k > n, malicious >= 1/3, expected honest opted-in < k,
out-of-range fanout/rounds/optIn), and require explicit experimental
acknowledgement for fragile/unqualified/finite-contact configs.
Demo must be byte-identical across two runs (seeded keys/schedule).

Experiment: finite-contact fanout=2, rounds=6, optIn=1, malicious=0.25,
seeded, real Ed25519, 1000 single-fork + 2000 split-view trials per
preset. Pass iff all of: both presets guard-status 'fragile' (never
'qualified'); 16/9 P(honest quorum) > 0.90 and >= 13/8 value + 0.03;
16/9 P(conflicting quorums) < 0.01; 16/9 mean split detection >= 0.95;
demo output identical across two runs. Verdict below after measurement.

Verdict: **PASS** on all pre-fixed thresholds: both presets guard
'fragile', never 'qualified'; finite-contact 13/8 quorum 0.915 /
conflict 0.0065 / detection 0.997; 16/9 quorum 0.975 (> 0.90, margin
+0.060 >= +0.03) / conflict 0.0075 (< 0.01) / detection 0.998
(>= 0.95); demo byte-identical across two runs (6 JSON lines, both
presets, split + recovery scenarios). Unsafe parameters (k <= n/2,
k > n, malicious >= 1/3, expected honest opted-in < k, out-of-range)
are rejected by `validateWitnessGossipParameters` and by the protocol
entry point even with acknowledgement. Witness remains opt-in; 16/9
is the stronger measured point, not a qualified/policy default.

## Cycle: robust parameter region (thresholds fixed BEFORE running)

Question: 13/8 and 16/9 are fragile (+1-malicious conflict 0.0334 at
16/9); does a neighborhood-robust point exist at larger n, and what is
the exact conditional region? Exact scan (no Monte Carlo): n=17..64,
k=floor(n/2)+1..n, optIn=1, malicious=0.25. A point is ROBUST iff base
AND every existing guard-neighborhood shift (optIn-0.05, malicious+1/n,
2% induced abstention) keep P(honest quorum)>0.90 and
P(conflicting quorums)<0.01, under BOTH perfect gossip and finite
contacts=12 (fanout=2 x rounds=6, the demo regime). Pass iff a robust
point exists with n<=64; report the minimal n, its full robust k
interval, and worst-case (min quorum / max conflict) over base+
neighborhood at the interval midpoint. The region is conditional:
robust only inside the scanned regime/shifts, finite contacts still
never "qualify", witness stays opt-in, no crypto/default change.
Verdict recorded below only after measurement.

Verdict: **PASS** -- robust region exists. Minimal point n=21, k=12
(unique k at n=21): worst case over base + neighborhood, perfect and
contacts=12, is quorum 0.9356 > 0.90 and conflict 0.00843 < 0.01
(vs 16/9 +1-malicious conflict 0.0334). Every n=21..64 has a nonempty
robust k interval, widening with n (n=24: k=13..14; n=32: k=17..19;
n=64: k=33..41); no n=17..20 point is robust. Integrated opt-in:
`scanWitnessGossipRobustRegion` (exact, returns interval per n),
guard status `robust-conditional` at finite contacts (never
`qualified`, acknowledgement still required), preset
`experimental21of12` in the reproducible demo (9 lines: single-fork
quorum 21/21, split detection 18/18, no conflicting quorums,
equivocation evidence, 4/4 recovered). Conditional only: robustness
is proven for the scanned regime/shifts, not beyond them; witness
stays opt-in, no crypto/default/policy change.

## Cycle: partition + disconnect, heal before decision at 21/12 (thresholds fixed BEFORE running)

Gap: recovery was measured at fragile 16/9 without a network
partition; the classic equivocation is a split aligned with the
partition (operator shows fork A to one side, fork B to the other),
which intra-partition gossip cannot detect. Question: at the minimal
robust point 21/12 (fanout=2, rounds=6, optIn=1, malicious=0.25),
with each node independently partitioned w.p. 0.5 (cross-partition
contacts blocked/wasted), each honest node unavailable during gossip
w.p. 0.30, then partition heal + recovery, where every honest
opted-in node anti-entropy syncs healFanout=2 successful peers
(<=8 attempts) before deciding: does detection recover without
conflicting quorums or losing the single-fork quorum? Seeded, real
Ed25519, 1500 single-fork + 4000 partition-aligned split-view + 500
no-heal/no-recovery control trials. Recovery syncs respect the
partition; only the heal phase crosses it.

Pass iff all of: P(honest quorum, single fork, after heal) > 0.90;
P(conflicting quorums, partition-aligned split, after heal) < 0.01;
mean honest split detection after heal >= 0.95; positive control
(no heal, no recovery) P(conflicting quorums) > 0.05 and mean honest
detection <= 0.05. Demo gains a deterministic partition+heal
scenario per preset (12 lines, byte-identical across runs).
Verdict recorded below only after measurement.

Verdict: v1 (random heal peers) left 1/21 honest nodes undetected
in unit testing (both syncs same-side, nobody synced back) -- not a
guarantee. Fix, thresholds unchanged: deterministic roster-ring
heal, each honest node syncs the next healFanout=2 usable peers in
roster order (wrapping, skipping unusable) for healRounds=2 passes;
two passes over the honest ring propagate every known announcement
to every honest node for any partition. v2 **PASS** on all
pre-fixed thresholds: P(honest quorum) = 0.978 > 0.90;
P(conflicting quorums) = 0.00225 < 0.01 (residual = malicious>=k
trials; honest detection is total); mean honest detection = 1
>= 0.95; no-heal/no-recovery control conflict = 0.13 > 0.05 with
detection = 0 <= 0.05, i.e. the partition-aligned split is
invisible and dangerous without heal. Demo: 12 lines, partition+heal
at 21/12 blockedContacts=95, healContacts=84, detection 18/18, no
conflicting quorums, equivocation evidence. Still opt-in, in-memory;
no network/persistence/policy claim, 21/12 not thereby a default.

## Cycle: heal churn + late rejoin, rejoin-triggered re-heal at 21/12 (thresholds fixed BEFORE running)

Gap: heal assumed every honest node present during heal. A node that
churns during heal and rejoins after it decides on its stale seeded
view and cosigns its partition's fork; also, if every honest node on
one partition side churns, the healed side never learns the other
fork, so syncing only the rejoiners cannot repair the healed nodes.
Mechanism (opt-in): `healChurnIndices` miss the heal phase and rejoin
after it; with `rejoinSyncBeforeDecision`, any rejoin invalidates
heal completeness and triggers a fresh full roster-ring heal
(healFanout=2, healRounds=2 passes over all usable honest nodes)
before deciding, fail-closed: a rejoiner that syncs zero usable
peers stays unavailable for the decision instead of cosigning stale.
Regime as partition+heal cycle (21/12, fanout=2, rounds=6,
optIn=1, malicious=0.25, partition w.p. 0.5, honest unavailable
w.p. 0.30 with recovery, heal) plus each honest node churns during
heal w.p. 0.40. Seeded, real Ed25519, 1000 single-fork + 3000
partition-aligned split + 500 control (churn+rejoin, no re-heal)
trials.

Pass iff all of: P(honest quorum, single fork) > 0.90;
P(conflicting quorums, split) < 0.01; mean honest split detection
>= 0.95; control mean detection <= 0.75 and control mean honest
cosignatures across both forks >= 2 (stale rejoiners really cosign).
Verdict recorded below only after measurement.

Verdict: **PASS** on all pre-fixed thresholds: P(honest quorum) =
0.974 > 0.90; P(conflicting quorums) = 0.00133 < 0.01 (residual =
malicious>=k trials); mean honest detection = 1 >= 0.95. Control
(churn+rejoin, no re-heal): detection 0.591 <= 0.75 and 6.388 mean
honest cosignatures across both forks >= 2, i.e. stale rejoiners
really cosign and the healed side can miss the other fork entirely
(unit case: whole B side churns, detection 0/21 without re-heal,
21/21 with). Isolated rejoiner syncing zero usable peers is
fail-closed (unavailable at decision, no stale cosignature).
Integrated opt-in: `healChurnIndices` + `rejoinSyncBeforeDecision`
(rejoin triggers full ring re-heal; reports rejoined/rejoinContacts/
rejoinFailClosed). Still opt-in, in-memory; no network/persistence/
policy claim, 21/12 not thereby a default.

## Cycle: blind heal, no malicious-oracle peer skipping at 21/12 (thresholds fixed BEFORE running)

Gap: roster-ring heal (and rejoin re-heal) skip malicious peers using
ground truth (`!malicious`), which no real node knows. A malicious
peer can instead answer heal sync with a fake-empty announcement set,
indistinguishable from an honest node that knows nothing, so the
attempt is spent and propagation can be blocked by a run of malicious
roster neighbours. Mechanism (opt-in): `healBlindPeers` -- ring heal
contacts the next healFanout=4 opted-in available roster peers
regardless of malicious status (opted-out/unavailable are observable
and still skipped); malicious peers withhold/fake-empty and the
attempt counts toward fanout, jumping malicious runs of length <=3.
Rejoin fail-closed under blind heal triggers only on zero peers
contacted (fake-empty cannot be distinguished). Regime as heal-churn
cycle (21/12, fanout=2, rounds=6, optIn=1, malicious=0.25, partition
w.p. 0.5, honest unavailable w.p. 0.30 with recovery, heal churn w.p.
0.40, rejoin re-heal), now with blind heal/re-heal. Seeded, real
Ed25519, 1000 single-fork + 3000 partition-aligned split trials.

Pass iff all of: P(honest quorum, single fork) > 0.90;
P(conflicting quorums, split) < 0.01; mean honest split detection
>= 0.95; deterministic adversarial control: roster arcs of honest
A-view / B-view nodes separated by runs of 2 malicious, partition
aligned with arcs -- blind healFanout=2 detection = 0 (blocked, the
oracle assumption was load-bearing) and blind healFanout=4 detection
= all honest. Recovery sync still assumes malicious refusal is
detectable; that oracle is out of scope here. Verdict recorded below
only after measurement.

Verdict: **PASS** on all pre-fixed thresholds: P(honest quorum) =
0.977 > 0.90; P(conflicting quorums) = 0.00233 < 0.01; mean honest
detection = 0.99977 >= 0.95 (vs oracle heal 0.974/0.00133/1.0 --
blindness costs a little conflict/detection, within thresholds).
Adversarial control as pre-fixed: blind healFanout=2 detection 0/17
honest across runs of 2 malicious, blind healFanout=4 detection
17/17 with equivocation evidence and zero honest cosignatures.
Integrated opt-in: `healBlindPeers` (heal + rejoin re-heal contact
next healFanout opted-in available roster peers, malicious
fake-empty counts as a spent attempt). Residual oracles/gaps:
recovery sync still assumes malicious refusal is detectable, blind
rejoin fail-closed only on zero peers contacted, malicious runs
>= healFanout still block an arc. Still opt-in, in-memory; no
network/persistence/policy claim, 21/12 not thereby a default.

## Cycle: dispersed blind heal vs malicious runs >= healFanout at 21/12 (thresholds fixed BEFORE running)

Gap: blind roster-ring heal contacts the next healFanout=4 contiguous
roster peers, so a run of >=4 malicious neighbours fake-empties every
attempt and blocks an honest arc entirely (residual gap of the blind
heal cycle). Mechanism (opt-in): `healDispersedPeers` -- same fanout
and contact budget, but candidate offsets are dispersed over the
roster: stride = floor((N-1)/healFanout) (=5 at 21/4), offsets
1, 1+stride, 1+2*stride, ... then 2, 2+stride, ... (observable
opted-out/unavailable peers still skipped, malicious fake-empty still
counts as a spent attempt). A contiguous malicious run can then waste
at most one of a node's first healFanout contacts; blocking a node
requires malicious peers at dispersed positions, and disconnecting
the honest circulant graph requires a vertex cut, not a run. Regime
as blind-heal cycle (21/12, fanout=2, rounds=6, optIn=1,
malicious=0.25, partition w.p. 0.5, honest unavailable w.p. 0.30 with
recovery, heal churn w.p. 0.40, rejoin re-heal), now with dispersed
blind heal/re-heal at healFanout=4. Seeded, real Ed25519, 1000
single-fork + 3000 partition-aligned split trials.

Pass iff all of: P(honest quorum, single fork) > 0.90;
P(conflicting quorums, split) < 0.01; mean honest split detection
>= 0.95; deterministic adversarial control: honest A/B arcs separated
by runs of 4 malicious on both sides (8 malicious, 13 honest),
partition aligned with arcs -- contiguous blind healFanout=4
detection = 0 (run >= fanout blocks) and dispersed blind
healFanout=4 detection = all 13 honest with zero honest
cosignatures. Recovery-sync oracle remains out of scope. Verdict
recorded below only after measurement.

Verdict: **PASS** on all pre-fixed thresholds: P(honest quorum) =
0.981 > 0.90; P(conflicting quorums) = 0.00133 < 0.01; mean honest
detection = 0.99997 >= 0.95 (vs contiguous blind heal
0.977/0.00233/0.99977 at same fanout/budget -- dispersion strictly
helps here). Adversarial control as pre-fixed: contiguous blind
healFanout=4 detection 0/13 honest across runs of 4 malicious,
dispersed blind healFanout=4 detection 13/13 with equivocation
evidence and zero honest cosignatures. Integrated opt-in:
`healDispersedPeers` (strided candidate offsets in ring heal +
rejoin re-heal; non-dispersed path unchanged, stride=1). Residual
gaps: malicious peers at dispersed positions / a vertex cut of the
circulant graph can still block, recovery sync still assumes
malicious refusal is detectable, blind rejoin fail-closed only on
zero peers contacted. Still opt-in, in-memory; no
network/persistence/policy claim, 21/12 not thereby a default.

## Cycle: rotating dispersed heal vs vertex cut + blind recovery (thresholds fixed BEFORE running)

Gaps: (a) fixed dispersed offsets {1,6,11,16} at 21/4 form a circulant
graph whose vertex cut isolates one honest node with 8 malicious at its
undirected neighbours {1,5,6,10,11,15,16,20}; healRounds=2 repeats the
same contacts. (b) Recovery sync is an oracle: it retries (<=4x) until
recoveryFanout honest syncs, i.e. malicious refusal is detectable.
Mechanisms (opt-in): `healDispersedRotation` -- each heal pass starts
healFanout offsets later in the dispersed offset list (pass 2 contacts
{2,7,12,17}), same per-pass fanout/budget, distinct peers across passes,
so isolating a node needs blocking 16 distinct neighbours at 21/4/2
passes; `recoveryBlindPeers` -- exactly recoveryFanout distinct
dispersed-offset contacts, malicious fake-empty and cross-partition
block count as spent, only observable opted-out/unavailable peers are
skipped, no retry-until-honest. Regime as dispersed cycle (21/12,
fanout=2, rounds=6, optIn=1, malicious=0.25, partition w.p. 0.5, honest
unavailable w.p. 0.30, heal churn w.p. 0.40, rejoin re-heal), now
healFanout=4 dispersed+rotating blind, recoveryFanout=4 blind (<= the
oracle's 8-attempt budget). Seeded, real Ed25519, 1000 single-fork +
3000 partition-aligned split trials.

Pass iff all of: P(honest quorum, single fork) > 0.90;
P(conflicting quorums, split) < 0.01; mean honest split detection
>= 0.95; deterministic controls: (i) vertex cut above (8 malicious,
13 honest, node 0 alone on fork A, rest honest on B, no gossip) --
fixed dispersed heal detection = 0/13, rotating dispersed heal
(healRounds=4) detection = 13/13 with zero honest cosignatures;
(ii) blind recovery cut: unavailable honest node 0 on A, malicious at
its dispersed offsets {1,6,11,16}, rest honest on B, no gossip/heal --
blind recoveryFanout=4 spends exactly 4 contacts, detection = 0
(oracle recoveryFanout=2 retries to an honest peer, detection >= 1;
that gap is the honest cost of removing the oracle, compensated only
by later heal). Verdict recorded below only after measurement.

Verdict: **PASS** on all pre-fixed thresholds: P(honest quorum) =
0.981 > 0.90; P(conflicting quorums) = 0.00133 < 0.01; mean honest
detection = 0.99996 >= 0.95 (same quorum/conflict as dispersed+oracle
recovery 0.981/0.00133 -- removing the recovery oracle cost nothing
measurable here because rotating heal compensates). Controls as
pre-fixed: vertex cut fixed dispersed detection 0/13, rotating
13/13 with equivocation evidence and zero honest cosignatures; blind
recovery cut spent exactly 4 contacts, detection 0, oracle retried
through (detection >= 1). Integrated opt-in: `healDispersedRotation`
+ `recoveryBlindPeers`; defaults unchanged. Residual gaps: a cut
blocking all rotated passes (16 neighbours at 21/4/2 passes, more
with re-heal), blind recovery alone can be cut by 4 dispersed
malicious and a stale recovered node still cosigns (fake-empty is
indistinguishable from honest-empty), blind rejoin fail-closed only
on zero peers contacted. Still opt-in, in-memory; no
network/persistence/policy claim, 21/12 not thereby a default.

## Cycle: rotating blind recovery + corroboration fail-closed (thresholds fixed BEFORE running)

Residual: blind recovery cut by 4 dispersed malicious; stale recovered
node cosigns (fake-empty = honest-empty). Mechanisms (opt-in):
`recoveryRounds` -- blind recovery repeats with offsets rotated
recoveryFanout per pass (pass 2 contacts {2,7,12,17} at 21/4), total
<=8 contacts = oracle budget; `recoveryRequireCorroboration` -- a
recovered node stays unavailable unless >=1 contacted peer returned
>=1 operator wire (honest seeded peer returns its view, duplicate or
not; fake-empty/blocked returns none). Regime as previous cycle
(21/12, fanout=2, rounds=6, optIn=1, malicious=0.25, partition 0.5,
unavailable 0.30, heal churn 0.40, rotating dispersed heal fanout=4,
rejoin re-heal), recoveryFanout=4 blind x2 rotating rounds +
corroboration. Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>0.90; P(conflicting)<0.01; mean detection
>=0.95; controls: (i) 4-malicious dispersed recovery cut, no heal:
old blind stale cosigns fork A (honest>=1), new fail-closed
(honest A=0, recoveryFailClosed=1); (ii) rotating pass 2 reaches
honest B: detection>=1, exactly 8 recovery contacts; (iii) cost:
honest peers shown nothing (empty views) => no corroboration =>
fail-closed abstention. Verdict only after measurement.
Verdict: **PASS** pre-fixed: quorum 0.953>0.90, conflict
0.00233<0.01, detection 0.9822>=0.95; controls as pre-fixed (stale
cosign old, fail-closed new; rotating 8 contacts escapes cut; empty
peers fail-close). Honest cost: below previous 0.981/0.00133/0.99996
(different seed + corroboration abstentions trade quorum/detection
for no stale cosign). Integrated opt-in `recoveryRounds` +
`recoveryRequireCorroboration` (blind path only); defaults unchanged.
Residual: cut blocking all rotated passes (8 neighbours 21/4/2),
malicious echoing a wire would fake corroboration (outside
never-relay model), honest-empty peers cause abstention. Opt-in,
in-memory; no network/persistence/policy claim.

## Cycle: recovery escalation + distinct-corroborator threshold vs echo (thresholds fixed BEFORE running)

Residual: 2-pass cut (8 neighbours 21/4) blocks blind recovery;
malicious echoing a wire fakes single-peer corroboration (outside
never-relay model). Mechanisms (opt-in): `recoveryEscalateUntilCorroborated`
-- blind recovery passes continue rotating past `recoveryRounds`
until corroboration threshold met or all offsets exhausted (5 passes
21/4; good case still stops at 2 passes/8 contacts, escalation only
when uncorroborated); `recoveryCorroborationMinPeers=7` -- distinct
peers returning >=1 operator wire required, 7 = floor(21/3)+1, so
under the validated malicious<1/3 bound (<=6 malicious) at least one
corroborator is honest and <=6 echoing malicious cannot fake it;
`echoWire` node flag models malicious echoing its known wire(s) in
recovery. Regime as previous cycle (21/12, fanout=2, rounds=6,
optIn=1, malicious=0.25, partition 0.5, unavailable 0.30, heal churn
0.40, rotating dispersed heal fanout=4, rejoin re-heal),
recoveryFanout=4 blind, recoveryRounds=2 + escalation + minPeers=7,
malicious echo enabled. Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>0.90; P(conflicting)<0.01; mean detection
>=0.95; controls: (i) 8-malicious fake-empty 2-pass cut, no heal:
without escalation fail-closed (honest A=0, recoveryFailClosed=1),
with escalation pass 3 reaches honest B (detection>=1,
recoveryFailClosed=0, recoveryContacts>8); (ii) 6-malicious echo cut
at first 6 contacted offsets (within <1/3 bound), no heal:
minPeers=1 echo fakes corroboration, stale cosigns A (honest>=1);
minPeers=7+escalation reaches honest B (detection>=1, honest A=0).
Verdict only after measurement.
Verdict: first measurement **FAIL** quorum 0.871<0.90 (immediate
fail-close before heal wasted heal's partition crossing); mechanism
extended, thresholds unchanged: fail-close deferred until after
heal/rejoin, heal wire-returning peers count as corroborators,
re-checked before cosign. Re-measured **PASS** pre-fixed: quorum
0.970>0.90, conflict 0.002<0.01, detection 1.000>=0.95; controls as
pre-fixed (8-cut fail-closed without escalation, escapes with;
6-echo fakes minPeers=1, minPeers=7 reaches B, honest A=0).
Integrated opt-in `recoveryEscalateUntilCorroborated` +
`recoveryCorroborationMinPeers` + `echoWire` adversary; defaults
unchanged. Residual: >=7 echoing malicious (above validated <1/3
bound) can fake threshold, cut blocking all recovery neighbours
plus heal still fail-closes (liveness loss, no stale cosign),
honest-empty peers cause abstention, escalation costs up to 20
recovery contacts/node. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: novel-wire escalation vs >=7 echoes + post-rejoin retry (thresholds fixed BEFORE running)

Residual: >=7 echoing malicious fake minPeers=7 and escalation stops
before reaching any honest peer beyond them; a cut blocking all
recovery neighbours plus heal fail-closes (liveness loss). Insight:
echoes return only the already-known wire; an honest peer beyond a
split returns a novel wire. Mechanisms (opt-in):
`recoveryEscalateUntilNovelWire` -- with escalation, passes continue
until corroboration threshold AND a peer returns a wire unknown to
the recovering node before recovery, or all offsets exhausted (<=20
contacts at 21/4; single-fork pays exhaustion, then cosigns as
before); `recoveryRetryAfterRejoin` -- a node still below threshold
after heal/rejoin re-runs blind recovery once (neighbours churned/
unavailable during recovery+heal may be back) before fail-close.
Regime as previous cycle (21/12, fanout=2, rounds=6, optIn=1,
malicious=0.25 echo, partition 0.5, unavailable 0.30, heal churn
0.40, rotating dispersed heal fanout=4, rejoin re-heal), recovery
fanout=4 blind rounds=2 + escalation + minPeers=7 + novel-wire +
retry, fresh seed. Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>0.90; P(conflicting)<0.01; mean detection
>=0.95; controls: (i) 8-echo 2-pass cut, no heal: old stops at 8
contacts, stale cosigns A (honest>=1); novel-wire continues past 8,
reaches honest B (detection>=1, honest A=0, failClosed=0);
(ii) 16-echo 4-pass cut (>2/3 malicious, 4 honest B left), no heal:
novel-wire still reaches B (detection>=1, honest A=0);
(iii) total fake-empty cut (all 20 neighbours malicious, no echo):
exhaustion fail-closes (honest A=0, recoveryFailClosed=1, 20
contacts) -- safety kept, liveness loss is the honest bound; a
total echo cut is transcript-identical to an honest single fork, so
no mechanism can both cosign there and abstain here (recorded, not
claimed solved). Verdict only after measurement.
Verdict: **PASS** pre-fixed: quorum 0.980>0.90, conflict
0.001<0.01, detection 1.000>=0.95 (fresh seed); controls as
pre-fixed (8-echo old stale at 8 contacts, novel-wire reaches B;
16-echo >2/3 still reaches B; total fake-empty cut exhausts 20
contacts and fail-closes, honest A=0). Integrated opt-in
`recoveryEscalateUntilNovelWire` + `recoveryRetryAfterRejoin`
(retry exercised in experiment, not isolated in a control);
defaults unchanged. Residual: total echo cut indistinguishable
from honest single fork (above), single-fork recovery now pays
exhaustion up to 20 contacts/node, honest-empty peers cause
abstention. Opt-in, in-memory; no network/persistence/policy claim.

## Cycle: abstain-without-novel-wire policy vs total echo cut (thresholds fixed BEFORE running)

Residual: total echo cut (all 20 neighbours echo fork A) is
transcript-identical to honest single fork, so novel-wire escalation
exhausts and cosigns stale there. No mechanism distinguishes them;
the only resolution is a policy choice on the indistinguishable
transcript. Mechanism (opt-in): `recoveryAbstainWithoutNovelWire` --
a recovered node that finishes recovery (+heal/rejoin+retry) with no
wire novel vs before recovery fail-closes instead of cosigning, even
if corroboration threshold met. Safety bought: total echo cut yields
no stale cosign. Liveness cost, expected large: in honest single
fork every recovered node abstains (no novel wire exists), so honest
quorum rests on never-unavailable honest nodes. Regime as previous
cycle (21/12, fanout=2, rounds=6, optIn=1, malicious=0.25 echo,
partition 0.5, unavailable 0.30, heal churn 0.40, rotating dispersed
heal fanout=4, rejoin re-heal), recovery fanout=4 blind rounds=2 +
escalation + minPeers=7 + novel-wire + retry + abstain policy, fresh
seed. Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(conflicting)<0.01; mean detection>=0.95; P(honest
quorum)>=0.30 (pre-fixed liveness floor for this safety policy, NOT
the >0.90 qualification bar of cosign policy -- frontier point, not
qualification); controls: (i) total echo cut, no heal: cosign policy
stale cosigns A (honest>=1), abstain policy honest A=0,
recoveryFailClosed=1, 20 contacts; (ii) honest single fork, all
neighbours honest A: recovered node abstains (failClosed=1) while
20 never-unavailable honest still cosign A (cost isolated to
recovered nodes); (iii) 16-echo cut + 4 honest B: novel wire releases
abstention, detection>=1, honest A=0, failClosed=0.
Verdict only after measurement.
Verdict: **PASS** pre-fixed frontier: quorum 0.433>=0.30 floor,
conflict 0.001<0.01, detection 1.000>=0.95 (fresh seed); controls as
pre-fixed (total echo: cosign policy stale, abstain policy honest
A=0 failClosed=1 20 contacts; honest single fork recovered abstains,
20 others cosign; 16-echo+honest B novel releases, failClosed=0).
Integrated opt-in `recoveryAbstainWithoutNovelWire` (requires
`recoveryRequireCorroboration`; heal/rejoin/retry novel wire releases
before fail-close); defaults unchanged. Frontier quantified: safety
vs total echo cut costs honest quorum 0.980->0.433 in this regime
(unavailable 0.30) -- policy choice for operator, NOT qualification;
cosign policy remains the >0.90 point with total-echo stale risk
beyond the <1/3 malicious bound. Residual: abstain policy liveness
collapse if unavailable fraction grows; single-fork exhaustion cost
unchanged. Opt-in, in-memory; no network/persistence/policy claim.

## Cycle: minimal quorum-deficit release of no-novel abstainers (thresholds fixed BEFORE running)

Residual: abstain policy quorum 0.433 (liveness cost); any release
trigger observable in honest single fork is mimickable by a total
malicious set, so absolute no-stale + full liveness is impossible --
frontier move must bound stale exposure to the minimum necessary.
Mechanism (opt-in `recoveryReleaseAbstainersToQuorum`, requires
abstain policy): no-novel abstainers meeting corroboration defer
instead of fail-closing; phase-1 cosignatures are collected without
them; then abstainers whose view matches a checkpoint and who know
no conflict are released in roster order only up to the deficit
below target k+floor((n-1)/3) (=18 at 21/12: honest quorum >=k even
if up to 6 cosigners are malicious, the validated <1/3 bound);
unreleased abstainers fail-close. Regime as previous cycle (21/12,
fanout=2, rounds=6, optIn=1, malicious=0.25 echo, partition 0.5,
unavailable 0.30, heal churn 0.40, rotating dispersed heal fanout=4,
rejoin re-heal), recovery fanout=4 blind rounds=2 + escalation +
minPeers=7 + novel-wire + retry + abstain + release, fresh seed.
Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>=0.60 (material recovery from 0.433, NOT
the >0.90 cosign-policy qualification); P(conflicting)<0.01; mean
detection>=0.95; controls: (i) total echo cut, no heal: phase-1
count 20>=18, no release, honest A=0, recoveryFailClosed=1;
(ii) honest single fork, 10 unavailable: phase-1 11<12, exactly
deficit 7 released, honest=18, remaining 3 fail-close;
(iii) near-total 17-echo cut + 3 honest B: phase-1 A count 17,
exactly 1 stale release (=deficit, bounded exposure), honest A=1.
Residual pre-declared: withholding malicious (publish <target
phase-1 cosigns, cosign after release) can induce up to deficit
stale releases; not modeled as node flag this cycle, bounded by
deficit and recorded. Verdict only after measurement.
Verdict: **PASS** pre-fixed: quorum 0.793>=0.60 (recovered from
0.433 abstain-only, below 0.980 cosign policy), conflict
0.0017<0.01, detection 1.000>=0.95 (fresh seed); controls as
pre-fixed (total echo no release honest A=0; honest single 10
unavailable exactly 7 released honest=18, 3 fail-close; near-total
17-echo with honest B unavailable exactly 1 stale = deficit).
Integrated opt-in `recoveryReleaseAbstainersToQuorum` +
`recoveryReleased` counter; defaults unchanged. Frontier: minimal
release buys back most liveness, stale exposure bounded by deficit
below k+floor((n-1)/3); withholding adversary can induce up to
deficit stale releases (pre-declared, unmodeled). Opt-in,
in-memory; no network/persistence/policy claim.

## Cycle: withholding adversary vs deficit release (thresholds fixed BEFORE running)

Residual pre-declared last cycle: malicious witnesses who withhold
phase-1 cosignatures inflate the deficit below target
k+floor((n-1)/3)=18, inducing extra stale releases, then publish
late. Model integrated as opt-in node flag `withholdCosign`
(malicious only): excluded from phase-1 count, cosignatures added
after the release phase, counted in `withheldLateCosignatures`;
defaults unchanged. Claim under test is a bound, not safety:
extra honest stale releases vs the publish variant <= withheld
count w (candidate-capped), certificate total <= target + w.
Regime as previous cycle (21/12, fanout=2, rounds=6, optIn=1,
malicious=0.25 echo+withhold, partition 0.5, unavailable 0.30,
heal churn 0.40, rotating dispersed heal fanout=4, rejoin re-heal,
recovery fanout=4 blind rounds=2 + escalation + minPeers=7 +
novel-wire + retry + abstain + release, fresh seed). Seeded, real
Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>=0.60; P(conflicting)<0.01; mean
detection>=0.95; controls exact: (i) total 20-echo cut withholding:
phase-1 0, exactly 1 stale release (publish variant: 0), late A=20,
total 21; (ii) within-bound manufacture, 6 echo malicious, 14 honest A
abstainers, 1 honest B unavailable (no novel wire to abstainers;
control minPeers=6 since 6 echo corroborators cannot reach 7 --
itself a bound datum; corrected pre-measurement: an available
honest A would be contaminated by recovered B's sync): publish
variant releases 12 (honest A=12, total A=18), withhold variant
releases 14 (honest A=14, late A=6, total A=20=target+2<=
target+w), increment 2<=w=6 candidate-capped.
Residual pre-declared: bound does not prevent manufactured stale
quorum; mitigation (phase-1 floor and/or release cap) is a later
cycle with its own pre-fixed thresholds. Verdict only after
measurement.
Verdict: **PASS** pre-fixed bound: quorum 0.979>=0.60 (withholding
inflates deficit, releasing nearly all abstainers -- liveness back
to cosign-policy 0.980, bought with stale exposure), conflict
0.001<0.01, detection 0.9997>=0.95, mean released/split 0.0017
(fresh seed); controls exact (total cut withholding 1 stale vs 0
publish, total A=21; within-bound manufacture increment 2<=w=6,
total A=20=target+2). Integrated opt-in `withholdCosign` +
`withheldLateCosignatures`; defaults unchanged. Bound holds but
manufactured stale quorum is real (14 honest stale in control ii):
withholding converts deficit release into near-full release
whenever phase-1 is suppressed. Residual: mitigation cycle --
phase-1 floor (release only if phase-1>=k-floor((n-1)/3)=6) and/or
release cap <=floor((n-1)/3)=6 -- with own pre-fixed thresholds.
Opt-in, in-memory; no network/persistence/policy claim.

## Cycle: withholding mitigation floor+cap (thresholds fixed BEFORE running)

Mitigation of manufactured stale quorum (14 honest stale, control ii
last cycle): opt-in `recoveryReleaseFloorCap` (requires deficit
release): release only if phase-1 entries >= k-floor((n-1)/3) (=6 at
21/12; below that, phase-1 is too suppressed to trust the deficit)
AND release at most floor((n-1)/3) (=6) abstainers per checkpoint;
defaults unchanged. Regime as withholding cycle (21/12, fanout=2,
rounds=6, optIn=1, malicious=0.25 echo+withhold, partition 0.5,
unavailable 0.30, heal churn 0.40, rotating dispersed heal fanout=4,
rejoin re-heal, recovery fanout=4 blind rounds=2 + escalation +
minPeers=7 + novel-wire + retry + abstain + release + floor/cap,
fresh seed). Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>=0.60 (same bar as prior cycles, NOT
0.979 unmitigated); P(conflicting)<0.01; mean detection>=0.95;
controls exact: (i) total 20-echo cut withholding: phase-1 A=0<6,
0 stale releases (was 1), honest A=0, late A=20, total A=20;
(ii) within-bound manufacture (6 echo+withhold, 14 honest A
abstainers, 1 honest B unavailable, minPeers=6): phase-1 A=0<6,
0 releases (was 14), honest A=0, total A=6 -- manufactured stale
quorum blocked; (iii) honest single fork, 10 unavailable, no
malicious: phase-1=11>=6, deficit 7 capped to exactly 6 released,
honest=17>=k=12, remaining 4 fail-close -- cap costs 1 vs target
18, quorum retained. Residual pre-declared: adversary publishing
exactly floor-many phase-1 cosigns can still induce up to cap=6
stale releases; floor is on total entries, not honest count
(unobservable). Verdict only after measurement.
Verdict: **PASS** pre-fixed: quorum 0.975>=0.60 (vs 0.979
unmitigated -- floor/cap costs ~nothing in regime, phase-1 usually
>=6 single-fork), conflict 0.0017<0.01, detection 1.000>=0.95,
mean released/split 0 (fresh seed); controls exact (total cut 0
stale was 1; manufacture 0 releases was 14, total A=6 no quorum;
honest cap 6, honest=17>=k, 4 fail-close). Integrated opt-in
`recoveryReleaseFloorCap`; defaults unchanged (prior withholding/
deficit suites re-pass, 0.979/0.001 reproduced). Residual: publish-
exactly-floor adversary can still induce up to cap=6 stale; floor
on total entries, not honest count. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: honest-floor release cap (thresholds fixed BEFORE running)

Residual last cycle: publish-exactly-floor adversary (6 malicious
phase-1 cosigns, all malicious within bound=floor((n-1)/3)=6) passes
floor k-bound=6 and induces up to cap=6 stale releases, manufacturing
quorum (6 malicious + 6 stale honest = k=12). Mitigation candidate,
opt-in `recoveryReleaseHonestFloorCap` (requires deficit release):
release at most max(0, phase1-bound) abstainers -- stale releases
never exceed the guaranteed-honest phase-1 count (phase1 minus worst
case bound malicious); subsumes floor (phase1<=bound releases 0).
Defaults unchanged. Regime as floor+cap cycle (21/12, fanout=2,
rounds=6, optIn=1, malicious=0.25 echo+withhold, partition 0.5,
unavailable 0.30, heal churn 0.40, rotating dispersed heal fanout=4,
rejoin re-heal, recovery fanout=4 blind rounds=2 + escalation +
minPeers=7 + novel-wire + retry + abstain + release + honest-floor
cap, fresh seed). Seeded, real Ed25519, 1000 single + 3000 split.
Pass iff: P(honest quorum)>=0.60; P(conflicting)<0.01; mean
detection>=0.95; controls exact: (i) publish-exactly-floor
manufacture (6 echo malicious publishing, 14 honest A abstainers, 1
honest B unavailable, minPeers=6): phase1=6, cap 0, 0 releases (old
floor+cap: 6 stale, total 12 manufactured quorum), honest A=0, total
A=6, no quorum; (ii) mixed phase1=9 (6 malicious publishing + 3 honest
A available, 11 honest A abstainers, 1 honest B unavailable,
minPeers=6): cap 3, exactly 3 stale releases, honest A=6<k, total
A=12 -- quorum only with malicious help, stale bounded by guaranteed
honest 3; (iii) honest single fork, 10 unavailable, no malicious:
phase1=11, cap 5, exactly 5 released (old cap 6), honest=16>=k=12,
5 fail-close. Residual pre-declared: phase1 in (bound,k) honest-only
regimes releases less than floor+cap (liveness cost measured, not
assumed); cap trusts bound on malicious count. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: quorum 0.882>=0.60, conflict
0.001<0.01, detection 1.000>=0.95, mean released/split 0 (fresh
seed); controls exact (publish-exactly-floor 0 releases, total A=6 no
quorum, was 6 stale/total 12 under floor+cap; mixed phase1=9 exactly
3 stale, honest 6<k, total 12, B holder opted out to avoid recovered-B
contamination making phase1=8; honest cap 5, honest=16>=k, 5
fail-close; prior floor+cap controls re-pass). Integrated opt-in
`recoveryReleaseHonestFloorCap`; defaults unchanged. Cost is real:
quorum 0.882 vs 0.975 floor+cap (fresh seeds, indicative) -- stale
bound tightened from cap 6 to guaranteed-honest count, paid in
liveness when phase1 in (bound,k). Residual: hybrid/two-stage release
recovering liveness without reopening publish-exactly-floor is a
later cycle; cap trusts bound on malicious count. Opt-in, in-memory;
no network/persistence/policy claim.

## Cycle: hybrid corroboration release (thresholds fixed BEFORE running)

Residual last cycle: honest-floor cap PASS but quorum 0.882 vs 0.975
floor+cap; hybrid must recover liveness without reopening
publish-exactly-floor. Candidate opt-in
`recoveryReleaseHybridCorroboration` (with honest-floor cap): an
abstainer whose distinct wire-returning corroborators (recovery +
heal + retry, none novel) reach T=n-k+bound+1=16 (n=21,k=12,bound=6)
may release beyond the honest-floor cap, up to full deficit
k+bound-phase1; others stay capped at max(0,phase1-bound). Arithmetic
(trusting malicious<=bound): >=T-bound=10 corroborators are honest
and none returned a novel wire, so honest holders of a conflicting
view <= n-T=5 and any conflicting total <=5+bound=11<k -- full
release cannot complete a conflicting quorum. Defaults unchanged.
Regime/seed sizes as honest-floor cycle, fresh seed. Pass iff:
P(honest quorum)>=0.93 (recover >=half the 0.882->0.975 gap);
P(conflicting)<0.01; mean detection>=0.95; controls exact:
(i) publish-exactly-floor: 0 releases, total A=6, no quorum
(corroborators=6<T); (ii) mixed phase1=9: exactly 3 releases,
honest=6, total=12 (corroborators=9<T); (iii) honest single, 10
unavailable, no heal: exactly 5 releases, honest=16 (corroborators
11<T); (iv) honest single, 10 unavailable, heal+rejoin+retry:
corroborators>=T, full deficit 7 releases, honest=18. Residual
pre-declared: trusts bound on malicious count; corroborator count
is transcript evidence, not identity proof. Verdict only after
measurement.
Verdict: first measurement **FAIL** quorum 0.869<0.93 (controls exact;
paired diag 300 single: hybrid 0.873 = cap-only 0.873, releases
+0.04 -- outbound corroborators median ~14<T=16, partition blocks
recovery contacts). Mechanism extended, thresholds unchanged:
corroborators = distinct peers who ever delivered wires to the
candidate (gossip + recovery + heal, inbound and outbound; any
honest conflicting peer would have delivered its wire, and
knowsConflict still blocks release), T corrected to n-k+bound=15
(remaining n-1-T=5, conflicting total <=5+bound=11<k). Paired diag:
0.937 vs 0.873 cap-only. Re-measured **PASS** pre-fixed: quorum
0.938>=0.93, conflict 0.0017<0.01, detection 1.000>=0.95, mean
released/split 0; controls exact (publish-exactly-floor 0 releases
total 6 no quorum; mixed exactly 3, honest 6, total 12; honest
no-heal exactly 5, honest 16; honest heal+retry full deficit 7,
honest 18; prior release controls re-pass 12/12). Integrated opt-in
`recoveryReleaseHybridCorroboration`; defaults unchanged. Liveness
recovered 0.882->0.938 toward floor+cap 0.975 without reopening
publish-exactly-floor. Residual: trusts bound on malicious count;
wire-peer count is transcript evidence, not identity proof; quorum
still below floor+cap when wire peers <15. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: corroboration sweep release (thresholds fixed BEFORE running)

Residual last cycle: hybrid PASS quorum 0.938 vs floor+cap 0.975;
candidates with wire peers <T=15 stay capped although the post-heal
delivering pool (honest available + echo malicious) may reach T --
blind recovery/retry coverage is offset-rotated and partition/churn
timing wastes contacts. Candidate opt-in
`recoveryReleaseCorroborationSweep` (requires hybrid+honest-floor):
before decision, each abstain candidate sweeps every available
opted-in non-candidate peer not already a wire peer (post-heal, so
crosses partition like heal; candidates excluded so abstainers
cannot corroborate each other and reopen manufacture), honest sync
or echo delivery counts as wire peer, then hybrid T=n-k+bound=15
applies unchanged. Defaults unchanged. Regime/seed sizes as hybrid
cycle, fresh seed. Pass iff: P(honest quorum)>=0.95 (recover
>=~1/3 of 0.938->0.975 gap); P(conflicting)<0.01; mean
detection>=0.95; controls exact: (i) publish-exactly-floor: 0
releases, total A=6 (sweep pool=6<T); (ii) mixed phase1=9: exactly
3, honest=6, total=12 (pool=9<T); (iii) honest single, 10
unavailable, no heal: exactly 5, honest=16 (pool=11<T); (iv)
distinguishing: 6 candidates, 9 honest available, 6 echo+withhold
malicious, novel-escalation off (pre-sweep wire peers ~8<T, cap
3): sweep pool=15=T, exactly 6 releases, honest=15; same without
sweep exactly 3, honest=12. Sweep contacts reported. Residual
pre-declared: trusts bound; sweep is O(n) contacts/candidate,
transcript evidence not identity proof; pool<T still capped.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: quorum 0.971>=0.95, conflict
0.002<0.01, detection 1.000>=0.95, mean released/split 0 (fresh
seed, 1000 single + 3000 split); controls exact (publish-exactly-
floor 0 releases total 6; mixed exactly 3 honest 6 total 12;
honest no-heal exactly 5 honest 16; distinguishing sweep pool
15=T exactly 6 releases honest 15 vs without sweep cap 3 honest
12; prior hybrid/honest-floor/mitigation controls re-pass 12/12).
Integrated opt-in `recoveryReleaseCorroborationSweep` +
`corroborationSweepContacts` counter; defaults unchanged.
Liveness 0.938->0.971, near floor+cap 0.975, without reopening
manufacture (candidates excluded from sweep). Residual: trusts
bound; O(n) sweep contacts/candidate; pool<T still capped;
transcript evidence, not identity proof. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: corroboration sweep early-stop (thresholds fixed BEFORE running)

Residual last cycle: sweep is O(n) contacts/candidate and contacts
every eligible non-wire peer even after wire peers reach hybrid
T=n-k+bound=15, and even after a novel wire already blocks release.
Candidate opt-in `recoveryReleaseCorroborationSweepEarlyStop`
(requires sweep+hybrid+honest-floor): stop sweeping a candidate once
wire peers >=T or the candidate knows a split; hybrid arithmetic is
unchanged (T no-novel wire peers already bound conflicting total
<= (n-1-T)+bound = 11 < k=12, trusting malicious<=bound=6), so
unswept peers cannot reopen a conflicting quorum under the same
assumption. Defaults unchanged; witness stays opt-in. Regime/seed
sizes as sweep cycle, fresh seed, paired full-sweep vs early-stop on
identical per-trial specs/seeds (1000 single + 3000 split).
Pass iff: early-stop P(honest quorum)>=0.95 and paired quorum delta
vs full sweep >=-0.005; P(conflicting)<0.01; mean detection>=0.95;
mean sweep contacts/candidate reduced >=25% vs paired full sweep;
controls exact: (i) distinguishing pool=15=T: exactly 6 releases,
honest=15 (same as full sweep); (ii) pool>T honest single (6
candidates, 15 honest available, no malicious): same releases/honest
as full sweep with strictly fewer sweep contacts; (iii)
publish-exactly-floor manufacture: 0 releases, total A=6, no quorum.
Residual pre-declared: trusts bound; early-stop forgoes novel-wire
detection from unswept peers (detection measured, not assumed);
transcript evidence, not identity proof. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: quorum early 0.973>=0.95, paired full
0.973 (delta 0), conflict 0.00233<0.01, detection 1.000>=0.95,
sweep contacts/candidate 0.224 vs 3.343 full (reduction 93.3%>=25%;
most candidates already reach T via gossip/recovery/heal wire
peers, full sweep was mostly redundant contacts); controls exact
(distinguishing pool=15 exactly 6 releases honest 15;
publish-exactly-floor 0 releases total 6 no quorum; pool>T control
corrected: 6 candidates cap pool at exactly T=15 saving nothing
(48=48 contacts, first run), corrected to 4 candidates/pool 17 --
same releases/honest, strictly fewer contacts). Integrated opt-in
`recoveryReleaseCorroborationSweepEarlyStop` +
`corroborationSweepCandidates` counter; defaults unchanged.
Residual: trusts bound; unswept peers' novel wires forgone
(detection still 1.000 in regime); transcript evidence, not
identity proof. Opt-in, in-memory; no network/persistence/policy
claim.

## Cycle: opt-out-adjusted hybrid threshold (thresholds fixed BEFORE running)

Residual: hybrid T=n-k+bound=15 assumes every non-peer could join a
conflicting quorum, but roster opted-out nodes cannot cosign at all
(decide/certificates skip them), so at optIn<1 the sweep pool
(max n-optedOut-candidates) often cannot reach T and candidates stay
capped although the arithmetic already closes. Candidate opt-in
`recoveryReleaseHybridOptOutAdjustedT` (requires hybrid+honest-floor;
also adjusts sweep early-stop T): T' = n-k+bound-optedOut. Arithmetic
(trusting malicious<=bound=6 and roster opt-out status): P>=T'
no-novel wire peers => honest same-view incl. candidate >=P-bound+1,
honest opted-in total <=n-bound-optedOut, conflicting honest
<=n-optedOut-P-1, conflicting total <=that+bound<k. Defaults
unchanged; witness stays opt-in. Regime as sweep cycle but per-node
optIn=0.90 (config optIn 0.9), fresh seed, paired adjusted vs
unadjusted on identical specs/seeds, 1000 single + 3000 split, both
with sweep+early-stop. Pass iff: adjusted P(honest quorum)>=0.85
(optIn 0.90 region, vs 0.973 at optIn 1); paired quorum delta vs
unadjusted >=+0.015; P(conflicting)<0.01; mean detection>=0.95;
controls exact: (i) distinguishing 6 candidates, 7 honest available,
6 echo+withhold malicious, 2 opted-out: pool 13=T', exactly 6
releases honest 13; unadjusted cap 1 honest 8; (ii) manufacture
publish-exactly-floor with 2 opted-out (13 candidates, 1 B
unavailable opted-out, 1 opted-out, 6 publishing malicious): pool
6<T'=13, cap 0, 0 releases, total A=6, no quorum; (iii) optIn=1
regression pool=15: exactly 6 releases honest 15 (T'=T). Residual
pre-declared: trusts bound AND roster-committed opt-out status (a
node claiming opt-out then cosigning a conflicting fork breaks the
arithmetic -- opt-out must be roster state, not self-report);
transcript evidence, not identity proof. Verdict only after
measurement.
Verdict: **FAIL** pre-fixed paired-delta bar: adjusted quorum
0.895>=0.85, unadjusted 0.888, delta +0.007<+0.015; conflict
0.00033<0.01, detection (opted-in honest) 1.000>=0.95; controls
exact (distinguishing pool 13=T' 6 releases honest 13 vs unadjusted
cap 1 honest 8; manufacture 0 releases total 6 no quorum; optIn=1
regression 6 releases honest 15). Mechanism is sound but gain is
small in regime: most candidates already reach T=15 or the
honest-floor cap suffices, so lowering T by mean ~2 opted-out
rarely binds. Integrated opt-in
`recoveryReleaseHybridOptOutAdjustedT`, defaults unchanged, NOT
recommended as liveness lever at optIn 0.90; experiment test asserts
the negative (delta<0.015) so the suite stays green without
retroactively lowering the bar. Residual: trusts bound and
roster-committed opt-out status. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: release audit transcript (thresholds fixed BEFORE running)

Integration/audit residual: deficit-release decisions (phase-1, cap,
wire peers, T, released vs blocked) are opaque -- only aggregate
counters leave the run, so an operator cannot reconstruct why an
abstainer was or was not released. Candidate opt-in
`recoveryReleaseAudit`: result.releaseAudit records, per candidate
per checkpoint evaluation, {checkpoint size/root, witness id,
phase1Entries, cap, fullDeficit, wirePeers, hybridT, decision in
released|cap-blocked|conflict|wrong-view}; decision logic unchanged.
Defaults unchanged (empty audit); witness stays opt-in. Regime as
sweep cycle (21/12, sweep+early-stop), fresh seed, paired audit
on/off identical specs/seeds, 300 single + 1000 split. Pass iff:
paired honest-quorum and conflicting-quorum counts exactly equal
audit on vs off; audit completeness =1 (every swept candidate has
>=1 record; released records == recoveryReleased in every trial);
records <= candidates x checkpoints per trial; conflict<0.01 and
detection>=0.95 with audit on; controls exact: (i) distinguishing
pool=15: exactly 6 released records, each wirePeers>=15=hybridT,
honest 15; (ii) publish-exactly-floor manufacture: 0 released
records, >=14 candidate records, total A=6 no quorum; (iii) audit
off (default): releaseAudit empty, releases unchanged vs on.
Residual pre-declared: audit is local transcript evidence, not a
signed/verifiable proof; witness ids are roster public keys.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: paired quorum on=off=0.983 (300 single),
conflict on=off=0.002<0.01 (1000 split), detection 0.999>=0.95,
audit completeness 1.000, released records == recoveryReleased in
every trial, records bounded by candidates x checkpoints; controls
exact (distinguishing 6 released records wirePeers>=15=hybridT
honest 15; manufacture 0 released records, >=14 candidate records,
total 6 no quorum; audit off empty, releases unchanged). Integrated
opt-in `recoveryReleaseAudit` + `releaseAudit`; defaults unchanged.
Residual: local transcript evidence, not signed/verifiable proof.
Opt-in, in-memory; no network/persistence/policy claim.

## Cycle: release parameters helper + scale to 31/18 (thresholds fixed BEFORE running)

Residual: every release cycle validated only 21/12; bound/target/T
arithmetic is inlined in two places (sweep early-stop, release phase)
and can drift. Candidate: exported pure helper
`witnessReleaseParameters(n,k,optedOut=0)` returning
{bound=floor((n-1)/3), target=k+bound, floor=k-bound,
hybridT=max(1,n-k+bound), optOutAdjustedT=max(1,n-k+bound-optedOut)},
both call sites refactored onto it, decision logic unchanged;
defaults unchanged, witness opt-in. Scale regime: n=31,k=18
(bound=10,target=28,floor=8,T=23), fanout=2, rounds=6, optIn=1,
malicious=0.25 echo+withhold, partition 0.5, unavailable 0.30,
heal churn 0.40, rotating dispersed heal fanout=4, rejoin re-heal,
recovery fanout=4 blind rounds=2 + escalation + minPeers=11
(=bound+1, scaled from 7 at 21/12) + novel-wire + retry + abstain +
honest-floor cap + hybrid + sweep + early-stop, fresh seed.
Seeded, real Ed25519, 500 single + 1500 split.
Pass iff: P(honest quorum)>=0.90; P(conflicting)<0.01; mean
detection>=0.95; controls exact: (i) helper 21/12 =
{bound 6,target 18,floor 6,T 15} and 31/18 = {10,28,8,23}, invalid
inputs throw; (ii) publish-exactly-floor manufacture at 31/18
(10 malicious publishing, 20 honest A candidates, 1 honest B
unavailable, minPeers=10): cap 0, 0 releases, total A=10<k=18, no
quorum; (iii) distinguishing pool=23=T (8 candidates, 13 honest
available, 10 echo+withhold malicious): exactly 8 releases, honest
21; same without sweep exactly 3 (cap 13-10), honest 16.
Residual pre-declared: trusts malicious<=bound=10 at 31/18;
one larger point is not a region proof. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: quorum 0.976>=0.90, conflict 0<0.01,
detection 1.000>=0.95, mean released/split 0 (fresh seed, 500 single
+ 1500 split); controls exact (helper 21/12 and 31/18 values, invalid
throws; manufacture cap 0, 0 releases, total 10<18 no quorum;
distinguishing pool 23=T sweep 8 releases honest 21 vs no-sweep cap 3
honest 16). Integrated `witnessReleaseParameters`, sweep/release call
sites refactored onto it; defaults unchanged. Mechanism scales past
21/12 at this point; trusts bound=10. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: hash-chained release audit transcript (thresholds fixed BEFORE running)

Residual last audit cycle: transcript is local evidence, not
verifiable -- records can be edited/reordered/dropped undetectably.
Candidate opt-in `recoveryReleaseAuditChain` (implies
`recoveryReleaseAudit`): after decisions finalize, each record gets
seq, prevHash, hash=sha256(prevHash + canonical record fields);
result also carries `releaseAuditHead` {count, hash} (genesis hash
for empty). Exported pure `verifyReleaseAuditChain(records, head?)`
recomputes linkage/hashes and, when head is given, count+head hash.
Decision logic unchanged; defaults unchanged (no chain fields, head
null); witness opt-in. Regime as audit cycle (21/12, sweep+early-stop
+audit), fresh seed, paired chain on/off identical specs/seeds,
300 single + 1000 split.
Pass iff: paired honest-quorum and conflicting-quorum counts exactly
equal chain on vs off; chain verifies in every trial; released
records == recoveryReleased every trial; conflict<0.01 and
detection>=0.95 chain on; controls exact: (i) distinguishing pool=15
chain valid, head count == records, 6 released; (ii) tamper suite on
a genuine transcript: flipped decision, swapped records, forged hash
each invalid; truncation invalid against head but valid as bare
prefix (pre-declared: tail-drop needs the head commitment); empty
chain + genesis head valid; (iii) chain off (default): records have
no hash fields, head null, releases unchanged.
Residual pre-declared: hash chain is tamper-evidence, not a signature
-- whoever holds the transcript can recompute a whole forged chain;
authenticity needs the head signed/anchored out-of-band (later cycle).
Verdict only after measurement.
Verdict: **PASS** pre-fixed: paired quorum on=off=0.980 (300 single),
conflict on=off=0.003<0.01 (1000 split), detection 1.000>=0.95,
chain valid 1300/1300 trials, released records == recoveryReleased
every trial, mean 408 bytes/record; controls exact (distinguishing
chain valid head matches 6 released; flip/swap/forge invalid,
truncation invalid vs head / valid bare prefix, empty+genesis valid;
chain off no hash fields head null releases unchanged). Integrated
opt-in `recoveryReleaseAuditChain` + `releaseAuditHead` +
`verifyReleaseAuditChain`; defaults unchanged. Residual: tamper-
evidence only, head needs out-of-band signing/anchoring. Opt-in,
in-memory; no network/persistence/policy claim.

## Cycle: quorum-signed release audit head (thresholds fixed BEFORE running)

Residual last cycle: hash chain is tamper-evidence only; a forged
whole chain recomputes cleanly unless the head is anchored. Candidate
opt-in `recoveryReleaseAuditQuorumSign` (implies audit+chain):
distinct witnesses appearing in any certificate entry sign
domain-separated head bytes (count+hash) with their cosigner key;
result carries `releaseAuditHeadSignatures`. Exported pure
`verifyReleaseAuditHeadQuorum(head, signatures, witnessPublicKeys, k)`
counts distinct roster witnesses with valid signatures. Decision
logic unchanged; defaults unchanged (no signatures); witness opt-in.
Regime as audit-chain cycle (21/12, sweep+early-stop+audit+chain),
fresh seed, paired sign on/off identical specs/seeds, 300 single +
1000 split.
Pass iff: paired honest-quorum and conflicting-quorum counts exactly
equal sign on vs off; head-quorum (valid distinct signers>=k=12) rate
>=0.95 in each regime and =1 conditional on any certificate quorum;
chain still verifies every trial; conflict<0.01, detection>=0.95;
controls exact: (i) distinguishing pool=15: head quorum true,
signers>=12, chain valid; (ii) tampered head hash: valid signer
count 0; duplicated signature counted once; non-roster signer
ignored; (iii) sign off (default): signatures empty, releases
unchanged.
Residual pre-declared: model assumes signers verified the transcript
(at least their own record) before signing -- not modeled; malicious
signers count toward k, so honest attestation >=k-bound only if
malicious<=bound holds, same trust as the certificate itself.
Verdict only after measurement.
Verdict: first measurement **FAIL** head-quorum split rate
0.002<0.95 (certificate-entry signers collapse in split views: honest
witnesses detect and abstain, leaving ~malicious-only entries).
Mechanism extended, thresholds unchanged: attesters are available
opted-in witnesses (cosigners and abstainers attest the transcript,
not the checkpoint). Re-measured **PASS** pre-fixed: paired quorum
on=off=0.987 (300 single), conflict on=off=0.002<0.01 (1000 split),
detection 1.000, chain valid 1300/1300, head-quorum rate 1.000 single
and 1.000 split, =1 conditional on certificate quorum; controls exact
(distinguishing head quorum signers>=12 chain valid; tampered head
count 0, duplicate once, non-roster ignored; sign off signatures
empty releases unchanged). Integrated opt-in
`recoveryReleaseAuditQuorumSign` + `releaseAuditHeadSignatures` +
`verifyReleaseAuditHeadQuorum`; defaults unchanged. Residual:
signer transcript verification not modeled; malicious attesters count
toward k (honest >=k-bound only if bound holds). Opt-in, in-memory;
no network/persistence/policy claim.

## Cycle: context-bound release audit head (thresholds fixed BEFORE running)

Residual last cycle: head signatures bind only {count,hash}; a signed
head can be replayed under a different roster size, quorum k, operator
or checkpoint set that happens to share signers, and the verifier
cannot tell which run the attestation was for. Candidate opt-in
`recoveryReleaseAuditContextBind` (implies quorum-sign, hence
audit+chain): result carries `releaseAuditContext`
{v:1,n,k,operator,checkpoints[{size,root}]} and head gains
`contextHash`=sha256(canonical context); signatures use v2 head bytes
including contextHash. Exported pure `releaseAuditContextHash(context)`;
`verifyReleaseAuditHeadQuorum(head,sigs,roster,k,expectedContext?)`
recomputes the hash and returns count 0 on mismatch before checking
signatures; legacy heads without contextHash keep v1 bytes. Decision
logic unchanged; defaults unchanged (context null, no contextHash);
witness stays opt-in. Regime as quorum-sign cycle (21/12,
sweep+early-stop+audit+chain+sign), fresh seed, paired context on/off
identical specs/seeds, 150 single + 500 split (smaller paired sample:
decision path is untouched by construction, prior cycles used
300+1000). Pass iff: paired honest-quorum and conflicting-quorum
counts exactly equal on vs off; chain verifies every trial;
context-bound head-quorum rate >=0.95 in each regime; replay with a
mutated expected context (different checkpoint root) yields count 0
in every trial; conflict<0.01 and detection>=0.95; controls exact:
(i) distinguishing pool=15: context verify quorum true, signers>=12;
(ii) expected context mutated in k, operator, or checkpoint each
count 0; tampered head.contextHash count 0; (iii) context off:
context null, head has no contextHash, legacy verify quorum true,
releases unchanged. Residual pre-declared: context binds run
parameters, not wall-clock epoch -- two identical-parameter runs
share a context, so freshness still needs an operator epoch/nonce in
the checkpoint set; malicious attesters still count toward k.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: paired quorum on=off=0.967 (150 single),
conflict on=off=0<0.01 (500 split), detection 1.000, chain valid
650/650, context-bound head-quorum 1.000 single and 1.000 split,
mutated-context replay count 0 in 650/650; controls exact
(distinguishing context quorum signers>=12; mutated k/operator/
checkpoint-order/n and tampered contextHash each count 0; context
off null/no-contextHash, legacy quorum true, unbound head fails
expected context, releases unchanged). Integrated opt-in
`recoveryReleaseAuditContextBind` + `releaseAuditContext` +
`releaseAuditContextHash`, verifier takes optional expectedContext;
defaults unchanged. Residual: identical-parameter runs share a
context (no epoch/nonce); malicious attesters count toward k.
Opt-in, in-memory; no network/persistence/policy claim.

## Cycle: verified release audit attestation (thresholds fixed BEFORE running)

Residual last cycles: attesters sign the head blindly in-model --
"signers verified the transcript first" was an unmodeled assumption,
so a forged/reordered/truncated transcript presented to honest
witnesses would still collect their signatures. Candidate opt-in
`recoveryReleaseAuditVerifiedAttest` (implies quorum-sign): exported
`attestReleaseAuditHead({records,head,context,cosigner})` returns a
signature only if the hash chain verifies against the head, the
context (when the head is context-bound) is supplied and hashes to
head.contextHash, and the signer's own records are consistent (at
most one per checkpoint, checkpoint in the context set when bound);
otherwise null (refusal, counted in `releaseAuditAttestRefusals`).
In-run attesters use it instead of blind signing; decision logic
unchanged; defaults unchanged (blind path, refusals 0); witness
opt-in. Regime as context cycle plus context-bind on, fresh seed,
paired verified vs blind identical specs/seeds, 100 single + 300
split. Pass iff: paired honest-quorum and conflicting-quorum counts
exactly equal; verified head-quorum (context-checked) rate >=0.95
each regime; attest refusals =0 in every trial (genuine transcript);
chain verifies every trial; conflict<0.01, detection>=0.95;
controls exact: (i) distinguishing pool=15 verified head quorum
true, refusals 0; (ii) exported attest on genuine transcript signs,
but flipped-decision records, tail-truncated records vs head,
context-mismatched, and context-bound head without context each
return null; (iii) verified off: blind signatures present, refusals
0, releases unchanged. Residual pre-declared: a malicious attester
can still sign anything (counts toward k, bound assumption
unchanged); own-record check is consistency, not proof the signer
cosigned -- the certificate remains that proof. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: paired quorum verified=blind=0.960
(100 single), conflict 0.00333=blind<0.01 (300 split), detection
1.000, chain valid 400/400, verified context-checked head-quorum
1.000 single and 1.000 split, attest refusals 0 in every trial;
controls exact (distinguishing verified quorum refusals 0; genuine
attest signs, flipped/truncated/context-mismatch/bound-without-
context/no-cosigner each null; verified off blind signatures,
refusals 0, releases unchanged). Integrated opt-in
`recoveryReleaseAuditVerifiedAttest` + `attestReleaseAuditHead` +
`releaseAuditAttestRefusals`; defaults unchanged. Residual:
malicious attesters can sign anything (bound assumption); own-record
check is consistency, not cosign proof. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: offline release audit bundle at 31/18 (thresholds fixed BEFORE running)

Residual: chain, context and head signatures are three separate
result fields; an operator archiving/verifying offline must wire
three verifiers correctly (and can forget the context or roster-size
check). Candidate opt-in `recoveryReleaseAuditBundle` (implies
context-bind + verified attest): result carries JSON-safe
`releaseAuditBundle` {v:1,records,head,context,signatures}.
Exported pure `verifyReleaseAuditBundle(bundle,witnessPublicKeys,
expectedContext?)` is the single offline check: bounded shapes,
chain verifies against head, context hashes to head.contextHash
(and to expectedContext when given), distinct roster size equals
context.n, head quorum at context.k; returns
{valid,count,quorum,released,error}. Decision logic unchanged;
defaults unchanged (bundle null); witness opt-in. Scale regime as
the 31/18 cycle (bound=10,target=28,floor=8,T=23, fanout=2,
rounds=6, malicious=0.25 echo+withhold, partition 0.5, unavailable
0.30, heal churn 0.40, minPeers=11, sweep+early-stop) plus
audit+chain+context+verified+bundle, fresh seed, single-arm (paired
decision-neutrality already measured at 21/12 in the three prior
cycles), 80 single + 240 split. Pass iff: P(honest quorum)>=0.90;
P(conflicting)<0.01; mean detection>=0.95; bundle valid after JSON
round-trip in every trial with released == recoveryReleased;
attest refusals 0 every trial; controls exact: (i) distinguishing
pool=23=T at 31/18: exactly 8 releases, honest 21, bundle valid;
(ii) tamper suite on that bundle: flipped decision, dropped tail
record, signatures stripped below k, context k mutated, roster
missing one key, expected-context mismatch each invalid; (iii)
bundle off (default): bundle null, releases unchanged. Residual
pre-declared: bundle is evidence, not freshness -- identical-
parameter replay and malicious-attester bounds from prior cycles
apply; roster authenticity itself is out of band. Verdict only
after measurement.
Verdict: **PASS** pre-fixed: quorum 0.975>=0.90 (80 single),
conflict 0<0.01 (240 split), detection 1.000, bundle valid after
JSON round-trip 320/320 with released == recoveryReleased, attest
refusals 0, mean bundle 6667 bytes; controls exact (distinguishing
pool=23 exactly 8 releases honest 21 bundle valid count>=18;
flip/drop/strip-below-k/context-k/roster-minus-one/expected-
mismatch/null each invalid; bundle off null, releases unchanged).
Integrated opt-in `recoveryReleaseAuditBundle` +
`releaseAuditBundle` + `verifyReleaseAuditBundle`; defaults
unchanged. Residual: bundle is evidence, not freshness; roster
authenticity out of band; malicious-attester bound applies.
Opt-in, in-memory; no network/persistence/policy claim.

## Cycle: epoch/nonce-bound release audit context (thresholds fixed BEFORE running)

Residual last cycles: context binds run parameters, not freshness --
two identical-parameter runs share a context, so an old bundle
replays as current. Candidate opt-in
`recoveryReleaseAuditEpochNonce` + `releaseAuditEpoch` (safe integer
>=0) + `releaseAuditNonce` (32-64 lowercase hex chars): implies
context-bind; context carries epoch+nonce and
`releaseAuditContextHash` binds them (legacy contexts without them
hash exactly as before, old bundles still verify; epoch without
nonce, nonce without epoch, or malformed values hash to null).
Flag on with missing/malformed epoch/nonce throws (fail-closed, no
silent unbound run). Decision logic unchanged; defaults unchanged
(no epoch/nonce fields); witness opt-in. Regime as bundle cycle at
31/18 (bound=10,target=28,floor=8,T=23, fanout=2, rounds=6,
malicious=0.25 echo+withhold, partition 0.5, unavailable 0.30, heal
churn 0.40, minPeers=11, sweep+early-stop) plus bundle+epoch/nonce,
fresh seed, paired epoch-on vs epoch-off identical specs/seeds,
40 single + 120 split. Pass iff: paired honest-quorum and
conflicting-quorum counts exactly equal on vs off; bundle valid
after JSON round-trip every trial (expected context incl.
epoch/nonce); replay rejection exact every trial: expected context
with epoch+1, and with a different nonce, each invalid; attest
refusals 0 every trial; conflict<0.01, detection>=0.95; controls
exact: (i) distinguishing pool=23=T: exactly 8 releases, honest 21,
bundle valid, context epoch/nonce as supplied; (ii) tampered
context epoch, tampered nonce, epoch-only context, nonce-only
context, malformed nonce each invalid/null; flag on with missing
or malformed epoch/nonce throws; (iii) epoch off: context has no
epoch/nonce, bundle valid, releases unchanged. Residual
pre-declared: binding is not freshness by itself -- the verifier
must supply the expected epoch/nonce (or track monotonicity);
operator can reuse a nonce across runs; malicious attesters count
toward k. Verdict only after measurement.
Verdict: **PASS** pre-fixed: paired quorum on=off=1.000 (40 single),
conflict on=off=0<0.01 (120 split), detection 1.000, bundle valid
160/160, epoch+1 and different-nonce replay rejected 160/160, attest
refusals 0; controls exact (distinguishing pool=23 exactly 8
releases honest 21 epoch/nonce as supplied; tampered epoch/nonce,
epoch-only, nonce-only, malformed nonce/epoch each invalid/null;
flag-on missing/malformed throws; epoch off no epoch/nonce fields,
bundle valid, releases unchanged; legacy context hash unchanged).
Integrated opt-in `recoveryReleaseAuditEpochNonce` +
`releaseAuditEpoch`/`releaseAuditNonce`; defaults unchanged.
Residual: binding is not freshness -- verifier must supply expected
epoch/nonce or track monotonicity; operator nonce reuse possible;
malicious attesters count toward k. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: monotonic freshness guard for audit bundles (thresholds fixed BEFORE running)

Residual last cycle: epoch/nonce binding is not freshness -- a
verifier who does not know the expected epoch/nonce accepts a
replayed old bundle. Candidate exported opt-in
`createReleaseAuditFreshnessGuard({maxNoncesPerEpoch=1024,
maxOperators=64})` -> {verify(bundle,witnessPublicKeys,
expectedContext?), snapshot()}: wraps `verifyReleaseAuditBundle`
(state advances only on a fully valid bundle), requires epoch+nonce
in context, tracks per operator the highest epoch seen and the
nonces accepted at that epoch. Accepts epoch>highest (nonce set
resets) or epoch==highest with an unseen nonce; rejects
epoch<highest (`stale-epoch`), repeated nonce at the highest epoch
(`replay-nonce`), unbound context (`epoch-nonce-required`), a full
same-epoch nonce window (`nonce-window-full`, fail-closed forcing
epoch advance), and operators beyond the cap
(`operator-window-full`). Snapshot exposes counts only. Decision
logic and defaults unchanged; witness opt-in. Regime as epoch cycle
at 31/18, fresh seed, 30 single trials presented to one guard in
strictly increasing epoch order, each immediately replayed once and
(for t>0) the previous bundle re-presented as stale. Pass iff:
fresh acceptance 30/30; replay rejection 30/30 with
`replay-nonce`; stale rejection 29/29 with `stale-epoch`; honest
quorum rate >=0.90; attest refusals 0; controls exact:
(i) distinguishing bundle accepted fresh, replay rejected, older
epoch rejected, newer epoch same nonce accepted (window reset);
(ii) tampered bundle at epoch 99 rejected and does not advance
state (genuine next epoch still accepted); unbound (no epoch)
bundle rejected `epoch-nonce-required`; (iii) maxNoncesPerEpoch=2:
third distinct nonce at same epoch rejected `nonce-window-full`,
epoch+1 then accepted; maxOperators=1 second operator rejected.
Residual pre-declared: guard state is in-memory (restart forgets;
persistence is the caller's), first-seen epoch is trusted (no
wall-clock), a fresh guard accepts an old bundle once. Verdict only
after measurement.
Verdict: **PASS** pre-fixed: fresh acceptance 30/30 (epochs
100..129 in sequence), replay rejection 30/30 `replay-nonce`, stale
rejection 29/29 `stale-epoch`, quorum 1.000>=0.90, attest refusals
0; controls exact (distinguishing fresh/replay/stale/newer-epoch-
same-nonce; tampered epoch-99 bundle rejected without advancing
state, genuine epoch 8 then accepted; unbound rejected
`epoch-nonce-required`; maxNoncesPerEpoch=2 third nonce
`nonce-window-full` then epoch+1 accepted; maxOperators=1 second
operator `operator-window-full`). Integrated opt-in
`createReleaseAuditFreshnessGuard`; defaults unchanged. Residual:
guard state in-memory (restart forgets), first-seen epoch trusted,
fresh guard accepts an old bundle once. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: anti-rollback release audit attester (thresholds fixed BEFORE running)

Residual last cycles: freshness is verifier-side only -- honest
witnesses will still attest a stale-epoch run, and two different
heads under the same epoch+nonce (operator equivocation within an
epoch) both collect honest signatures. Candidate exported opt-in
`createReleaseAuditAttester(cosigner,{requireEpochNonce=true})` ->
{attest({records,head,context}), snapshot()}: wraps
`attestReleaseAuditHead` (state advances only on a signature it
actually issues), refuses unbound context when required, refuses
epoch below the highest attested epoch, refuses a different head
hash under an already-attested epoch+nonce, allows idempotent
re-attestation of the same head, same-epoch different-nonce runs,
and epoch advance (per-epoch map resets, capped fail-closed).
In-run integration: optional `releaseAuditAttesters` Map
(witnessId -> attester); listed witnesses attest through it,
refusals counted in `releaseAuditAttestRefusals` as before.
Defaults unchanged (no attesters = prior path); witness opt-in.
Regime as epoch cycle at 31/18, fresh seed, 20 sequences reusing
one attester set for all honest witnesses across three runs with
identical randomized specs: epoch 7, then stale epoch 6, then
epoch 8. Pass iff: epoch-7 bundle valid 20/20; stale epoch-6
bundle invalid with `head-quorum` 20/20 (honest signatures withheld,
only malicious remain, below k=18 under the bound) and attest
refusals >0 every stale run; epoch-8 bundle valid 20/20; honest
quorum rate >=0.90 in epoch-7 runs; controls exact:
(i) distinguishing epoch 7 with attesters: 8 releases, bundle
valid, refusals 0; stale epoch 6 rerun: refusals exactly 21
(all honest), signatures exactly 10 (malicious), bundle invalid
`head-quorum`; (ii) unit attester: same head re-attest signs,
different head same epoch+nonce null, lower epoch null, unbound
context null (requireEpochNonce default), legacy context signs
with requireEpochNonce:false; (iii) no attesters: releases and
bundle unchanged. Residual pre-declared: attester state in-memory
(restart forgets; persistence is the caller's, same class as
cosigner anti-rollback state), malicious attesters sign anything
(bound assumption), first-seen epoch trusted. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: epoch-7 bundle valid 20/20, stale
epoch-6 bundle invalid `head-quorum` 20/20 (mean honest refusals
22.95/run, only malicious signatures remain below k=18), epoch-8
bundle valid 20/20, quorum 1.000>=0.90; controls exact
(distinguishing epoch 7: 8 releases bundle valid refusals 0; stale
epoch 6: refusals exactly 21, signatures exactly 10, invalid
`head-quorum`; unit: same-head re-attest signs, different head same
epoch+nonce null, lower epoch null, unbound null by default, legacy
signs with requireEpochNonce:false; no attesters unchanged).
Integrated opt-in `createReleaseAuditAttester` +
`releaseAuditAttesters`; defaults unchanged. Residual: attester
state in-memory (restart forgets), malicious attesters sign
anything (bound), first-seen epoch trusted. Opt-in, in-memory; no
network/persistence/policy claim.

## Cycle: persistent freshness guard state (thresholds fixed BEFORE running)

Residual last cycles: guard state is in-memory -- a verifier restart
forgets accepted epoch/nonces, so a replayed bundle is accepted once
again. Candidate opt-in: `createReleaseAuditFreshnessGuard({state,
stateSigner})` + `guard.exportState()`: JSON-safe versioned state
`{v:1,kind,operators:[{operator,epoch,nonces}]}` (sorted,
deterministic); restore validates strictly (shape, caps
maxOperators/maxNoncesPerEpoch, duplicate operators/nonces, epoch and
nonce formats) and throws on any malformed state instead of silently
starting fresh (fail-closed). With `stateSigner` (ed25519 keypair)
export is signed over the canonical state and restore requires a
valid signature from that signer; unsigned state is rejected when a
signer is configured, signed state is rejected without one. Defaults
unchanged (no state = prior in-memory guard); witness opt-in. Regime
31/18 as epoch cycle, fresh seed, 20 randomized specs: bundles at
epochs 7, 6, 8; guard accepts 7, exports, a NEW guard restores from
the JSON round-tripped state (simulated restart), then replays 7,
presents stale 6, then 8. Pass iff: epoch-7 fresh 20/20; after
restore replay rejected `replay-nonce` 20/20; stale rejected
`stale-epoch` 20/20; epoch-8 fresh 20/20; honest quorum >=0.90;
controls exact: (i) distinguishing bundle accepted, export/restore,
replay rejected, snapshot preserved; (ii) malformed states throw
(wrong kind/version, duplicate operator, duplicate nonce, bad nonce,
negative epoch, over-cap operators/nonces, non-array); (iii) signed
export restores with signer, tampered signed state throws, unsigned
state throws when signer configured, signed state throws without
signer; (iv) empty-state export restores to empty guard. Residual
pre-declared: unsigned state is only as trustworthy as caller
storage; a signed OLD state can still replace a newer one after
restart (rollback to a validly signed snapshot -- needs an external
epoch checkpoint/anchor, not claimed); first-seen epoch still
trusted. Verdict only after measurement.
Verdict: **PASS** pre-fixed: epoch-7 fresh 20/20 (valid bundle, so
k=18 head quorum met), after JSON export/restore replay rejected
`replay-nonce` 20/20, stale rejected `stale-epoch` 20/20, epoch-8
fresh 20/20; controls exact (snapshot preserved across restore,
empty round-trip; malformed/duplicate/bad-format/over-cap states all
throw; signed restore ok, tampered/unsigned-with-signer/
signed-without-signer/wrong-signer all throw). Integrated opt-in
`exportState` + `{state,stateSigner}` on the freshness guard;
defaults unchanged. Residual: unsigned state trusts caller storage;
older validly signed snapshot rollback undetected without external
epoch checkpoint; first-seen epoch trusted. Opt-in; no
network/policy claim.

## Cycle: persistent anti-rollback attester state (thresholds fixed BEFORE running)

Residual: attester state is in-memory -- a witness restart forgets
the highest attested epoch and epoch+nonce->head bindings, so it
will attest a stale epoch or an equivocating head again. Candidate
opt-in: `createReleaseAuditAttester(cosigner,{state})` +
`attester.exportState()`: JSON-safe `{v:1,kind,witness,epoch,
heads:[[nonce,headHash]]}` (sorted) always signed by the cosigner
key over the canonical state; restore verifies witness id matches
the cosigner, signature verifies, shapes/caps/duplicates strict,
and throws on any malformed/tampered/foreign state instead of
starting fresh. Defaults unchanged; witness opt-in. Regime 31/18,
fresh seed, 20 randomized specs reusing honest attesters: epoch 7
run, export every honest attester, restore into NEW attesters
(simulated witness restart), stale epoch 6, then epoch 8. Pass iff:
epoch-7 bundle valid 20/20; stale epoch-6 bundle invalid
`head-quorum` 20/20 with refusals >0 every stale run; epoch-8 bundle
valid 20/20; honest quorum >=0.90 epoch-7; controls exact:
(i) distinguishing epoch 7 valid refusals 0, restart, stale epoch 6
refusals exactly 21 signatures exactly 10 invalid `head-quorum`,
epoch 8 valid; (ii) unit: restored attester refuses different head
same epoch+nonce and lower epoch, idempotent same head signs,
snapshot preserved, empty state round-trips; (iii) tampered state,
foreign-witness state, bad nonce/hash, duplicate nonce, over-cap
heads, epoch-null-with-heads all throw. Residual pre-declared:
replacing state with an older validly signed snapshot after restart
is undetected without an external epoch checkpoint; malicious
attesters sign anything (bound); first-seen epoch trusted. Verdict
only after measurement.
Verdict: **PASS** pre-fixed: epoch-7 bundle valid 20/20 quorum
1.000>=0.90, after export/restore restart stale epoch-6 bundle
invalid `head-quorum` 20/20 (mean honest refusals 22.7/run),
epoch-8 valid 20/20; controls exact (distinguishing restart: stale
refusals exactly 21, signatures exactly 10; unit equivocation/stale
refused, idempotent, empty round-trip; tampered/foreign/malformed/
duplicate/over-cap states all throw). Integrated opt-in
`exportState` + `{state}` on the attester, always cosigner-signed;
defaults unchanged. Residual: older validly signed snapshot rollback
undetected without external epoch checkpoint; malicious attesters
sign anything (bound); first-seen epoch trusted. Opt-in; no
network/policy claim.

## Cycle: monotonic state merge / epoch checkpoint import (thresholds fixed BEFORE running)

Residual last cycles: persistence is restore-at-construction only --
importing a checkpoint into a live guard/attester (e.g. syncing a
newer state file, or an attacker replaying an older signed snapshot
at a running process) has no safe path; naive replace would roll
back the epoch window. Candidate opt-in: `guard.importState(state)`
and `attester.importState(state)`: same strict/signed validation as
restore, then monotonic merge -- per operator (guard) / overall
(attester) the higher epoch wins wholesale, equal epoch unions
nonces/heads, lower epoch is ignored (never rolls back). Merge is
atomic: cap overflow (operators/nonces/heads) or, for the attester,
same nonce bound to a different head hash throws and leaves live
state byte-identical. Returns the post-merge snapshot. Defaults
unchanged; witness opt-in. Pass iff: (i) randomized guard merge
invariant 200/200 (seeded): merged epoch per operator = max of the
two, nonces = union at equal epoch else the higher epoch's set,
epoch never decreases; (ii) controls exact at 31/18 distinguishing:
live guard at epoch 8 importing epoch-7 state still rejects epoch-8
replay `replay-nonce` and epoch-7 `stale-epoch`; two same-epoch
guards with different nonces merge and both replays then reject;
live attester at epoch 8 importing signed epoch-7 state still
refuses epoch-7 attestation; same-epoch attesters with different
nonces merge (snapshot attested=2, equivocation on either nonce
refused); conflicting-head merge throws with export unchanged;
over-cap merge throws with export unchanged (guard and attester);
tampered import throws. Residual pre-declared: merge cannot help a
cold restart handed only an old snapshot (still needs external
epoch anchor); unsigned guard state trusts caller storage unless
stateSigner set. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized guard merge invariant
200/200 (epoch=max, union at equal epoch, never decreases);
controls exact (live guard epoch 8 + epoch-7 import: replay
`replay-nonce`, stale `stale-epoch`; same-epoch union both replays
rejected; higher-epoch import advances; live attester epoch 8 +
signed epoch-7 import still refuses epoch 7; same-epoch attester
union attested=2 with equivocation refused; conflicting-head and
over-cap merges throw with export byte-identical, guard and
attester; tampered import throws). Integrated opt-in
`importState` on guard and attester; defaults unchanged. Residual:
cold restart with only an old snapshot still needs an external epoch
anchor; unsigned guard state trusts caller storage unless
stateSigner set. Opt-in; no network/policy claim.

## Cycle: external epoch anchor checkpoint floor (thresholds fixed BEFORE running)

Residual last cycles: merge protects a LIVE guard/attester, but a cold
restart handed only an older validly signed snapshot (or no state at
all) rolls the epoch window back undetected -- first-seen epoch is
trusted. Candidate opt-in: an external anchor (independent signer,
not the operator/witness) countersigns an epoch checkpoint
`{v:1,kind:'zion-release-audit-epoch-anchor',anchor,subject,epoch,
count}` where subject is the guard operator id or the attester
witness id and count is nonces/heads held at that epoch.
`createReleaseAuditEpochAnchorCheckpoint({signer,subject,epoch,
count})` mints it; guard accepts `{anchorPublicKey,
anchorCheckpoints:[...]}`, attester `{anchorPublicKey,
anchorCheckpoint}`. Enforcement, fail-closed: malformed/tampered/
foreign-anchor/duplicate-subject checkpoints throw at construction;
restored or imported state below the floor (epoch lower, or equal
epoch with count shrunk, or anchored subject absent) throws; a cold
guard with no state rejects bundles below the floor `stale-epoch`
and a cold attester refuses to attest below the floor, so deleting
state no longer resets the window. Defaults unchanged (no anchor =
prior behavior); witness opt-in. Pass iff: (i) randomized floor
invariant 200/200 (seeded): state epoch<count-floor variants below
floor always throw, at/above floor always restore; (ii) controls
exact at 31/18 distinguishing: cold guard + floor epoch 8 rejects
epoch-7 bundle `stale-epoch`, accepts epoch 8 fresh, replay then
`replay-nonce`; guard restored from epoch-7 state + floor 8 throws,
from epoch-8 state + floor 8 restores; cold attester + floor 8
refuses epoch 7, signs epoch 8; attester restored from signed
epoch-7 state + floor 8 throws; tampered checkpoint, wrong anchor
key, duplicate subject, subject mismatch (attester) all throw;
(iii) no-anchor defaults unchanged (epoch-7 cold guard still fresh).
Residual pre-declared: anchor signer honesty/freshness of the
checkpoint itself is out of band (a stale checkpoint only lowers the
floor to its epoch); equal-epoch count floor cannot detect swapping
which nonces/heads are held, only shrinking; anchor does not stop a
malicious witness. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized anchor floor invariant
200/200 (below floor / equal-epoch count-shrink throws, at/above
restores); controls exact at 31/18 (cold guard + floor 8: epoch 7
`stale-epoch`, epoch 8 fresh, replay `replay-nonce`; epoch-7 state +
floor 8 throws, epoch-8 state restores, absent subject throws,
below-floor import throws atomically; cold attester + floor 8
refuses 7 signs 8, signed epoch-7 state + floor 8 throws;
subject-mismatch/tampered/wrong-anchor/duplicate-subject throw;
no-anchor cold epoch 7 still fresh). Integrated opt-in
`createReleaseAuditEpochAnchorCheckpoint` +
`{anchorPublicKey,anchorCheckpoint(s)}` on guard and attester;
defaults unchanged. Residual: anchor honesty/checkpoint freshness
out of band (stale checkpoint = lower floor); equal-epoch count
floor detects shrinking, not nonce/head substitution; malicious
witness unbounded by this. Opt-in; no network/policy claim.

## Cycle: caller disk persistence for guard/attester/anchor state (thresholds fixed BEFORE running)

Residual: guard/attester/anchor state is JSON-safe but persistence is
the caller's problem -- a naive `writeFileSync(JSON.stringify(state))`
tears on crash, and a naive load that treats corruption as "no state"
silently resets the epoch window (exactly the rollback the anchor
floor exists to catch, and without an anchor it is undetected).
Candidate opt-in: `src/witness-release-audit-state-file-experimental.js`
`createReleaseAuditStateFileStore(path,{maxBytes})` with `save(state)`/
`load()` for the three state kinds (freshness guard, attester, epoch
anchor checkpoint): envelope `{v:1,kind,state,checksum}` (SHA-256 over
the state JSON; corruption detection only -- authenticity stays with
the signed state/anchor inside), atomic tmp-file (`wx`, mode 0600) +
fsync + rename + directory fsync (same pattern as the peer-admission
file store), bounded no-follow read on load. Fail-closed contract:
missing file loads `null` (cold start is explicit), anything present
but truncated/corrupt/checksum-mismatched/unknown-kind/oversize/
symlinked throws -- never silently `null`. Defaults unchanged;
witness opt-in, nothing wired into default paths. Pass iff:
(i) randomized round-trip 200/200 (seeded guard-shaped states:
save then load deep-equals, file mode 0600); (ii) controls exact:
ENOENT loads null; truncated file, checksum tamper, unknown state
kind, oversize save and oversize load all throw; planted torn tmp
file beside a good state is ignored (load returns the good state);
second save replaces (load returns newest); symlink to a valid state
file is refused on load. Residual pre-declared: single-process only
(atomic rename is not a cross-process lock); checksum does not stop
a hostile writer -- rollback to an older VALID envelope is only
detected with the anchor floor (next cycle); directory permissions
are the caller's. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized round-trip 200/200 with mode
0600; controls exact (ENOENT null; truncated/checksum-tamper/
oversize-save/oversize-load/symlink all throw fail-closed, never
null; torn tmp leftover ignored; second save replaces; attester and
anchor kinds round-trip, unknown kind refused). Integrated opt-in
`createReleaseAuditStateFileStore` in
`src/witness-release-audit-state-file-experimental.js`; defaults
unchanged. Residual: single-process only; checksum is corruption
detection, not hostile-writer protection -- rollback to an older
valid envelope needs the anchor floor; directory permissions are
the caller's. Opt-in; no network/policy claim.

## Cycle: file-backed guard/attester with anchor + auto-persist (thresholds fixed BEFORE running)

Residual: cycles above give the pieces (signed state, anchor floor,
atomic file store) but the caller must wire load -> construct with
anchor -> save after every advance, and forgetting any step silently
reopens rollback/replay. Candidate opt-in in the state-file module:
`openReleaseAuditFreshnessGuardFile({statePath|store, anchorPaths,
anchorPublicKey, stateSigner, ...})` and
`openReleaseAuditAttesterFile({statePath|store, anchorPath,
anchorPublicKey, cosigner, ...})`: load state file (missing = cold,
corrupt throws), load every configured anchor checkpoint file
(missing/corrupt anchor file throws -- never silently unanchored),
construct with floors, and auto-persist `exportState()` after every
fresh verify / issued attestation; a persist failure withholds the
fresh verdict / signature (`state-persist-failed` / null) instead of
claiming durability it did not get. Defaults unchanged; witness
opt-in. Pass iff: (i) randomized file+anchor floor invariant 100/100
(seeded: saved state epoch vs floor epoch, open throws iff below
floor or equal-epoch count-shrunk); (ii) controls exact at 31/18
distinguishing: guard file epoch-7 fresh, reopen (restart) replay
`replay-nonce`, epoch-8 fresh, reopen stale-7 `stale-epoch`;
attester file signs epoch 8, reopen refuses epoch 7, idempotent
epoch 8; rollback attack: state file overwritten with the older
valid epoch-7 envelope + anchor floor 8 -> open throws, while the
same file WITHOUT anchor opens and replays epoch 7 fresh (residual
distinguishing control, proving the anchor is what catches it);
state file deleted/absent + anchor floor 8 -> cold open, epoch 7
`stale-epoch`, epoch 8 fresh; configured-but-missing anchor file
throws; corrupt state file throws; persist failure (injected store)
withholds fresh verdict and attestation. Residual pre-declared:
in-memory state has advanced when persist fails (restart may replay
that one bundle/attestation -- availability vs durability tradeoff,
verdict withheld so caller knows); anchor checkpoint must be
refreshed by the external anchor as epochs advance or the floor
lags; single-process. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized file+anchor floor invariant
100/100; controls exact at 31/18 (guard file restart: replay
`replay-nonce`, epoch-8 fresh, stale-7 after second restart;
attester file restart refuses 7, idempotent 8; rollback to the older
valid epoch-7 envelope + anchor floor 8 throws on open, same file
without anchor opens and replays fresh -- anchor is what catches
it; absent state + floor 8: epoch 7 `stale-epoch`, epoch 8 fresh;
missing configured anchor file throws; corrupt state file throws
fail-closed; injected persist failure withholds fresh verdict
`state-persist-failed` and attestation). Integrated opt-in
`openReleaseAuditFreshnessGuardFile`/`openReleaseAuditAttesterFile`
with auto-persist; defaults unchanged. Residual: in-memory advance
on persist failure may replay one item after restart (verdict
withheld); anchor floor lags until the external anchor refreshes
it; single-process. Opt-in; no network/policy claim.

## Cycle: monotonic anchor checkpoint refresh (thresholds fixed BEFORE running)

Residual: the anchor floor lags until the external anchor refreshes
it, and refreshing was manual mint+save -- a stale snapshot fed to a
naive refresh would silently LOWER the floor, reopening the rollback
window the anchor exists to close. Candidate opt-in in the state-file
module: `refreshReleaseAuditEpochAnchorFile({anchorPath, signer,
subject, epoch, count})` loads any existing checkpoint file (corrupt,
foreign-signer, wrong-kind or subject-mismatched throws, file
untouched), refuses a downgrade (lower epoch, or equal epoch with
lower count) with `ZION_WITNESS_ANCHOR_DOWNGRADE` leaving the file
byte-identical, no-ops on an equal floor (`updated:false`), otherwise
atomically saves the new checkpoint (`updated:true`); a missing file
creates it. Plus `releaseAuditAnchorFloorFromSnapshot(snapshot,
subject)` deriving `{subject, epoch, count}` from a guard snapshot
(array, per-operator nonce count) or attester snapshot
(`{epoch, attested}`), throwing on absent operator / null epoch, so
the anchor does not hand-copy counts. Defaults unchanged; witness
opt-in. Pass iff: (i) randomized refresh invariant 200/200 (seeded
existing vs proposed floors: refresh succeeds iff proposed >=
existing lexicographically by (epoch,count), stored floor afterwards
= max of the two, downgrade leaves stored checkpoint unchanged);
(ii) controls exact: missing file creates; equal refresh is a no-op
returning the existing checkpoint; subject mismatch, corrupt file and
foreign-signer checkpoint all throw with file unchanged; snapshot
derivation exact for guard and attester shapes, absent operator and
null attester epoch throw; refreshed floor 8 then catches an epoch-7
guard state file on open (integration). Residual pre-declared: the
anchor signer must still obtain a truthful current snapshot out of
band -- refresh monotonicity stops lowering, it cannot stop minting a
floor above reality (which only denies service) or a malicious anchor;
single-process. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized refresh invariant 200/200
(succeeds iff proposed >= existing, stored floor = max, downgrade
unchanged); controls exact (create/advance/equal no-op byte-identical,
downgrade `ZION_WITNESS_ANCHOR_DOWNGRADE` byte-identical, subject
mismatch/corrupt/foreign/wrong-kind throw untouched, snapshot
derivation exact guard+attester with absent/null throwing, refreshed
floor 8 catches epoch-7 guard state on open). Integrated opt-in
`refreshReleaseAuditEpochAnchorFile` +
`releaseAuditAnchorFloorFromSnapshot`; defaults unchanged. Residual:
anchor needs a truthful current snapshot out of band; malicious
anchor unbounded; single-process. Opt-in; no network/policy claim.

## Cycle: live state import/sync for file-backed guard/attester (thresholds fixed BEFORE running)

Residual: monotonic `importState` exists on the in-memory
guard/attester and auto-persist exists on the file wrappers, but a
live file-backed instance cannot sync a newer state (restored backup,
peer process handoff, operator checkpoint) without restart -- and a
hand-rolled merge-then-save can forget the persist step, so the
merged window is lost on the next restart. Candidate opt-in: both
file wrappers gain `importState(state)` (underlying monotonic merge,
anchor floor enforced, atomic on validation failure, then persist
the merged state; persist failure throws instead of silently
claiming durability) and `importStateFile(path)` (load via the state
file store; missing/corrupt/wrong-kind sync source throws -- a sync
source is never a cold start -- then `importState`). Defaults
unchanged; witness opt-in. Pass iff: (i) randomized guard sync
invariant 100/100 (seeded live vs imported epoch/nonce sets: merged
snapshot = higher epoch wholesale or equal-epoch union, never
decreases, and the persisted file reloads to exactly the merged
state); (ii) controls exact at 31/18 distinguishing: guard file at
epoch 7 importing an epoch-8 state file then rejects epoch 7
`stale-epoch` and epoch-8 replay `replay-nonce`, and a reopened guard
file keeps both rejections (persisted); attester file at epoch 7
importing signed epoch-8 state refuses epoch 7 and stays idempotent
at epoch 8 after reopen; importing an older state never rolls back
(guard and attester); missing/corrupt/wrong-kind import file throws
with live snapshot and state file unchanged; injected persist failure
on import throws. Residual pre-declared: on persist failure the
in-memory merge has still advanced (same tradeoff as verify/attest,
verdict withheld by throwing); sync source authenticity is the signed
state / stateSigner / anchor floor, unsigned guard sync trusts the
file; single-process. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized guard sync invariant 100/100
(merged = max/union, never decreases, persisted file reloads to the
merged state); controls exact at 31/18 (guard epoch 7 + sync epoch 8:
stale-7/replay-8 live and after reopen, older import no rollback;
attester epoch 7 + signed sync epoch 8: refuses 7, idempotent 8,
persisted; missing/corrupt/wrong-kind sync source throws with
snapshot and file unchanged; persist failure on import throws).
Integrated opt-in `importState`/`importStateFile` on both file
wrappers; defaults unchanged. Residual: in-memory merge advances on
persist failure (throws, durability not claimed); unsigned guard sync
trusts the file absent stateSigner/anchor; single-process. Opt-in;
no network/policy claim.

## Cycle: transactional persist-failure rollback (thresholds fixed BEFORE running)

Residual repeated three cycles: when auto-persist fails, the verdict
is withheld but in-memory state has already advanced -- a retry after
disk recovery is rejected `replay-nonce` / refused as equivocation,
and a restart may replay the one item, so a transient disk error
permanently burns a fresh bundle/attestation. Candidate opt-in, same
file wrappers, no API change: capture `exportState()` before
verify/attest/import; on persist failure rebuild the in-memory
guard/attester from that pre-state (empty pre-state rebuilds as cold
`state:null`, preserving anchor-floor cold semantics) and only then
withhold the verdict (`state-persist-failed` / null / import throws).
Retry after recovery must behave as if the failed attempt never
happened. Defaults unchanged; witness opt-in. Pass iff:
(i) randomized import rollback invariant 100/100 (seeded live vs
imported guard states, store failing on the import persist: import
throws, live snapshot byte-equal to pre-import, retry with a healthy
store merges to max/union); (ii) controls exact at 31/18
distinguishing: guard verify with failing store returns
`state-persist-failed` with snapshot unchanged, retry of the SAME
bundle after recovery is fresh (not `replay-nonce`), then replay
rejects; attester attest with failing store returns null with
snapshot unchanged, retry of the same head after recovery signs,
stale epoch still refused; anchored cold guard (floor epoch 8, no
state) verify epoch 8 with failing store withholds and rolls back to
cold, retry fresh, epoch 7 still `stale-epoch`; import persist
failure rolls back and retry merges (guard control). Residual
pre-declared: if rebuilding from pre-state itself throws (e.g. state
holds other operators but not the anchored subject, which a restart
would also refuse), the advanced instance is kept and the verdict is
still withheld -- old behavior, never a false fresh; a crash between
advance and persist is unchanged (nothing was claimed fresh);
single-process. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized import rollback invariant
100/100 (persist failure throws, export byte-equal to pre-import,
healthy retry merges to max/union); controls exact at 31/18 (guard
`state-persist-failed` snapshot empty, same-bundle retry fresh then
replay; attester null snapshot null-epoch, same-head retry signs,
stale refused; anchored cold floor 8: withheld+cold rollback, retry
fresh, epoch 7 stale; import rollback+retry merge). Integrated in
both file wrappers, no API change; defaults unchanged. Residual:
rebuild-throws fallback keeps advanced instance with verdict withheld;
crash between advance and persist unchanged; single-process. Opt-in;
no network/policy claim.

## Cycle: state-file conflict detection (CAS) (thresholds fixed BEFORE running)

Residual repeated every persistence cycle: single-process only. Two
live file-backed guards/attesters on the same state path (or a
restored backup overwriting the file mid-run) silently lost-update:
the staler instance's next auto-persist overwrites the newer state,
dropping consumed nonces/heads and reopening replay. Candidate, same
state-file module, no API change: the store remembers the checksum
(or absence) it last loaded/saved as its baseline; `save` re-reads
the file and throws `ZION_WITNESS_STATE_CONFLICT` -- file untouched --
iff the on-disk envelope no longer matches that baseline. A store
that never loaded/saved keeps today's blind first save (anchor
minting, rollback-attack fixtures). Guard `verify` withholds with
`state-conflict` (distinct from `state-persist-failed`) and rolls
back in memory as before; attester withholds the signature; import
throws. Defaults unchanged; witness opt-in. Pass iff: (i) randomized
conflict invariant 100/100 (seeded: store A loads, external store B
saves a different state, A's save always conflicts and the file still
holds B's state; A's own successive saves without external writes
always succeed); (ii) controls exact at 31/18 distinguishing: two
live guard files on one path, B verifies epoch 8 fresh, A (opened
cold before B) verifying epoch 7 gets `state-conflict` not fresh,
snapshot rolled back, reopened guard rejects epoch 7 `stale-epoch`
and epoch-8 replay; file deleted after load -> save conflicts
(deletion is an external change, not a cold start); file created
after a null load -> save conflicts; corrupt external replacement ->
conflict/corrupt throw, never overwrite. Residual pre-declared:
check-then-rename is not atomic -- a writer racing inside that
window can still lost-update (detection, not a lock); recovery is
reopen/import, live resync is a later cycle; blind first save
unchanged. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized conflict invariant 100/100
(external advance always conflicts, external state intact, own
successive saves succeed); controls exact at 31/18 (two live guard
files: staler gets `state-conflict`, rolled back, reopened rejects
stale-7/replay-8; deletion/creation after load conflicts, corrupt
replacement throws corrupt, blind first save unchanged). Integrated
in the state-file store (baseline checksum) + guard `state-conflict`
verdict; defaults unchanged. Residual: check-then-rename race window
remains (detection, not a lock); recovery is reopen/import. Opt-in;
no network/policy claim.

## Cycle: anchor key rotation (thresholds fixed BEFORE running)

Residual: exactly one anchor public key is accepted everywhere, so
rotating a compromised/retired anchor signer means deleting the
checkpoint file (reopening the rollback window) or stranding every
guard/attester on the old key; `refreshReleaseAuditEpochAnchorFile`
under a new signer throws mismatch against the old checkpoint.
Candidate opt-in, defaults unchanged: guard/attester (and file
wrappers) accept `anchorPublicKeys` (array, in addition to the
existing singular `anchorPublicKey`); each checkpoint must verify
under one listed key whose id matches the checkpoint's `anchor`
field, duplicate subjects across keys still throw.
`refreshReleaseAuditEpochAnchorFile` accepts
`previousAnchorPublicKeys`: an existing checkpoint verifying under
the new signer or any previous key (subject must match) is the
monotonic floor for the refresh, and the refreshed checkpoint is
saved under the new signer -- rotation never lowers the floor.
Pass iff: (i) randomized mixed-key floor invariant 100/100 (seeded
floor epoch, checkpoint signed by old or new key, guard configured
with both keys: cold below-floor bundle `stale-epoch`, at-floor
bundle fresh); (ii) controls exact at 31/18 distinguishing: refresh
rotation old->new at equal floor rewrites under the new key
(`updated:true`, verifies under new, not old), downgrade during
rotation refused byte-identical, foreign-key existing checkpoint
still throws untouched even with previous keys listed, guard with
only the new key rejects an old-key checkpoint (rotation is
explicit, not implicit trust), duplicate subject signed by both
keys throws, attester file with both keys refuses below an old-key
floor and signs at it. Residual pre-declared: listing a previous
key keeps trusting it until removed -- rotation completes only when
callers drop the old key; a compromised old key can still mint
floors while listed (denial of service / false floor, as before);
checkpoint freshness still out of band. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: randomized mixed-key floor invariant
100/100 (old- or new-signed floor: below stale, at floor fresh);
controls exact at 31/18 (equal-floor rotation rewrites under new
key, downgrade during rotation refused byte-identical, foreign
checkpoint throws untouched, new-key-only guard rejects old
checkpoint, duplicate subject across keys throws, attester file
honors old-key floor with both keys listed). Integrated opt-in
`anchorPublicKeys` on guard/attester/file wrappers +
`previousAnchorPublicKeys` on anchor refresh; defaults unchanged.
Residual: previous key trusted until dropped from the list;
compromised old key can mint floors while listed. Opt-in; no
network/policy claim.

## Cycle: live resync after state-file conflict (thresholds fixed BEFORE running)

Residual from the conflict cycle: recovery from `state-conflict`
was reopen/import by hand, and a hand-rolled reload-then-merge can
forget that a failed merge must not leave the store baseline
pointing at the unmerged on-disk state (the next persist would then
CAS-pass and lost-update it anyway). Candidate opt-in, both file
wrappers gain `resync()`: load the wrapper's own state file
(missing/corrupt/wrong-kind throws -- never a cold start),
monotonic-merge it into the live instance, persist the merged
state. Any resync failure poisons the wrapper fail-closed:
subsequent persists throw `ZION_WITNESS_STATE_CONFLICT` (guard
verdict withheld as `state-conflict`, attestation withheld) until a
resync succeeds or the caller reopens -- a failed resync can never
be followed by an overwrite of the state it failed to merge.
Defaults unchanged; witness opt-in. Pass iff: (i) randomized
conflict-resync invariant 100/100 (seeded live vs external guard
states on one path: stale instance's import conflicts and rolls
back, `resync()` merges, retry import lands at max/union, reopened
file holds exactly that); (ii) controls exact at 31/18
distinguishing: guard B verifies epoch 8, A conflicts on epoch 7,
`A.resync()`, then A rejects epoch 7 `stale-epoch` and epoch-8
replay, accepts a different epoch-8 nonce, reopened guard rejects
both epoch-8 nonces; attester pair likewise (conflict withholds,
resync, stale refused, same-head idempotent); poison control:
state file deleted, `resync()` throws, next verify withheld
`state-conflict` with snapshot unchanged instead of recreating the
file from staler memory. Residual pre-declared: resync trusts the
state file exactly as open does (signed state / anchor floor are
the authenticity checks); a writer racing resync re-conflicts and
re-poisons, retry is caller's loop; still detection, not a lock.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized conflict-resync invariant
100/100 (conflict+rollback, resync merge, retry at max/union,
reopened file exact); controls exact at 31/18 (guard resync:
stale-7/replay-8 rejected, second epoch-8 nonce fresh, both
retained after reopen; attester resync: stale refused, same-head
idempotent; deleted file: resync throws, verify withheld
`state-conflict`, file not recreated). Integrated opt-in `resync()`
on both file wrappers with fail-closed poison on failure; defaults
unchanged. Full release-audit suite 85/85 after the three cycles.
Residual: resync trusts the state file as open does; racing writer
re-conflicts/re-poisons; detection, not a lock. Opt-in; no
network/policy claim.

## Cycle: cross-process state-file lock (thresholds fixed BEFORE running)

Residual from the conflict/resync cycles: baseline check-then-rename
is not atomic, so two processes racing inside that window can still
lost-update (detection, not a lock). Candidate opt-in, defaults
unchanged: store/wrappers accept `lock: { timeoutMs, staleMs }`;
`save()` then holds an O_EXCL lock file (`<state>.lock`, mode 0600,
pid+random token) across baseline-check + tmp write + rename + dir
fsync, so the check and the rename are one critical section across
processes. Contention past `timeoutMs` throws
`ZION_WITNESS_STATE_LOCKED` fail-closed (no overwrite); release only
unlinks a lock whose token still matches (never another holder's).
Exported `acquireReleaseAuditStateFileLock` is the same primitive.
Pass iff: (i) randomized locked-save invariant 100/100 (seeded: two
locked stores on one path, external advance always conflicts inside
the lock, file intact, reload-then-save always succeeds); (ii)
controls exact distinguishing: 20 child processes barrier-released
saving distinct states from one baseline -> exactly 1 succeeds, 19
conflict/locked, final file is the winner's state, never torn; lock
held externally -> save throws LOCKED with file byte-identical, after
release save succeeds; double-release never deletes a successor's
lock. Residual pre-declared: lock is advisory (writers not opting in
can still race), not reentrant within a process, load stays lock-free
(atomic rename + baseline conflict covers it), a crashed holder
leaves the lock behind (stale recovery is a later cycle), same-host
filesystem semantics only (no NFS claim). Verdict only after
measurement.
Verdict: **PASS** pre-fixed: randomized locked-save invariant
100/100 (external advance conflicts inside lock, file intact,
reload-then-save lands, no lock left behind); controls exact (20
barrier-released child processes from one baseline: exactly 1 winner,
19 conflict/locked, final file is the winner's; held lock -> LOCKED
byte-identical then save after release; double-release never deletes
a successor's lock). Integrated opt-in `lock` on the state-file store
+ exported acquire primitive; defaults unchanged. Residual: advisory
only, not reentrant, load lock-free, crashed holder leaves lock
(stale recovery next cycle), same-host fs only. Opt-in; no
network/policy claim.

## Cycle: stale lock recovery + lock plumbing (thresholds fixed BEFORE running)

Residual from the lock cycle: a crashed/killed holder leaves
`<state>.lock` behind and every later locked save times out forever
(fail-closed but dead); also only the bare store accepts `lock`, so
guard/attester file wrappers and anchor refresh cannot opt in.
Candidate opt-in, defaults unchanged: `lock: { timeoutMs, staleMs }`
with `staleMs` set steals an aged lock only when its holder pid is
dead on this host (or the lock content is unreadable) -- atomic
rename so one stealer wins, token re-check with link-restore if a
successor's fresh lock was grabbed; a live holder is never stolen
however old. Wrappers and `refreshReleaseAuditEpochAnchorFile`
accept and forward `lock`. Pass iff: (i) randomized stale-recovery
invariant 100/100 (seeded lock age >= staleMs, dead-pid holder:
locked save always recovers and lands, no lock left); (ii) controls
exact distinguishing: child process holding the lock is SIGKILLed ->
locked save with staleMs recovers and lands, without staleMs it
throws LOCKED (recovery is explicit opt-in); live holder aged past
staleMs is never stolen (LOCKED, lock intact); unreadable aged lock
recovers; guard/attester wrappers and anchor refresh forward `lock`
(held lock blocks their persist/refresh with LOCKED, release lets
them land). Residual pre-declared: pid liveness is same-host only
(pid reuse can make a dead holder look alive -> timeout, fail-closed;
a reused pid never causes a steal of a live lock), NFS/shared-fs
holders out of scope, stealing trusts mtime (clock skew can delay,
not falsely steal a live holder). Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized stale-recovery invariant
100/100 (aged dead-pid lock always recovered, save lands, no lock
left); controls exact (SIGKILLed holder: LOCKED without staleMs,
recovers with it; live holder aged 1h never stolen, lock intact;
unreadable aged lock recovers; guard/attester/anchor-refresh forward
`lock`: held lock blocks persist/refresh LOCKED, release lands).
Integrated opt-in stale stealing (dead-pid/unreadable only, atomic
rename + token re-check) + `lock` forwarding on both wrappers and
anchor refresh; defaults unchanged. Residual: pid liveness same-host
only, pid reuse fails closed, NFS out of scope. Opt-in; no
network/policy claim.

## Cycle: locked-verdict semantics (thresholds fixed BEFORE running)

Residual from the lock cycles: with `lock` forwarded, a guard verify
whose persist times out on a held lock reports generic
`state-persist-failed`, indistinguishable from disk failure -- but
lock contention is transient and retryable, and callers/alerts should
tell "another process is writing, retry" from "disk is broken".
Candidate opt-in, defaults unchanged: guard maps
`ZION_WITNESS_STATE_LOCKED` to verdict error `state-locked` (distinct
from `state-conflict`/`state-persist-failed`), still withholding
fresh and rolling back in memory so the same bundle retries fresh
after release (not burned as replay); attester withholds the
signature under a held lock and signs the same head after release.
Pass iff: (i) randomized locked-import invariant 100/100 (seeded
guard state, lock held: import always throws LOCKED with snapshot
unchanged and file absent/unchanged, after release the same import
lands at the seeded epoch/union); (ii) controls exact at 31/18
distinguishing: guard verify epoch 8 under held lock ->
`state-locked`, not fresh, snapshot empty, same bundle fresh after
release, replay then rejected; attester attest under held lock ->
null with snapshot unchanged, same head signs after release.
Residual pre-declared: retry/backoff policy stays the caller's;
`state-locked` says nothing about holder identity or liveness (stale
recovery is the staleMs opt-in); defaults without `lock` unchanged.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized locked-import invariant
100/100 (held lock: LOCKED, snapshot/file unchanged, same import
lands after release); controls exact at 31/18 (guard epoch-8 under
held lock -> `state-locked`, snapshot empty, same bundle fresh after
release then replay rejected; attester withholds under held lock,
same head signs after release). Integrated `state-locked` verdict
mapping in the guard wrapper; defaults unchanged. Residual:
retry/backoff is the caller's; no holder identity/liveness claim.
Opt-in; no network/policy claim.

## Cycle: locked-holder diagnostics (thresholds fixed BEFORE running)

Residual from the locked-verdict cycle: `state-locked` says nothing
about holder identity or liveness, so an operator cannot tell a live
writer (wait) from a dead holder's orphan lock (enable staleMs /
intervene) without reading the lock file by hand. Candidate opt-in,
defaults unchanged: the `ZION_WITNESS_STATE_LOCKED` error carries
`holderPid` (positive safe integer or null), `holderAgeMs`
(non-negative, from lock mtime, or null if unstatable) and
`holderAlive` (same-host pid liveness, or null when no valid pid);
the guard `state-locked` verdict mirrors them as `lockHolderPid` /
`lockHolderAgeMs` / `lockHolderAlive`. The lock token is never
exposed (it is the release capability). Pass iff: (i) randomized
diagnostics invariant 100/100 (seeded planted holder: live self pid
or dead pid, seeded age: error pid exact, age within
[planted, planted+5000], alive exact, token absent from error
message and own properties); (ii) controls exact distinguishing:
guard verify epoch 8 under a held lock -> `state-locked` verdict with
lockHolderPid=self, age >= 0, alive=true, token absent from the
verdict JSON, same bundle fresh after release; unreadable lock
content -> holderPid=null, holderAlive=null, age >= 0. Residual
pre-declared: pid/age are advisory diagnostics, not proof (pid reuse,
mtime/clock skew, holder may release between timeout and read);
liveness is same-host only; no auto-recovery change (staleMs stays
the explicit opt-in). Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized holder-diagnostics invariant
100/100 (pid exact, age within window, alive exact live/dead, token
absent from error); controls exact (guard epoch-8 `state-locked`
verdict carries lockHolderPid=self, age >= 0, alive=true, token
absent from verdict JSON, fresh after release; unreadable lock ->
null pid/alive with age). Integrated diagnostics on the LOCKED
error + guard verdict mirror; defaults unchanged. Residual:
advisory only (pid reuse, mtime skew, release race), same-host
liveness, staleMs remains explicit opt-in. Opt-in; no
network/policy claim.

## Cycle: bounded locked-retry helper (thresholds fixed BEFORE running)

Residual from the locked-verdict cycle: retry/backoff policy stays
the caller's, so every caller hand-rolls a loop that can easily
retry non-transient failures (conflict/corrupt/replay) or retry
unbounded. Candidate opt-in, defaults unchanged: exported
`retryReleaseAuditStateLocked(fn, { attempts, delayMs })` (sync;
attempts 1..20, delayMs 0..5000, validated) re-invokes `fn` only
while it throws `ZION_WITNESS_STATE_LOCKED` or returns a verdict
with `error: 'state-locked'`, sleeping delayMs between attempts;
any other throw/verdict/value passes through on first sight;
exhaustion rethrows the last LOCKED / returns the last locked
verdict. Pass iff: (i) randomized retry invariant 100/100 (seeded
release attempt r in 1..attempts: fn throws LOCKED until r, then
succeeds -> result returned, fn called exactly r times; seeded
never-release -> LOCKED rethrown after exactly attempts calls);
(ii) controls exact distinguishing: guard verify under a lock held
by a child process that releases after ~300ms -> retry helper
returns fresh (bundle not burned); conflict error and replay
verdict are NOT retried (exactly 1 call); invalid attempts/delayMs
throw TypeError without calling fn. Residual pre-declared: sync
sleep blocks the caller thread (same as lock acquisition itself);
no jitter/backoff curve (fixed delay, caller picks); retrying a
verify is safe only because state-locked rolls back (other verdicts
pass through unretried). Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized locked-retry invariant
100/100 (exact call counts, success at seeded release attempt,
LOCKED rethrown at exhaustion); controls exact (child-held lock
released after ~300ms -> retried guard verify fresh, bundle not
burned; conflict/replay/invalid-opts never retried, exactly 1/0
calls; locked-verdict exhaustion returns last verdict). Integrated
opt-in `retryReleaseAuditStateLocked`; defaults unchanged.
Residual: sync sleep blocks caller, fixed delay no jitter.
Opt-in; no network/policy claim.

## Cycle: orphan temp-file sweep (thresholds fixed BEFORE running)

Residual from the atomic-save design: a process killed between tmp
write and rename leaves `.<state>.<pid>.<random>.tmp` orphans in
the state directory forever (mode 0600, but unbounded accumulation
under repeated crashes, and stale state copies on disk). Candidate
opt-in, defaults unchanged: exported
`sweepReleaseAuditStateTempFiles(path, { olderThanMs })` removes
only directory entries that match this state file's exact tmp
pattern, are regular files (never symlinks), are at least
`olderThanMs` old (default 1h, validated 0..30d) AND whose embedded
pid is dead on this host; returns frozen `{ removed: [names] }`;
missing directory is an empty no-op. Pass iff: (i) randomized sweep
invariant 100/100 (seeded mix per trial: dead+aged tmp removed;
live+aged, dead+young, other-state tmp, non-tmp file and a
pattern-matching symlink all kept, symlink target intact, state
file untouched); (ii) controls exact distinguishing: real locked
save leaves no tmp and sweep removes nothing; simulated crash tmp
(dead pid, aged) is swept and the state still loads at its epoch;
invalid olderThanMs throws TypeError. Residual pre-declared: pid
reuse can keep an orphan (fail-safe direction: never deletes a live
writer's tmp; a reused pid only delays cleanup), same-host only,
sweep is explicit (no auto-cleanup on open/save, defaults
unchanged), mtime/clock skew can delay. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: randomized temp-sweep invariant
100/100 (only dead+aged exact-pattern tmp removed; live/young/
other-state/non-tmp/symlink kept, target and state byte-intact);
controls exact (clean locked save sweeps nothing; crash tmp swept,
state loads at epoch; invalid olderThanMs TypeError). Integrated
opt-in `sweepReleaseAuditStateTempFiles`; defaults unchanged, no
auto-cleanup. Residual: pid reuse/mtime skew only delay cleanup,
same-host only. Opt-in; no network/policy claim.

## Cycle: explicit compare-and-swap save (thresholds fixed BEFORE running)

Residual from the baseline/conflict design: conflict detection is tied
to a store instance's load/save history, so an external coordinator
that learned the current checksum out of band (e.g. from a follower
or a manifest) cannot say "advance only if still exactly this state"
without a load that resets its baseline, and cannot read the baseline
checksum at all. Candidate opt-in, defaults unchanged: store gains
`checksum()` (baseline checksum, `null` for known-absent, `undefined`
before first load/save) and `saveIfChecksum(state, expected)` where
`expected` is a 64-hex checksum or `null` (must-be-absent); under the
store's opt-in lock (if configured) it re-reads the envelope, throws
CONFLICT byte-identical on mismatch, corrupt throws fail-closed, and
on match performs the same atomic save and updates the baseline.
Invalid `expected` throws TypeError before touching disk. Pass iff:
(i) randomized CAS invariant 100/100 (seeded epochs: correct-expected
save lands and baseline advances; stale-expected save conflicts with
file byte-identical; null-expected on present file conflicts;
null-expected on absent file lands); (ii) controls exact
distinguishing: two stores, external advance between checksum read
and CAS -> CONFLICT, file keeps external epoch, CAS with fresh
checksum lands; corrupt file -> CORRUPT, no overwrite; invalid
expected values TypeError with file untouched. Residual pre-declared:
without `lock`, check-then-rename still has a race window (CAS is
exact only under the opt-in lock, same-host); checksum is corruption
detection, not authenticity. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized CAS invariant 100/100
(null-on-absent lands, null-on-present and stale-expected conflict
byte-identical, correct-expected lands, baseline advances, no lock
left); controls exact (external advance -> CONFLICT keeping external
epoch, fresh-checksum CAS lands, corrupt -> CORRUPT no overwrite,
invalid expected TypeError untouched). Integrated `checksum()` +
`saveIfChecksum` on the store over shared envelope IO; defaults
unchanged. Residual: exact only under opt-in lock (race window
without it), checksum is not authenticity. Opt-in; no
network/policy claim.

## Cycle: wait-for-change follower sync (thresholds fixed BEFORE running)

Residual from CAS/checksum: a follower process that wants to resync
when the leader advances state must hand-roll polling, and naive
mtime polling both misses same-mtime rewrites and treats a torn/
corrupt file as "changed". Candidate opt-in, defaults unchanged:
exported `waitForReleaseAuditStateFileChange(path, { sinceChecksum,
timeoutMs, intervalMs, maxBytes })` (sync; timeoutMs 0..600000,
intervalMs 1..5000, validated) polls the verified envelope checksum
until it differs from `sinceChecksum` (64-hex or null=absent;
deletion counts as change) and returns frozen `{ changed: true,
checksum, state }`, or on timeout `{ changed: false, checksum:
sinceChecksum, state: null }`. Corrupt/oversize during the wait
throws fail-closed, never reported as a change. Pass iff:
(i) randomized wait invariant 100/100 (seeded present/absent and
seeded since matching/mismatching: mismatch returns changed
immediately with exact checksum/state, match times out unchanged
with state null, absent-vs-null times out, absent-vs-hex returns
changed with checksum/state null); (ii) controls exact
distinguishing: child process advances the file ~300ms into a wait
-> changed with the new epoch; corrupt file -> CORRUPT throw, not a
change verdict; invalid options TypeError. Residual pre-declared:
sync polling blocks the caller thread (same as lock acquisition);
detection latency is up to intervalMs; a change-and-change-back
inside one interval is missed (checksum equality is the semantics,
not a journal); same-host filesystem only. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: randomized wait invariant 100/100
(match/absent-null timeout unchanged, mismatch/absent-vs-hex
changed immediately with exact checksum/state, frozen result);
controls exact (child advance ~300ms into wait -> changed epoch 2,
corrupt -> CORRUPT not a change, invalid options TypeError).
Integrated opt-in `waitForReleaseAuditStateFileChange` on verified
checksum polling; defaults unchanged. Residual: sync block, latency
up to intervalMs, change-and-back inside an interval missed,
same-host only. Opt-in; no network/policy claim.

## Cycle: coordinated multi-file state commit (thresholds fixed BEFORE running)

Residual from single-file save/CAS: advancing guard + attester +
anchor together is three independent saves, so a conflict/corrupt/
locked failure on file 2 leaves file 1 already advanced -- a torn
cross-file state no single-file mechanism can prevent. Candidate
opt-in, defaults unchanged: exported
`commitReleaseAuditStateFiles(entries, { lock, maxBytes })` with
1..8 entries `{ path, state, expectedChecksum? }` (distinct resolved
paths; expected as in CAS, omitted = blind). With `lock`, all file
locks are acquired in sorted-path order (deadlock-free ordering)
before any check; preflight verifies every state shape/size, every
existing envelope (corrupt throws) and every expected checksum
(mismatch -> CONFLICT) BEFORE any rename, so any preflight failure
leaves every file byte-identical; then all tmp files are written +
fsynced, then renamed in sorted order with dir fsync. Returns
frozen `[{ path, checksum }]` in entry order. Pass iff:
(i) randomized commit invariant 100/100 (seeded 2..4 files, seeded
success vs seeded wrong-expected at a seeded index: success lands
every epoch with exact checksums and no lock/tmp left; abort leaves
every file byte-identical); (ii) controls exact distinguishing:
held lock on one file -> LOCKED with none changed; corrupt one file
-> CORRUPT with none changed; duplicate path / 0 or 9 entries /
invalid expected -> TypeError untouched. Residual pre-declared:
NOT crash-atomic across files -- a crash between renames leaves a
prefix advanced (preflight removes failure-before-rename, not
crash-during-rename; no journal/rollback claim); without `lock`,
concurrent writers can interleave between preflight and rename;
same-host only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized multi-file commit invariant
100/100 (2..4 files shuffled entry order: success lands every epoch
with exact checksums, wrong-expected abort leaves every file
byte-identical, no lock/tmp left either way); controls exact (held
lock -> LOCKED none changed, corrupt -> CORRUPT none changed,
duplicate/0/9 entries/invalid expected TypeError untouched).
Integrated opt-in `commitReleaseAuditStateFiles` (sorted lock order,
preflight before any rename, all tmps fsynced before renames);
defaults unchanged. Residual: crash between renames leaves a prefix
advanced (no cross-file crash atomicity/journal claim), without
`lock` writers can interleave, same-host only. Opt-in; no
network/policy claim.

## Cycle: journaled multi-file commit + roll-forward recovery (thresholds fixed BEFORE running)

Residual from coordinated multi-file commit: a crash between renames
leaves a prefix advanced with no record of the intended remainder.
Candidate opt-in, defaults unchanged: exported
`prepareReleaseAuditStateJournal(entries, { journalPath, lock,
maxBytes })` (1..8 entries as in the multi-file commit, distinct
paths, journal path distinct from every entry) preflights expected
checksums/corruption, then atomically writes+fsyncs a mode-0600
journal holding every target state, its new checksum and its
expected checksum, changing no state file; an existing journal is
refused (`ZION_WITNESS_STATE_JOURNAL_PENDING`), never overwritten.
`recoverReleaseAuditStateJournal(journalPath, { lock, maxBytes })`
validates the journal checksum/shape (corrupt -> CORRUPT, journal
kept, nothing changed), preflights every file (already at target =
skip; at expected, or blind entry = apply; anything else ->
CONFLICT, journal kept, nothing changed), then roll-forwards the
remainder with the same atomic write and deletes the journal
(dir-fsync). Absent journal is `{ recovered: false }`.
`commitReleaseAuditStateFilesJournaled(entries, opts)` =
prepare+recover. With `lock`, journal lock is taken before the
sorted state locks in both paths (one lock order, no deadlock).
Pass iff: (i) randomized crash-prefix invariant 100/100 (seeded
2..4 files, seeded prefix 0..n already renamed before the simulated
crash: recovery lands every target epoch, applied = n-prefix,
alreadyApplied = prefix, journal gone, no tmp/lock left);
(ii) controls exact distinguishing: journaled commit lands all and
leaves no journal; prepare changes no state file; second prepare
over a pending journal -> JOURNAL_PENDING untouched; divergent
external advance after prepare -> recover CONFLICT, journal kept,
every file byte-identical; corrupt journal -> CORRUPT kept;
absent journal -> recovered:false; duplicate/journal-as-entry/
invalid expected -> TypeError. Residual pre-declared: roll-forward
only (no rollback; deleting the journal by hand abandons the
transaction); blind entries (no expectedChecksum) overwrite an
external change on recovery, so expected checksums are the safe
mode; journal checksum detects corruption, not forgery by a writer
with directory access (same trust as the state files); same-host
filesystem only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized journal crash-prefix
invariant 100/100 (2..4 files, prefix 0..n: recovery lands every
target, applied/alreadyApplied exact, journal/tmp/lock gone);
controls exact (journaled commit applied=2 no journal left, prepare
changes nothing, pending journal refused, divergent advance ->
CONFLICT journal kept byte-identical, corrupt journal -> CORRUPT
kept, absent -> recovered:false, invalid TypeError). Integrated
opt-in prepare/recover/journaled-commit over shared envelope IO;
defaults unchanged. Residual: roll-forward only, blind entries
overwrite on recovery (expected checksums are the safe mode),
journal checksum is corruption detection not authenticity,
same-host only. Opt-in; no network/policy claim.

## Cycle: follower wait-for-manifest (thresholds fixed BEFORE running)

Residual from wait-for-change + multi-file/journaled commit: a
follower watching one file wakes on a torn prefix (guard advanced,
attester/anchor not yet, or journal recovery still pending) and can
resync against a cross-file state that never existed as a commit.
Candidate opt-in, defaults unchanged: exported
`waitForReleaseAuditStateFiles(manifest, { timeoutMs, intervalMs,
maxBytes })` where manifest is 1..8 `{ path, checksum }` entries
(distinct paths, checksum 64-hex or null=must-be-absent, e.g. the
entries returned by a journaled commit) polls every file's VERIFIED
envelope checksum until all match, then returns frozen
`{ ready: true, states: [{ path, checksum, state }] }` in manifest
order; on timeout frozen `{ ready: false, pending: [paths] }`
naming exactly the mismatched files. Corrupt/oversize on any file
throws fail-closed, never counts as pending-or-ready. Pass iff:
(i) randomized manifest invariant 100/100 (seeded 2..4 files, seeded
subset already at target: full subset -> ready with exact
epochs/checksums; partial -> timeout with pending exactly the
non-target paths); (ii) controls exact distinguishing: child
process advances 3 files sequentially ~250ms apart -> wait returns
ready only with all 3 at the new epoch (never a prefix); corrupt
file -> CORRUPT throw; duplicate path / 0 or 9 entries / invalid
checksum -> TypeError. Residual pre-declared: sync polling blocks
the caller, latency up to intervalMs; matching checksums prove the
files hold those states at poll time, not that a later commit has
not already superseded them (follower re-checks on resync);
same-host filesystem only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized wait-for-manifest invariant
100/100 (43 ready with exact epochs/checksums, 57 timeout with
pending exactly the non-target paths); controls exact (child
advancing 3 files ~250ms apart -> ready only complete at epochs
10/11/12 after >=600ms, never a prefix; corrupt -> CORRUPT;
duplicate/0/9/invalid TypeError). Integrated opt-in
`waitForReleaseAuditStateFiles`; defaults unchanged. Residual:
sync block, latency up to intervalMs, checksum match is poll-time
truth (later commit may supersede), same-host only. Opt-in; no
network/policy claim.

## Cycle: journal recovery on guard/attester open (thresholds fixed BEFORE running)

Residual from the journal cycle: recovery is a separate call an
operator must remember after a crash; opening the guard/attester
first loads the torn prefix as if it were the committed state.
Candidate opt-in, defaults unchanged: `openReleaseAuditFreshness
GuardFile` and `openReleaseAuditAttesterFile` accept
`journalPath = null`; when set, journal recovery (same lock/
maxBytes) runs BEFORE the state/anchor files are loaded, and the
returned object exposes frozen `journalRecovery` (the recovery
result, or null when not configured). Recovery failure (CONFLICT
divergent, CORRUPT journal/state) throws from open, journal kept,
so a torn/divergent state is never silently loaded. Without
`journalPath`, open behaves exactly as before (pending journal
ignored). Pass iff: (i) randomized crash-reopen invariant 100/100
(seeded 2..3 files incl. the guard file, seeded crash prefix:
open with journalPath -> guard snapshot at the target epoch, every
file at target, journal gone, journalRecovery applied/already
Applied exact); (ii) controls exact distinguishing: pending
journal + open WITHOUT journalPath -> old epoch (default intact),
then open WITH journalPath -> target epoch, journal gone;
divergent external advance -> open throws CONFLICT, journal kept,
files byte-identical; corrupt journal -> open throws CORRUPT;
attester open with absent journal -> journalRecovery
recovered:false and normal snapshot; invalid journalPath type ->
TypeError. Residual pre-declared: recovery at open roll-forwards
(commits) the pending transaction -- configuring journalPath is
the operator's declaration that this journal is theirs to finish;
a journal belonging to a still-live committer is serialized only
when `lock` is configured (same lock on both sides), otherwise
open-recovery can race it; same-host only. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: randomized journal crash-reopen
invariant 100/100 (guard + 1..2 files, prefix 0..n: open with
journalPath loads target epoch, all files at target, journal gone,
applied/alreadyApplied exact); controls exact (open without
journalPath loads old epoch with journal pending -- default intact;
with journalPath recovers to target; divergent -> CONFLICT and
corrupt journal -> CORRUPT from open, journal kept byte-identical;
attester absent journal -> recovered:false; invalid journalPath
TypeError). Integrated opt-in recovery-on-open for guard+attester;
defaults unchanged. Residual: configuring journalPath declares
the journal is the operator's to finish (roll-forward commits it);
serialization vs a live committer needs `lock` on both sides;
same-host only. Opt-in; no network/policy claim.

## Cycle: journal recovery on guard/attester resync (thresholds fixed BEFORE running)

Residual from recovery-on-open: a wrapper opened BEFORE a journaled
commit crashes mid-rename can `resync()` onto the torn prefix and
import it as committed state; recovery-on-open only helps a fresh
open. Candidate opt-in, defaults unchanged: when `journalPath` was
configured at open, `resync()` on guard and attester first runs the
same journal recovery (same lock/maxBytes), updates the exposed
`journalRecovery` to that result, and only then loads/imports.
Recovery failure (CONFLICT divergent, CORRUPT journal/state) throws
from resync, journal kept, in-memory snapshot unchanged, and the
wrapper is poisoned (persist refuses) until a resync succeeds.
Without `journalPath`, resync behaves exactly as before (pending
journal ignored, torn prefix loaded). Pass iff: (i) randomized
crash-resync invariant 100/100 (guard opened before prepare, seeded
2..3 files incl. guard, seeded crash prefix: resync -> snapshot at
target epoch, every file at target, journal gone, journalRecovery
applied/alreadyApplied exact); (ii) controls exact distinguishing:
plain wrapper resync with journal pending (guard not in prefix) ->
old epoch, journal kept; configured wrapper resync -> target,
journal gone; divergent advance -> resync throws CONFLICT, journal
kept, snapshot unchanged, persist poisoned; attester resync
recovers a journal over other files, snapshot unchanged. Residual
pre-declared: resync roll-forwards (commits) the pending
transaction, same operator declaration as recovery-on-open;
serialization vs a live committer needs `lock` on both sides;
same-host only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized journal crash-resync
invariant 100/100 (guard opened before prepare, prefix 0..n:
resync loads target epoch, all files at target, journal gone,
applied/alreadyApplied exact); controls exact (plain resync loads
old epoch with journal pending -- default intact; configured
resync recovers to target; divergent -> CONFLICT from resync,
journal kept, snapshot unchanged, persist poisoned; attester
resync recovers journal over other files). Integrated opt-in
recovery-on-resync for guard+attester; defaults unchanged.
Residual: resync roll-forwards the pending transaction
(operator declaration), serialization vs a live committer needs
`lock` on both sides; same-host only. Opt-in; no network/policy
claim.

## Cycle: journal recovery before epoch-anchor refresh (thresholds fixed BEFORE running)

Residual from recovery-on-open/resync: the anchor file is the third
member of the journaled set, but `refreshReleaseAuditEpochAnchor
File` still loads it directly -- refreshing against a crash-torn
prefix compares against the OLD floor and can save a checkpoint
below the pending journal's floor (then recovery conflicts, or the
floor silently regresses if the journal is abandoned). Candidate
opt-in, defaults unchanged: refresh accepts `journalPath = null`;
when set, journal recovery (same lock/maxBytes) runs after signer/
field validation and BEFORE the anchor file is loaded, and the
return gains `journalRecovery` (recovery result, or null when not
configured). Recovery failure (CONFLICT/CORRUPT) throws from
refresh, journal kept, anchor byte-identical. Without
`journalPath`, refresh behaves exactly as before. Pass iff: (i)
randomized crash-refresh invariant 100/100 (seeded anchor + 1..2
files, seeded crash prefix, journal target floor epoch E: refresh
with journalPath to E+delta, delta 0..3, count >= target count ->
anchor at refreshed epoch/count, every file at journal target or
refreshed anchor, journal gone, journalRecovery applied/
alreadyApplied exact, updated exact); (ii) controls exact
distinguishing: pending journal to floor 10 + refresh WITHOUT
journalPath to 5 over old floor 1 -> succeeds (default intact),
journal kept; same setup WITH journalPath -> recovery lands floor
10 first, refresh to 5 throws ANCHOR_DOWNGRADE, anchor at 10,
journal gone; divergent advance -> refresh throws CONFLICT,
journal kept, anchor byte-identical; invalid journalPath type ->
TypeError. Residual pre-declared: refresh roll-forwards the
pending transaction (operator declaration, as recovery-on-open);
serialization vs a live committer needs `lock` on both sides;
same-host only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized journal crash-refresh
invariant 100/100 (anchor + 1..2 files, prefix 0..n, refresh to
floor+0..3: anchor epoch/count exact, others at journal target,
journal gone, applied/alreadyApplied/updated exact); controls
exact (refresh without journalPath over old floor succeeds,
journal kept -- default intact; with journalPath floor 10 lands
first and refresh to 5 throws ANCHOR_DOWNGRADE; divergent ->
CONFLICT, journal kept, anchor byte-identical; invalid
journalPath TypeError). Integrated opt-in recovery-before-refresh;
defaults unchanged. Residual: refresh roll-forwards the pending
transaction (operator declaration), serialization vs a live
committer needs `lock` on both sides; same-host only. Opt-in; no
network/policy claim.

## Cycle: follower wait-for-journal-clear (thresholds fixed BEFORE running)

Residual from wait-for-manifest + journal: a follower can see every
manifest checksum at target while the journal is still pending
(crash after the last rename, before journal delete) -- resyncing
then races the recovery that still owns the transaction, and the
next prepare is blocked JOURNAL_PENDING. Candidate opt-in,
defaults unchanged: exported `waitForReleaseAuditStateJournalClear
(journalPath, { manifest = null, timeoutMs, intervalMs, maxBytes })`
polls the VERIFIED journal (absent = clear; corrupt throws
fail-closed, never "clear") and, when a 1..8-entry manifest like
wait-for-manifest's is given, every file's verified checksum;
ready only when the journal is absent AND all manifest entries
match, returning frozen `{ ready: true, journalPending: false,
states }` (states in manifest order, `[]` without manifest). On
timeout frozen `{ ready: false, journalPending, pending }` naming
exactly the mismatched manifest paths. Journal path inside the
manifest, duplicate paths, invalid checksum/timeout -> TypeError.
Pass iff: (i) randomized invariant 100/100 (seeded 2..4 files,
seeded mode: recovered-before-wait -> ready with exact epochs;
journal pending with all files at target -> timeout journalPending
true, pending exactly []; journal pending with a seeded proper
subset at target -> timeout journalPending true, pending exactly
the non-target paths); (ii) controls exact distinguishing: child
process recovers the journal after ~300ms -> wait returns ready
only after >=250ms with all states at target; no-manifest wait on
absent journal -> ready states []; corrupt journal -> CORRUPT
throw; journal-in-manifest/duplicate/invalid -> TypeError.
Residual pre-declared: sync polling blocks the caller, latency up
to intervalMs; clear+matching is poll-time truth (a later commit
may supersede; follower re-checks on resync); a journal that never
recovers times out, this never recovers or deletes it; same-host
only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized wait-for-journal-clear
invariant 100/100 (modes 37 recovered-ready / 29 pending-all-at-
target timeout pending [] / 34 pending-partial timeout pending
exact); controls exact (all-at-target with journal pending is NOT
ready; child recovery after ~300ms -> ready only after >=250ms at
epochs 10/11; no-manifest absent -> ready states []; corrupt
journal -> CORRUPT; journal-in-manifest/duplicate/invalid
TypeError). Integrated opt-in `waitForReleaseAuditStateJournal
Clear`; defaults unchanged. Residual: sync block, latency up to
intervalMs, clear+matching is poll-time truth, never recovers or
deletes a stuck journal, same-host only. Opt-in; no network/
policy claim.

## Cycle: read-only journal inspection (thresholds fixed BEFORE running)

Residual from journal recovery/wait-clear: an operator facing a
pending journal (or a JOURNAL_PENDING/CONFLICT) has no supported
way to learn WHICH entries already landed, which are still at the
expected pre-state, and which diverged -- recovery is the only
probe, and it mutates (roll-forward) or throws CONFLICT without
naming the divergent entry. Candidate opt-in, defaults unchanged:
exported `inspectReleaseAuditStateJournal(journalPath, { maxBytes })`
reads the VERIFIED journal and every entry's verified envelope and
returns frozen `{ present, journalPath, txid, entries, counts,
recoverable }`; absent journal -> `present:false, txid:null,
entries:[], counts:{applied:0,pending:0,divergent:0},
recoverable:false`. Each entry frozen `{ path, kind, status,
currentChecksum, expectedChecksum, hasExpected, newChecksum }`
(state contents NOT exposed) where status mirrors recovery
preflight exactly: `applied` iff current == newChecksum; else
`pending` iff no expected was recorded or current ==
expectedChecksum (absent file = checksum null counts as a value);
else `divergent` (recovery would throw CONFLICT). `recoverable`
iff present and divergent == 0. Inspection NEVER mutates: no lock
files, no tmp, no mkdir, journal and state files byte-identical
after, even on divergent. Corrupt journal or state file throws
CORRUPT fail-closed (never reported as divergent); invalid
path/maxBytes -> TypeError. Pass iff: (i) randomized invariant
100/100 (seeded 2..4 entries, seeded per-entry status: statuses,
counts, currentChecksums, recoverable exact; journal+files
byte-identical across inspection; prediction exact -- recoverable
=> recovery then succeeds with applied == pending-count and
alreadyApplied == applied-count, divergent > 0 => recovery throws
CONFLICT and journal is kept); (ii) controls exact distinguishing:
absent journal shape above; no-expected entry advanced elsewhere
-> pending not divergent; absent file with expected null ->
pending, with expected checksum -> divergent; corrupt journal and
corrupt state -> CORRUPT with bytes unchanged; invalid args ->
TypeError. Residual pre-declared: snapshot is NOT atomic (a live
committer/recovery can change entries between reads; re-inspect or
use `lock` on the mutating side -- inspection itself takes no lock
so it can run while a writer holds one); checksums/kind only, no
authenticity claim beyond the journal checksum; same-host only.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized journal-inspection
invariant 100/100 (entries seen applied 95 / pending 104 /
divergent 106; statuses/counts/checksums exact, journal+files
byte-identical, no lock/tmp created, recoverable/divergent
prediction of recovery outcome exact 100/100); controls exact
(absent shape; no-expected-elsewhere pending; absent-file
expected-null pending vs expected-checksum divergent; corrupt
journal/state CORRUPT bytes unchanged; invalid TypeError).
Integrated opt-in `inspectReleaseAuditStateJournal`; defaults
unchanged. Residual: non-atomic snapshot vs live committer,
checksums/kind only, same-host only. Opt-in; no network/policy
claim.

## Cycle: txid-guarded journal recovery (thresholds fixed BEFORE running)

Residual from inspection: inspect -> decide -> recover is racy in
one specific way -- between inspection and recovery the inspected
transaction can finish and a DIFFERENT transaction be prepared at
the same journal path; an unguarded recover then roll-forwards a
transaction the operator never inspected. Candidate opt-in,
defaults unchanged: `recoverReleaseAuditStateJournal(journalPath,
{ expectedTxid = null, lock, maxBytes })`; when set it must be
32-hex (else TypeError). Present journal with txid != expectedTxid
throws `ZION_WITNESS_STATE_JOURNAL_TXID_MISMATCH` (carrying
`expectedTxid`/`actualTxid`), mutating nothing: journal and every
state file byte-identical, journal kept. The check runs on the
pre-lock read AND again on the re-read under the journal+state
locks, so a swap between the two reads is also refused (without
`lock`, the pre-lock check still applies; the residual race is the
documented no-lock one). Absent journal + expectedTxid keeps the
existing idempotent `{ recovered:false, txid:null, ... }` (the
inspected tx already finished is not an error). Without
expectedTxid, recovery behaves exactly as before. Pass iff: (i)
randomized invariant 100/100 (seeded 2..4 files, seeded crash
prefix, seeded mode: correct txid -> recovers with exact
applied/alreadyApplied; wrong txid -> MISMATCH with exact
expected/actual, bytes identical, then correct txid recovers
exact; swapped journal -- inspected tx recovered by another path
and a new tx prepared at same path -- recover with the OLD txid
-> MISMATCH, new journal kept, files at new pre-state); (ii)
controls exact distinguishing: absent+expectedTxid idempotent
false; invalid expectedTxid (non-hex/short/non-string) TypeError
before any mutation; corrupt journal + expectedTxid -> CORRUPT
(not mismatch); unguarded recover of the swapped journal succeeds
(default intact). Residual pre-declared: txid is an identifier,
not a capability/authenticity proof (directory writer can forge
it, same trust as journal checksum); swap-race fully closed only
with `lock` on both sides; same-host only. Verdict only after
measurement.
Verdict: **PASS** pre-fixed: randomized txid-guarded recovery
invariant 100/100 (modes 33 correct-txid exact / 38 wrong-txid
MISMATCH bytes-identical then correct recovers / 29 swapped-
journal old-txid refused, new tx untouched); controls exact
(absent+expectedTxid idempotent false; invalid txid TypeError
pre-mutation; corrupt CORRUPT not mismatch). Also integrated:
`commitReleaseAuditStateFilesJournaled` now guards its internal
recovery with the just-prepared txid. Defaults unchanged.
Residual: txid is identifier not capability; swap-race fully
closed only with `lock` both sides; same-host only. Opt-in; no
network/policy claim.

## Cycle: wait-for-journal-clear stop-on-divergent (thresholds fixed BEFORE running)

Residual from wait-clear + inspection: a follower waiting on a
DIVERGENT journal waits the full timeout for a clear that can
never happen without operator intervention (recovery would throw
CONFLICT), and the timeout result cannot distinguish "still
recovering" from "stuck divergent". Candidate opt-in, defaults
unchanged: `waitForReleaseAuditStateJournalClear(journalPath,
{ manifest, timeoutMs, intervalMs, maxBytes,
stopOnDivergent = false })`. Every return gains frozen
`inspection` (the C16 classification of the journal at the final
poll; absent shape when clear) and `stoppedOnDivergent` boolean --
additive fields only. With `stopOnDivergent:true`, each poll
classifies the pending journal and returns promptly (not at
timeout) with `ready:false, journalPending:true,
stoppedOnDivergent:true`, exact manifest `pending`, and the
inspection naming divergent entries, as soon as divergent > 0.
Pending/applied-only journals never early-stop. Without the flag,
timing and ready semantics are exactly as before; the timeout
return still carries the final inspection. Corrupt journal throws
as before; with the flag (or at timeout inspection) a corrupt
journal-entry state file also throws CORRUPT fail-closed.
Non-boolean stopOnDivergent -> TypeError. Pass iff: (i)
randomized invariant 100/100 (seeded 2..4 files, seeded mode:
divergent+stop -> elapsed < timeout/2, stopped true, divergent/
pending exact; divergent without stop -> elapsed >= timeout-20ms,
stopped false, inspection divergent exact; pending-only+stop ->
full timeout, stopped false, inspection recoverable with exact
applied/pending; recovered+stop -> ready, inspection absent);
(ii) controls exact distinguishing: child recovers a pending-only
journal after ~300ms with stopOnDivergent -> ready only after
>=250ms (no early stop on pending); corrupt entry state + stop
-> CORRUPT; invalid flag -> TypeError. Residual pre-declared:
classification per poll costs one verified read per journal entry
(opt-in only); inspection is poll-time truth, a divergent entry
could in principle be repaired by an operator mid-wait and the
early return would need a re-wait; sync polling, same-host only.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized stop-on-divergent
invariant 100/100 (modes 29 divergent+stop early <timeout/2 /
30 divergent-no-stop full timeout / 13 pending-only+stop full
timeout recoverable / 28 recovered ready inspection-absent;
divergent/pending/applied counts exact); controls exact (child
pending recovery ~300ms with stop -> ready >=250ms, no early
stop; corrupt entry state + stop CORRUPT; invalid flag
TypeError). Integrated opt-in `stopOnDivergent` + additive
`inspection`/`stoppedOnDivergent` on every wait-clear return;
default timing/semantics unchanged. Residual: per-poll
classification cost opt-in only, poll-time truth (operator repair
mid-wait needs re-wait), sync polling, same-host only. Opt-in;
no network/policy claim.

## Cycle: journal error diagnostics (thresholds fixed BEFORE running)

Residual from inspection/txid-guard: the two errors an operator
actually hits first are opaque -- prepare over a pending journal
throws JOURNAL_PENDING without naming the pending txid or whether
it is recoverable, and recovery over a divergent journal throws
CONFLICT without naming WHICH entries diverged (preflight stops at
the first), forcing a separate inspect round-trip and, for
CONFLICT, giving no proof the divergent set is complete.
Candidate opt-in, defaults/codes unchanged, additive error fields
only: (a) JOURNAL_PENDING from prepare gains `journalTxid` and
frozen `inspection` (the read-only classification of the EXISTING
journal) when that journal parses; a corrupt existing journal
still throws JOURNAL_PENDING (never overwritten) with
`journalTxid:null, inspection:null`; if classification itself hits
a corrupt entry state, txid is still named and inspection is null.
(b) CONFLICT from journal recovery preflight now scans ALL entries
before throwing and gains `journalTxid`, frozen `divergentPaths`
(every divergent entry, sorted-path order) and frozen `counts`
{applied,pending,divergent}; journal and every state file stay
byte-identical, journal kept. Non-journal CONFLICT (store save,
multi-file commit, prepare preflight) gains no fields. Pass iff:
(i) randomized invariant 100/100 (seeded 2..4 files, seeded mode:
divergent recovery -> CONFLICT with exact txid/divergentPaths/
counts, bytes identical, journal kept; prepare over pending ->
JOURNAL_PENDING with exact txid/inspection counts+statuses, bytes
identical, second tx never written; recoverable journal ->
recovery succeeds exact applied/alreadyApplied, no error);
(ii) controls exact distinguishing: corrupt existing journal ->
JOURNAL_PENDING txid/inspection null, bytes identical; corrupt
entry state under pending journal -> JOURNAL_PENDING txid named,
inspection null; plain store-save CONFLICT has no journal fields.
Residual pre-declared: diagnostics are a snapshot under the
prepare/recovery locks only for the paths those locks cover (a
pending journal naming other paths is classified unlocked);
checksums/kind only, no authenticity claim; same-host only.
Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized journal-error-diagnostics
invariant 100/100 (modes 23 divergent-recovery CONFLICT exact
txid/divergentPaths/counts bytes-identical / 37 prepare-over-
pending JOURNAL_PENDING exact txid/inspection / 40 recoverable
exact recovery); controls exact (corrupt journal pending null
diagnostics untouched; corrupt entry state txid named inspection
null; plain store CONFLICT bare). Integrated additive error
fields only; codes/defaults unchanged. Residual: diagnostics
snapshot unlocked for paths outside the caller's locks, checksums/
kind only, same-host only. Opt-in; no network/policy claim.

## Cycle: wait-for-journal-clear expected-txid (thresholds fixed BEFORE running)

Residual from wait-clear + txid-guard: a follower that inspected
tx A and waits for its clear cannot tell "A still pending" from
"A finished and a DIFFERENT tx B is now pending at the same path"
-- unguarded, it waits out B (or times out) and its inspection
silently describes B; resyncing on a later clear may import B's
state while believing it waited only for A. Candidate opt-in,
defaults unchanged: `waitForReleaseAuditStateJournalClear
(journalPath, { manifest, timeoutMs, intervalMs, maxBytes,
stopOnDivergent, expectedTxid = null })`; expectedTxid must be
32-hex else TypeError before polling. Every return gains additive
`stoppedOnTxidChange` boolean. When a poll sees a pending journal
whose txid != expectedTxid, return promptly (not at timeout) with
`ready:false, journalPending:true, stoppedOnTxidChange:true`,
exact manifest `pending`, and the inspection of the NEW journal;
this takes precedence over stopOnDivergent (the follower's tx is
gone either way). Matching txid, absent journal, ready and timeout
semantics are exactly as before (absent + manifest mismatch keeps
waiting: A may not have landed yet). Without expectedTxid, timing
and semantics are exactly as before, stoppedOnTxidChange always
false. Corrupt journal throws CORRUPT as before. Pass iff:
(i) randomized invariant 100/100 (seeded 2..4 files, seeded mode:
swapped journal + expectedTxid=old -> elapsed < timeout/2,
stoppedOnTxidChange true, inspection txid = new tx, pending exact;
swapped without expectedTxid -> full timeout, stopped false,
inspection txid = new tx; matching pending + expectedTxid -> full
timeout, stopped false, inspection txid = expected; recovered +
expectedTxid -> ready exact states, stopped false);
(ii) controls exact distinguishing: child recovers the matching
journal after ~300ms -> ready only after >=250ms, no txid stop;
invalid expectedTxid (non-hex/short/non-string) -> TypeError;
corrupt journal + expectedTxid -> CORRUPT. Residual pre-declared:
txid is an identifier, not a capability; a swap-and-swap-back
between polls is invisible (poll-time truth); sync polling,
same-host only. Verdict only after measurement.
Verdict: **PASS** pre-fixed: randomized wait-clear expected-txid
invariant 100/100 (modes 25 swapped+guard early stop inspection=
new tx / 29 swapped unguarded full timeout / 22 matching pending
full timeout / 24 recovered ready exact); controls exact (child
matching recovery ~300ms ready >=250ms no stop; invalid txid
TypeError; corrupt CORRUPT). Integrated opt-in `expectedTxid` +
additive `stoppedOnTxidChange`; defaults unchanged. Residual:
txid identifier not capability, swap-and-back between polls
invisible, sync polling, same-host only. Opt-in; no
network/policy claim.
