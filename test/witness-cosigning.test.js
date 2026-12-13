import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  WitnessCosigner, checkpointBytes, consistencyProof, leafHash, merkleRoot,
  verifyConsistency,
  verifyCosigningQuorum,
} from '../src/witness-cosigning.js';

const leaves = Array.from({ length: 8 }, (_, i) => leafHash(`leaf-${i}`));
const cp = (n) => ({ size: n, root: merkleRoot(leaves.slice(0, n)) });
const witness = () => new WitnessCosigner(generateKeyPairSync('ed25519'));

test('cosigns consistent extensions and refuses rollback and fork', () => {
  const w = witness();
  w.cosign(cp(3), []);
  const sig = w.cosign(cp(8), consistencyProof(3, leaves.slice(0, 8)));
  assert.ok(sig.length > 0);
  assert.throws(() => w.cosign(cp(5), consistencyProof(5, leaves.slice(0, 5))), /rollback/);
  const forkLeaves = [...leaves.slice(0, 7), leafHash('evil')];
  assert.throws(
    () => w.cosign({ size: 8, root: merkleRoot(forkLeaves) }, []),
    /fork/);
});

test('restored last checkpoint still refuses rollback', () => {
  const keys = generateKeyPairSync('ed25519');
  const w = new WitnessCosigner({ ...keys, last: cp(8) });
  assert.throws(() => w.cosign(cp(3), []), /rollback/);
});

test('quorum needs k distinct witnesses', () => {
  const ws = [witness(), witness(), witness()];
  const sigs = ws.map((w) => w.cosign(cp(8), []));
  const pubs = ws.map((w) => w.publicKey);
  assert.equal(verifyCosigningQuorum(cp(8), sigs, pubs, 2), true);
  // Same key repeated must not fill the quorum.
  assert.equal(
    verifyCosigningQuorum(cp(8), [sigs[0], sigs[0]], [pubs[0], pubs[0]], 2), false);
  assert.equal(verifyCosigningQuorum(cp(8), [sigs[0], null, null], pubs, 2), false);
});

test('malformed checkpoints and proofs fail closed', () => {
  const w = witness();
  assert.throws(() => w.cosign({ size: -1, root: cp(1).root }, []), /size/);
  assert.throws(() => w.cosign({ size: 1, root: Buffer.alloc(16) }, []), /root/);
  assert.throws(() => w.cosign(cp(1), [Buffer.alloc(16)]), /proof/);
  assert.throws(() => w.cosign(cp(1), Array(65).fill(cp(1).root)), /proof/);
});

import { mkdtempSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WitnessGate, loadWitnessCheckpoint, saveWitnessCheckpoint, writeAllSync } from '../src/witness-cosigning.js';

test('checkpoint persistence is monotonic and fail-closed', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'zion-witness-')), 'cp.json');
  assert.equal(loadWitnessCheckpoint(path), null);
  saveWitnessCheckpoint(path, cp(3));
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.deepEqual(loadWitnessCheckpoint(path), cp(3));
  assert.throws(() => saveWitnessCheckpoint(path, cp(2)), /rollback/);
  assert.throws(
    () => saveWitnessCheckpoint(path, { size: 3, root: leafHash('other') }),
    /equivocation/);
  saveWitnessCheckpoint(path, cp(8));
  assert.deepEqual(loadWitnessCheckpoint(path), cp(8));
  writeFileSync(path, 'junk');
  assert.throws(() => loadWitnessCheckpoint(path), /corrupt/);
});

test('gate persists before replying and survives restart', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'zion-gate-')), 'cp.json');
  const keys = generateKeyPairSync('ed25519');
  const gate = new WitnessGate({ ...keys, checkpointPath: path });
  gate.cosign(cp(3), []);
  assert.deepEqual(loadWitnessCheckpoint(path), cp(3));
  const restarted = new WitnessGate({ ...keys, checkpointPath: path });
  assert.throws(() => restarted.cosign(cp(2), []), /rollback/);
  restarted.cosign(cp(8), consistencyProof(3, leaves.slice(0, 8)));
  assert.deepEqual(loadWitnessCheckpoint(path), cp(8));
});

test('checkpoint tmp symlink is refused, target untouched', () => {
  const dir = mkdtempSync(join(tmpdir(), 'zion-witness-link-'));
  const path = join(dir, 'cp.json');
  const victim = join(dir, 'victim');
  writeFileSync(victim, 'keep');
  symlinkSync(victim, `${path}.tmp-${process.pid}`);
  assert.throws(() => saveWitnessCheckpoint(path, cp(3)));
  assert.equal(loadWitnessCheckpoint(path), null);
});

test('checkpoint load refuses symlink and oversized file', () => {
  const dir = mkdtempSync(join(tmpdir(), 'zion-witness-load-'));
  const real = join(dir, 'real.json');
  saveWitnessCheckpoint(real, cp(3));
  const link = join(dir, 'link.json');
  symlinkSync(real, link);
  assert.throws(() => loadWitnessCheckpoint(link));
  const big = join(dir, 'big.json');
  writeFileSync(big, 'x'.repeat(8192));
  assert.throws(() => loadWitnessCheckpoint(big), /ceiling/);
  assert.deepEqual(loadWitnessCheckpoint(real), cp(3));
});

test('checkpoint write loops over partial writes, refuses zero progress', () => {
  const chunks = [];
  writeAllSync(0, Buffer.from('abcdef'), (fd, buf, off, len) => {
    const n = Math.min(2, len);
    chunks.push(buf.subarray(off, off + n).toString());
    return n;
  });
  assert.equal(chunks.join(''), 'abcdef');
  assert.throws(
    () => writeAllSync(0, Buffer.from('x'), () => 0), /no progress/);
});

test('checkpoint write refuses overshoot progress claims', () => {
  assert.throws(
    () => writeAllSync(0, Buffer.from('ab'), () => 99), /no progress/);
  assert.throws(
    () => writeAllSync(0, Buffer.from('ab'), () => 1.5), /no progress/);
});

test('empty consistency proof refuses instead of crashing', () => {
  assert.equal(verifyConsistency(3, cp(3).root, 5, cp(5).root, []), false);
  assert.equal(verifyConsistency(6, cp(6).root, 8, cp(8).root, []), false);
});

test('consistencyProof validates leaves instead of crashing', () => {
  assert.throws(() => consistencyProof(1, null), /invalid leaves/);
  assert.throws(() => consistencyProof(1, [Buffer.alloc(31)]), /invalid leaves/);
  assert.throws(() => consistencyProof(1, 'nope'), /invalid leaves/);
});

test('quorum validates public keys instead of crashing', () => {
  const w = witness();
  const sig = w.cosign(cp(8), []);
  assert.throws(
    () => verifyCosigningQuorum(cp(8), [sig], [null], 1), /invalid quorum/);
  assert.throws(
    () => verifyCosigningQuorum(cp(8), [sig], ['nope'], 1), /invalid quorum/);
  // Wrong key type: verify() would throw; it must simply not count.
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.equal(verifyCosigningQuorum(cp(8), [sig], [ec.publicKey], 1), false);
});

test('failed signing does not advance witness state', () => {
  // A public key as private key is now refused at construction
  // (keypair check), so no witness state can advance on it.
  const { publicKey } = generateKeyPairSync('ed25519');
  assert.throws(
    () => new WitnessCosigner({ privateKey: publicKey, publicKey }),
    /keypair mismatch/);
});

test('quorum key whose export throws does not crash', () => {
  const bad = { type: 'public', export() { throw new Error('boom'); } };
  assert.equal(verifyCosigningQuorum(cp(8), [Buffer.alloc(64)], [bad], 1), false);
});

test('invalid first entry does not shadow a valid cosignature', () => {
  const w = witness();
  const sig = w.cosign(cp(8), []);
  assert.equal(
    verifyCosigningQuorum(cp(8), [Buffer.alloc(64), sig],
      [w.publicKey, w.publicKey], 1), true);
  // ...but the same valid key still counts only once.
  assert.equal(
    verifyCosigningQuorum(cp(8), [Buffer.alloc(64), sig, sig],
      [w.publicKey, w.publicKey, w.publicKey], 2), false);
});

test('patched export cannot let one witness fill the quorum', () => {
  // ECDSA signatures differ per signing; with an own-property
  // export() returning fresh bytes, the same key counted twice.
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const s1 = sign('sha256', checkpointBytes(cp(8)), ec.privateKey);
  const s2 = sign('sha256', checkpointBytes(cp(8)), ec.privateKey);
  let n = 0;
  ec.publicKey.export = () => Buffer.from([n++]);
  assert.equal(
    verifyCosigningQuorum(cp(8), [s1, s2], [ec.publicKey, ec.publicKey], 2),
    false);
  assert.equal(
    verifyCosigningQuorum(cp(8), [s1], [ec.publicKey], 1), true);
});

test('quorum key with throwing getter is invalid input, not a crash', () => {
  const w = witness();
  const sig = w.cosign(cp(8), []);
  const evilType = {};
  Object.defineProperty(evilType, 'type', {
    get() { throw new Error('boom'); },
  });
  assert.throws(
    () => verifyCosigningQuorum(cp(8), [sig], [evilType], 1),
    /invalid quorum/);
  const evilExport = { type: 'public' };
  Object.defineProperty(evilExport, 'export', {
    get() { throw new Error('boom'); },
  });
  assert.throws(
    () => verifyCosigningQuorum(cp(8), [sig], [evilExport], 1),
    /invalid quorum/);
  assert.equal(verifyCosigningQuorum(cp(8), [sig], [w.publicKey], 1), true);
});

test('quorum matches cosignatures within a larger verifier key set', () => {
  // Witness rotation: verifier holds old+new keys, envelope carries
  // only the cosignatures it collected; positional equality made
  // such envelopes unverifiable.
  const a = witness(), b = witness(), extra = witness();
  const sigs = [a.cosign(cp(8), []), b.cosign(cp(8), [])];
  const keys = [extra.publicKey, b.publicKey, a.publicKey];
  assert.equal(verifyCosigningQuorum(cp(8), sigs, keys, 2), true);
  assert.equal(verifyCosigningQuorum(cp(8), sigs, keys, 3), false);
  // The same cosignature twice still counts once, extra keys or not.
  assert.equal(
    verifyCosigningQuorum(cp(8), [sigs[0], sigs[0]], keys, 2), false);
});

test('witness cosigner refuses extra presented option fields', () => {
  const keys = generateKeyPairSync('ed25519');
  const hidden = { ...keys }; Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...keys, bogus: 1 }, hidden, { ...keys, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new WitnessCosigner(options), /Unknown witness cosigner option/);
  }
});

test('witness gate refuses extra presented option fields', () => {
  const keys = generateKeyPairSync('ed25519');
  const base = { ...keys, checkpointPath: '/tmp/zion-witness-gate-test-cp.json' };
  const hidden = { ...base }; Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new WitnessGate(options), /Unknown witness gate option/);
  }
});

test('adversarial equivocation: partial opt-in detects fork at first presentation', () => {
  // Pre-registered failure criterion: FAIL if any honest witness cosigns
  // the fork, if detection takes >1 presentation to a witness that saw
  // the honest checkpoint, or if fork signatures reach quorum k=2.
  // Logical steps (presentations), not wall-clock, keep this deterministic.
  const honest = cp(8);
  const forkLeaves = [...leaves.slice(0, 7), leafHash('evil')];
  const fork = { size: 8, root: merkleRoot(forkLeaves) };
  const witnesses = [witness(), witness(), witness()]; // opt-in subset
  const honestSigs = witnesses.map((w) => w.cosign(honest, []));
  assert.equal(verifyCosigningQuorum(honest, honestSigs, witnesses.map((w) => w.publicKey), 2), true);
  let presentationsToDetect = 0;
  const forkSigs = witnesses.map((w) => {
    presentationsToDetect += 1;
    try { return w.cosign(fork, []); } catch { return null; }
  });
  assert.deepEqual(forkSigs, [null, null, null]);
  assert.equal(presentationsToDetect, 3); // 1 per witness, first presentation each
  assert.equal(verifyCosigningQuorum(fork, forkSigs, witnesses.map((w) => w.publicKey), 2), false);
});

test('adversarial: one malicious witness cannot reach quorum k=2', () => {
  // Pre-registered FAIL if a single equivocating witness (signing the fork
  // directly with its own key, bypassing cosign refusal) plus honest
  // refusals verifies at k=2, or if honest witnesses cosign the fork.
  const honest = cp(8);
  const fork = { size: 8, root: merkleRoot([...leaves.slice(0, 7), leafHash('evil')]) };
  const keys = [generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519')];
  const ws = keys.map((k) => new WitnessCosigner(k));
  ws.forEach((w) => w.cosign(honest, []));
  const maliciousSig = sign(null, checkpointBytes(fork), keys[0].privateKey);
  const forkSigs = [maliciousSig,
    ...ws.slice(1).map((w) => { try { return w.cosign(fork, []); } catch { return null; } })];
  const pubs = ws.map((w) => w.publicKey);
  assert.equal(verifyCosigningQuorum(fork, forkSigs, pubs, 2), false);
  // Threshold assumption documented: k=1 trusts that single witness.
  assert.equal(verifyCosigningQuorum(fork, forkSigs, pubs, 1), true);
});

test('adversarial: two colluding witnesses reach quorum k=2 (honest limit)', () => {
  // Pre-registered: FAIL if 2 colluding witnesses signing the fork directly
  // do NOT verify at k=2 (would misstate the threshold), if they verify at
  // k=3, or if the honest third witness cosigns the fork. Witness stays
  // opt-in; k must exceed the assumed colluding count.
  const honest = cp(8);
  const fork = { size: 8, root: merkleRoot([...leaves.slice(0, 7), leafHash('evil')]) };
  const keys = [generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519')];
  const ws = keys.map((k) => new WitnessCosigner(k));
  ws.forEach((w) => w.cosign(honest, []));
  const forkSigs = keys.slice(0, 2).map((k) => sign(null, checkpointBytes(fork), k.privateKey));
  assert.throws(() => ws[2].cosign(fork, []), /fork|equivocation/);
  const pubs = ws.map((w) => w.publicKey);
  assert.equal(verifyCosigningQuorum(fork, forkSigs, pubs, 2), true);
  assert.equal(verifyCosigningQuorum(fork, forkSigs, pubs, 3), false);
});

test('adversarial split-view: conflicting quorums iff 2k<=N (property)', () => {
  // Pre-registered FAIL if honest witnesses yield conflicting certificates
  // when 2k>N, or fail to when 2k<=N via disjoint sets that never saw the
  // other checkpoint. Quorum policy (choice of k/N) is Lucas's decision;
  // this only pins the threshold arithmetic. Witness remains opt-in.
  const honest = cp(8);
  const fork = { size: 8, root: merkleRoot([...leaves.slice(0, 7), leafHash('evil')]) };
  for (const [n, k] of [[4, 2], [5, 2], [6, 3], [3, 2], [5, 3], [4, 3]]) {
    const ws = Array.from({ length: n }, () => witness());
    const pubs = ws.map((w) => w.publicKey);
    const honestSigs = ws.slice(0, k).map((w) => w.cosign(honest, []));
    assert.equal(verifyCosigningQuorum(honest, honestSigs, pubs, k), true, `N=${n} k=${k}`);
    // Fork quorum tries disjoint witnesses first, then reuses honest ones
    // (which must refuse) only if disjoint witnesses run out.
    const forkPool = [...ws.slice(k), ...ws.slice(0, k)].slice(0, k);
    const forkSigs = forkPool.map((w) => { try { return w.cosign(fork, []); } catch { return null; } });
    assert.equal(verifyCosigningQuorum(fork, forkSigs, pubs, k), 2 * k <= n, `N=${n} k=${k}`);
  }
});

test('adversarial: outsider Sybil collusion cannot substitute quorum', () => {
  // Pre-registered FAIL if signatures from keys outside the trusted set
  // count toward k=2, alone or padding one colluding insider, or if the
  // honest witnesses cosign the fork. Opt-in set membership is the trust
  // boundary; quorum policy (k/N) remains Lucas's decision.
  const honest = cp(8);
  const fork = { size: 8, root: merkleRoot([...leaves.slice(0, 7), leafHash('evil')]) };
  const keys = [generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519')];
  const ws = keys.map((k) => new WitnessCosigner(k));
  ws.forEach((w) => w.cosign(honest, []));
  const outsiders = Array.from({ length: 10 }, () => generateKeyPairSync('ed25519'));
  const outsiderSigs = outsiders.map((k) => sign(null, checkpointBytes(fork), k.privateKey));
  const pubs = ws.map((w) => w.publicKey);
  assert.equal(verifyCosigningQuorum(fork, outsiderSigs, pubs, 2), false);
  const insiderSig = sign(null, checkpointBytes(fork), keys[0].privateKey);
  assert.equal(verifyCosigningQuorum(fork, [insiderSig, ...outsiderSigs], pubs, 2), false);
  assert.throws(() => ws[1].cosign(fork, []), /fork|equivocation/);
  assert.throws(() => ws[2].cosign(fork, []), /fork|equivocation/);
});

test('adversarial: fork extension with valid fork proof cannot reach quorum', () => {
  // Pre-registered FAIL if a larger fork checkpoint (sizes 9/12/16) whose
  // consistency proof is internally valid in the fork tree is cosigned by
  // any witness that saw the honest size-8 checkpoint, or reaches k=2;
  // control: the honest extension of the same size must cosign. Prior
  // rounds only equivocated at equal size. Witness opt-in; quorum policy
  // (k/N) remains Lucas's decision.
  const all = Array.from({ length: 16 }, (_, i) => leafHash(`leaf-${i}`));
  const fork = [...all.slice(0, 7), leafHash('evil'), ...all.slice(8)];
  const honest = cp(8);
  for (const n of [9, 12, 16]) {
    const ext = { size: n, root: merkleRoot(fork.slice(0, n)) };
    const ws = [witness(), witness(), witness()];
    ws.forEach((w) => w.cosign(honest, []));
    const sigs = ws.map((w) => {
      try { return w.cosign(ext, consistencyProof(8, fork.slice(0, n))); }
      catch { return null; }
    });
    assert.deepEqual(sigs, [null, null, null], `size=${n}`);
    assert.equal(verifyCosigningQuorum(ext, sigs, ws.map((w) => w.publicKey), 2), false);
    const control = witness();
    control.cosign(honest, []);
    assert.ok(control.cosign(
      { size: n, root: merkleRoot(all.slice(0, n)) },
      consistencyProof(8, all.slice(0, n))).length > 0, `control size=${n}`);
  }
});

test('adversarial split-view: staggered witnesses, only fresh cosigns fork', () => {
  // Pre-registered FAIL if a witness that saw honest size 8 or 12 cosigns
  // a fork extension to 16 (tailored valid fork proof per witness), or
  // fork sigs reach k=2; honest limit: a fresh witness (never saw any
  // checkpoint) cosigns first-seen, so exactly 1 fork sig. Control:
  // honest 16 cosigns from all three staggered states. Witness opt-in;
  // quorum policy (k/N) remains Lucas's decision.
  const all = Array.from({ length: 16 }, (_, i) => leafHash(`leaf-${i}`));
  const fork = [...all.slice(0, 7), leafHash('evil'), ...all.slice(8)];
  const forkCp = { size: 16, root: merkleRoot(fork) };
  const honestCp = { size: 16, root: merkleRoot(all) };
  const setup = () => {
    const ws = [witness(), witness(), witness()];
    ws[0].cosign(cp(8), []);
    ws[1].cosign(cp(8), []);
    ws[1].cosign({ size: 12, root: merkleRoot(all.slice(0, 12)) },
      consistencyProof(8, all.slice(0, 12)));
    return ws; // ws[2] fresh
  };
  const ws = setup();
  const proofs = [consistencyProof(8, fork), consistencyProof(12, fork), []];
  const forkSigs = ws.map((w, i) => {
    try { return w.cosign(forkCp, proofs[i]); } catch { return null; }
  });
  assert.deepEqual(forkSigs.map(Boolean), [false, false, true]);
  assert.equal(verifyCosigningQuorum(forkCp, forkSigs, ws.map((w) => w.publicKey), 2), false);
  const control = setup();
  const honestProofs = [consistencyProof(8, all), consistencyProof(12, all), []];
  const honestSigs = control.map((w, i) => w.cosign(honestCp, honestProofs[i]));
  assert.equal(verifyCosigningQuorum(honestCp, honestSigs, control.map((w) => w.publicKey), 2), true);
});

test('adversarial split-view: first-seen poisoning is sticky, quorum recovers', () => {
  // Pre-registered FAIL if a fresh witness first shown the fork later
  // cosigns the honest checkpoint/extension (valid honest proofs), if
  // the fork reaches k=2, or if the two honest witnesses fail k=2 on
  // the honest extension. Honest limit: poisoning is sticky -- that
  // witness follows the fork extension; recovery is quorum-level only.
  // Witness opt-in; quorum policy (k/N) remains Lucas's decision.
  const all = Array.from({ length: 20 }, (_, i) => leafHash(`leaf-${i}`));
  const fork = [...all.slice(0, 7), leafHash('evil'), ...all.slice(8)];
  const honestCp = { size: 20, root: merkleRoot(all) };
  const forkCp = { size: 20, root: merkleRoot(fork) };
  const poisoned = witness(), honest = [witness(), witness()];
  poisoned.cosign({ size: 16, root: merkleRoot(fork.slice(0, 16)) }, []);
  honest.forEach((w) => w.cosign(cp(8), []));
  assert.throws(() => poisoned.cosign(
    { size: 16, root: merkleRoot(all.slice(0, 16)) }, []), /fork/);
  assert.throws(() => poisoned.cosign(honestCp,
    consistencyProof(16, all)), /fork/);
  const honestSigs = honest.map((w) => w.cosign(honestCp, consistencyProof(8, all)));
  const pubs = [poisoned, ...honest].map((w) => w.publicKey);
  assert.equal(verifyCosigningQuorum(honestCp, honestSigs, pubs, 2), true);
  const forkSigs = [poisoned.cosign(forkCp, consistencyProof(16, fork)),
    ...honest.map((w) => {
      try { return w.cosign(forkCp, consistencyProof(20, fork)); }
      catch { return null; }
    })];
  // Honest witnesses are at size 20 already: tailored fork proof from
  // their own size cannot switch roots (equal-size equivocation).
  assert.deepEqual(forkSigs.map(Boolean), [true, false, false]);
  assert.equal(verifyCosigningQuorum(forkCp, forkSigs, pubs, 2), false);
});

test('adversarial: amnesic restart cosigns fork, quorum bounds loss', () => {
  // Pre-registered FAIL if a witness restarted WITH its persisted last
  // cosigns the fork, if 1 amnesic restart (same key, last lost) plus
  // honest refusals reaches k=2, or if 2 amnesic restarts do NOT reach
  // k=2 (would misstate that persistence of `last` is load-bearing).
  // Honest limit: identity without state is first-seen again; quorum
  // tolerates <k simultaneous state losses. Witness opt-in; quorum
  // policy (k/N) remains Lucas's decision.
  const honest = cp(8);
  const fork = { size: 8, root: merkleRoot([...leaves.slice(0, 7), leafHash('evil')]) };
  const keys = [0, 1, 2].map(() => generateKeyPairSync('ed25519'));
  keys.forEach((k) => new WitnessCosigner(k).cosign(honest, []));
  const pubs = keys.map((k) => k.publicKey);
  const attempt = (ws) => ws.map((w) => {
    try { return w.cosign(fork, []); } catch { return null; }
  });
  // Control: all restart with persisted last -> all refuse.
  const restored = keys.map((k) => new WitnessCosigner({ ...k, last: honest }));
  assert.deepEqual(attempt(restored), [null, null, null]);
  // 1 amnesic: exactly 1 fork sig, below k=2.
  const one = [new WitnessCosigner(keys[0]),
    ...keys.slice(1).map((k) => new WitnessCosigner({ ...k, last: honest }))];
  const oneSigs = attempt(one);
  assert.deepEqual(oneSigs.map(Boolean), [true, false, false]);
  assert.equal(verifyCosigningQuorum(fork, oneSigs, pubs, 2), false);
  // 2 amnesic: reaches k=2 -- state loss, not key compromise, suffices.
  const two = [...keys.slice(0, 2).map((k) => new WitnessCosigner(k)),
    new WitnessCosigner({ ...keys[2], last: honest })];
  const twoSigs = attempt(two);
  assert.deepEqual(twoSigs.map(Boolean), [true, true, false]);
  assert.equal(verifyCosigningQuorum(fork, twoSigs, pubs, 2), true);
  assert.equal(verifyCosigningQuorum(fork, twoSigs, pubs, 3), false);
});

test('adversarial: stale twin gate cannot jump persisted honest checkpoint', () => {
  // Pre-registered FAIL if a stale twin gate (same key/file, last=8)
  // cosigns a fork to 20 diverging after 8 once the primary persisted
  // honest 16, if the persisted checkpoint is overwritten by the fork,
  // or if fork sigs reach k=2; control: primaries cosign honest 20.
  // Witness opt-in; quorum policy (k/N) remains Lucas's decision.
  const all = Array.from({ length: 20 }, (_, i) => leafHash(`leaf-${i}`));
  const fork = [...all.slice(0, 8), leafHash('evil'), ...all.slice(9)];
  const at = (arr, n) => ({ size: n, root: merkleRoot(arr.slice(0, n)) });
  const primaries = [], twins = [], paths = [];
  for (let i = 0; i < 3; i++) {
    const path = join(mkdtempSync(join(tmpdir(), 'zion-stale-gate-')), 'cp.json');
    const keys = generateKeyPairSync('ed25519');
    const primary = new WitnessGate({ ...keys, checkpointPath: path });
    primary.cosign(at(all, 8), []);
    twins.push(new WitnessGate({ ...keys, checkpointPath: path }));
    primary.cosign(at(all, 16), consistencyProof(8, all.slice(0, 16)));
    primaries.push(primary); paths.push(path);
  }
  const forkSigs = twins.map((t) => {
    try { return t.cosign(at(fork, 20), consistencyProof(8, fork)); }
    catch (e) { assert.match(e.message, /stale witness state/); return null; }
  });
  assert.deepEqual(forkSigs, [null, null, null]);
  paths.forEach((p) => assert.deepEqual(loadWitnessCheckpoint(p), at(all, 16)));
  const pubs = primaries.map((g) => g.cosigner.publicKey);
  assert.equal(verifyCosigningQuorum(at(fork, 20), forkSigs, pubs, 2), false);
  const honestSigs = primaries.map((g) =>
    g.cosign(at(all, 20), consistencyProof(16, all)));
  assert.equal(verifyCosigningQuorum(at(all, 20), honestSigs, pubs, 2), true);
});

test('adversarial: pre-existing witness lock refuses cosign fail-closed', () => {
  // Pre-registered FAIL if a held/stale lock still yields a signature
  // or advances persisted state; control: unlocked gate cosigns.
  const path = join(mkdtempSync(join(tmpdir(), 'zion-lock-')), 'cp.json');
  const keys = generateKeyPairSync('ed25519');
  const gate = new WitnessGate({ ...keys, checkpointPath: path });
  writeFileSync(`${path}.lock`, 'held');
  assert.throws(() => gate.cosign(cp(3), []), /locked/);
  assert.equal(loadWitnessCheckpoint(path), null);
  assert.equal(gate.last, null);
});

test('mismatched witness keypair refused at construction', () => {
  const a = generateKeyPairSync('ed25519'), b = generateKeyPairSync('ed25519');
  assert.throws(() => new WitnessCosigner(
    { privateKey: a.privateKey, publicKey: b.publicKey }), /keypair mismatch/);
  assert.ok(new WitnessCosigner(a));
});

test('witness gate refuses non-string checkpoint path', () => {
  const keys = generateKeyPairSync('ed25519');
  for (const checkpointPath of [42, '', '   ', null, 'a\0b'])
    assert.throws(() => new WitnessGate({ ...keys, checkpointPath }),
      /checkpoint path required/);
});

test('load/save checkpoint refuse non-string or empty path', () => {
  for (const bad of [null, undefined, 42, '', '   ', 'a\0b', Buffer.from('x')]) {
    assert.throws(() => loadWitnessCheckpoint(bad), /checkpoint path required/);
    assert.throws(() => saveWitnessCheckpoint(bad, cp(1)), /checkpoint path required/);
  }
});

test('checkpoint with unknown field refused', () => {
  const w = witness();
  assert.throws(() => w.cosign({ ...cp(3), extra: 1 }, []), /invalid checkpoint/);
  assert.throws(() => verifyCosigningQuorum({ ...cp(3), size2: 9 }, [], [w.publicKey], 1), /invalid checkpoint/);
});

test('checkpoint getters cannot change size/root after validation', () => {
  const w = witness(); const good = cp(3); let reads = 0;
  const evil = { get size() { return reads++ ? 8 : good.size; },
    get root() { return good.root; } };
  const sig = w.cosign(evil, []);
  assert.equal(w.last.size, 3);
  assert.equal(verifyCosigningQuorum(good, [sig], [w.publicKey], 1), true);
});

test('proof nodes are snapshotted before verification', () => {
  const w = witness(); w.cosign(cp(3), []);
  const proof = consistencyProof(3, leaves.slice(0, 8));
  const evil = proof.map((node) => node);
  let reads = 0;
  Object.defineProperty(evil, '0', { get() {
    return reads++ < 2 ? proof[0] : leafHash('evil'); } });
  const sig = w.cosign(cp(8), evil);
  assert.ok(sig.length > 0); assert.equal(w.last.size, 8);
});

test('leaf getters cannot swap leaves after validation', () => {
  const good = leaves.slice(0, 4); const evil = good.slice(); let reads = 0;
  Object.defineProperty(evil, '0', { get() {
    return reads++ < 1 ? good[0] : leafHash('evil'); } });
  assert.deepEqual(merkleRoot(evil), merkleRoot(good));
  assert.deepEqual(consistencyProof(2, evil), consistencyProof(2, good));
});

test('quorum array getters cannot swap signatures after validation', () => {
  const w = witness(); const sig = w.cosign(cp(3), []);
  const evil = [sig]; let reads = 0;
  Object.defineProperty(evil, '0', { get() {
    return reads++ < 1 ? sig : Buffer.alloc(64); } });
  assert.equal(verifyCosigningQuorum(cp(3), evil, [w.publicKey], 1), true);
});

test('leafHash rejects coercible junk and oversized leaves (opt-in)', () => {
  for (const bad of [123, [256], {}, null, 'x'.repeat(1024 * 1024 + 1)])
    assert.throws(() => leafHash(bad), /invalid leaf data/);
  assert.equal(leafHash('leaf').length, 32);
  assert.deepEqual(leafHash(Buffer.from('leaf')), leafHash('leaf'));
});

test('merkleRoot/consistencyProof reject oversized leaf arrays (opt-in)', () => {
  const huge = new Array(2 ** 20 + 1);
  assert.throws(() => merkleRoot(huge), /invalid leaves/);
  assert.throws(() => consistencyProof(1, huge), /invalid leaves/);
  assert.equal(merkleRoot(leaves.slice(0, 4)).length, 32);
});

test('oversized/coercible signatures never count toward quorum (opt-in)', () => {
  const w = witness(); const sig = w.cosign(cp(3), []);
  assert.equal(verifyCosigningQuorum(cp(3), [Buffer.alloc(1025)], [w.publicKey], 1), false);
  assert.equal(verifyCosigningQuorum(cp(3), ['junk', 123], [w.publicKey], 1), false);
  assert.equal(verifyCosigningQuorum(cp(3), [Buffer.alloc(1025), sig], [w.publicKey], 1), true);
});

test('oversized checkpoint path refused (opt-in)', () => {
  const bad = 'x'.repeat(4097);
  assert.throws(() => loadWitnessCheckpoint(bad), /checkpoint path required/);
  assert.throws(() => saveWitnessCheckpoint(bad, cp(1)), /checkpoint path required/);
});

test('oversized quorum arrays refused before element getters run (opt-in)', () => {
  const w = witness(); let reads = 0;
  const evil = new Array(65);
  Object.defineProperty(evil, '0', { get() { reads++; return null; } });
  assert.throws(() => verifyCosigningQuorum(cp(3), evil, [w.publicKey], 1), /invalid quorum/);
  assert.equal(reads, 0);
});

test('oversized quorum k/keys refused before element getters run (opt-in)', () => {
  let reads = 0; const evil = new Array(65);
  Object.defineProperty(evil, '0', { get() { reads++; return null; } });
  assert.throws(() => verifyCosigningQuorum(cp(3), [], evil, 65), /invalid quorum/);
  assert.equal(reads, 0);
});
