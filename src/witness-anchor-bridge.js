// Opt-in wiring of witness cosigning into the real audit-anchor path.
//
// NotificationRecoveryAuditAnchor checkpoints are hash-chained and
// revision-monotonic, but nothing external pins their history: an
// administrator who can rewrite the registry and the checkpoint file
// can present a forked history. This bridge cosigns a Merkle
// checkpoint over the registry event hashes through a WitnessGate
// (durable, anti-rollback) at checkpoint-creation time, so a fork or
// rollback of the event log is refused fail-closed before the
// witnessed envelope exists. The v1 checkpoint wire format is a
// closed field set, so the cosignature travels in a separate
// envelope; the default path (no witnessGate) is unchanged.
import { accessSync, constants, lstatSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { NotificationRecoveryAuditAnchor } from './notification-recovery-audit-anchor.js';
import { readBoundedFileSync } from './bounded-file-read.js';
import {
  consistencyProof, countCosigningQuorum, leafHash, merkleRoot,
  verifyCosigningQuorum,
  verifyConsistency,
} from './witness-cosigning.js';

const HASH_RE = /^[a-f0-9]{64}$/;

function canonicalStatePath(path, depth = 0) {
  const resolved = resolve(path);
  try { return realpathSync(resolved); } catch {}
  // A dangling symlink aliases its future target even though
  // realpath fails on both: follow the link (bounded) so the
  // duplicate-state check sees one durable file, not two witnesses.
  if (depth < 16) {
    try {
      if (lstatSync(resolved).isSymbolicLink())
        return canonicalStatePath(
          resolve(dirname(resolved), readlinkSync(resolved)), depth + 1);
    } catch {}
  }
  // The durable state file may not exist before the first cosign;
  // canonicalize its parent so a symlinked directory still aliases
  // to the same witness state.
  try { return join(realpathSync(dirname(resolved)), basename(resolved)); }
  catch { return resolved; }
}
const MAX_REGISTRY_BYTES = 16 * 1024 * 1024;

function eventLeaves(registryPath) {
  const state = JSON.parse(
    readBoundedFileSync(registryPath, MAX_REGISTRY_BYTES).toString('utf8'));
  if (!state || !Array.isArray(state.events) ||
      state.events.length > 100_000 ||
      state.events.some((event) => !event || !HASH_RE.test(event.eventHash ?? '')))
    throw new Error('registry events are not witnessable');
  return {
    leaves: state.events.map((event) => leafHash(Buffer.from(event.eventHash, 'hex'))),
    head: state.events.at(-1)?.eventHash ?? '0'.repeat(64),
    hashes: state.events.map((event) => event.eventHash),
  };
}

export function createWitnessedCheckpoint(args = {}) {
  let witnessGate; let witnessGates; let checkpointArgs; let registryPath;
  try {
    // Exact shape: extra creation-args content is presented caller
    // input no signature covers, however hidden, so it refuses
    // fail-closed instead of being silently ignored.
    if (args && typeof args === 'object' &&
        !hasOnlyOwnKeys(args, ['witnessGate', 'witnessGates',
          'registryPath', 'signerKeyId', 'privateKey', 'issuedAt',
          'previousCheckpoint']))
      throw new TypeError('witness gate malformed');
    ({ witnessGate, witnessGates, ...checkpointArgs } = args ?? {});
    // Checkpoint fields may be non-enumerable: rest-spread would
    // drop them into defaults (issuedAt=now, no previous link),
    // silently breaking the chain the caller presented. Capture
    // each once and restore the presented value.
    for (const field of ['registryPath', 'signerKeyId', 'privateKey',
      'issuedAt', 'previousCheckpoint']) {
      const presented = args?.[field];
      if (presented === undefined) delete checkpointArgs[field];
      else checkpointArgs[field] = presented;
    }
    registryPath = checkpointArgs.registryPath;
    // Exact shape: hidden extra previous-checkpoint content is
    // presented caller input the chain hash does not cover, so
    // it refuses instead of binding as absent.
    const previous = checkpointArgs.previousCheckpoint;
    if (previous !== undefined && previous !== null &&
        (typeof previous !== 'object' || Array.isArray(previous) ||
         !hasOnlyOwnKeys(previous, ['schemaVersion',
           'registryRevision', 'registryStateSha256',
           'auditHeadSha256', 'signerKeyId', 'issuedAt',
           'previousCheckpointSha256', 'signature'])))
      throw new TypeError('witness gate malformed');
  } catch {
    // A throwing args getter is malformed caller input, never a
    // crash with the getter's own error on the creation path.
    throw new TypeError('witness gate malformed');
  }
  const presentedGates = witnessGates ?? (witnessGate ? [witnessGate] : []);
  let gates; let gatesMalformed;
  try {
    // Snapshot the gate set by index once, capped: a Proxy whose
    // length swaps after the cap check would otherwise make
    // some()/map() walk far past 16 gates before any refusal.
    gates = Array.isArray(presentedGates)
      ? copyWitnessGates(presentedGates) : presentedGates;
    gatesMalformed = !Array.isArray(gates) || gates.length === 0 ||
      gates.length > 16 ||
      gates.some((gate) => !gate || typeof gate.cosign !== 'function');
  } catch {
    // A throwing gate/cosign getter is malformed caller input, never
    // a crash with the getter's own error on the creation path.
    throw new TypeError('witness gate malformed');
  }
  if (gatesMalformed)
    throw new TypeError('witnessGate(s) required (opt-in wiring)');
  // Snapshot gate identity/state once: throwing cosigner/path/last
  // getters are malformed caller input, and values must not change
  // between preflight and cosigning.
  let gateSnapshots;
  try {
    // A claimed last-state/path of the wrong primitive type must
    // refuse, never be filtered away: silently dropping it would
    // skip the rollback / duplicate-state checks it claims to bind.
    const captured = gates.map((gate) => {
      // Capture every claimed field exactly once: a getter that
      // swaps its value between validation and the snapshot below
      // must not smuggle an unvalidated claim (e.g. a checkpoint
      // path binding no durable state) past preflight.
      const cosigner = gate.cosigner;
      return {
        gate, cosign: gate.cosign, cosigner,
        last: gate.last, cosignerLast: cosigner?.last,
        publicKey: gate.publicKey,
        cosignerPublicKey: cosigner?.publicKey,
        checkpointPath: gate.checkpointPath,
        cosignerCheckpointPath: cosigner?.checkpointPath,
      };
    });
    for (const gate of captured) {
      if (typeof gate.cosign !== 'function')
        throw new TypeError('witness gate malformed');
      // Exact shape: extra gate/cosigner content is presented
      // caller input no signature covers, however hidden, so it
      // refuses instead of binding as absent.
      if (!hasOnlyOwnKeys(gate.gate, ['cosign', 'cosigner', 'last',
            'publicKey', 'checkpointPath']) ||
          (gate.cosigner && (typeof gate.cosigner === 'object' ||
            typeof gate.cosigner === 'function') &&
           // mlDsa* are the dual-cosigning fields a real
           // WitnessCosigner always presents (null when classical);
           // omitting them here rejected every real gate as
           // malformed after dual cosigning landed (bc98956).
           !hasOnlyOwnKeys(gate.cosigner, ['privateKey', 'publicKey',
             'last', 'checkpointPath', 'mlDsaPrivateKey',
             'mlDsaPublicKey', 'mlDsaKeyId'])))
        throw new TypeError('witness gate malformed');
      // Cosigning is synchronous: an async/generator cosign can
      // never return a signature Buffer, so refuse in preflight
      // instead of after earlier gates cosigned and persisted.
      const cosignTag = Object.prototype.toString.call(gate.cosign);
      // The tag can be spoofed with an own Symbol.toStringTag, and
      // a class constructor is callable-typed but throws when
      // invoked without new: inspect the intrinsic source too.
      const cosignSource =
        Function.prototype.toString.call(gate.cosign).trimStart();
      if (cosignTag === '[object AsyncFunction]' ||
          cosignTag === '[object GeneratorFunction]' ||
          cosignTag === '[object AsyncGeneratorFunction]' ||
          /^(?:class[\s{]|async\s+(?:function\b|\*|[\w$#\[])|async\s*\([^)]*\)\s*=>|function\s*\*|\*)/.test(cosignSource))
        throw new TypeError('witness gate malformed');
      // A primitive cosigner claim binds no identity/state checks
      // and must refuse, never be filtered away as anonymous.
      if (gate.cosigner != null && typeof gate.cosigner !== 'object' &&
          typeof gate.cosigner !== 'function')
        throw new TypeError('witness gate malformed');
      for (const last of [gate.last, gate.cosignerLast])
        if (last != null && typeof last !== 'object' &&
            typeof last !== 'function')
          throw new TypeError('witness gate malformed');
      // A primitive public-key claim binds no identity check and
      // must refuse, never be filtered away as anonymous.
      for (const key of [gate.publicKey, gate.cosignerPublicKey])
        if (key != null && typeof key !== 'object' &&
            typeof key !== 'function')
          throw new TypeError('witness gate malformed');
      for (const path of [gate.checkpointPath,
                          gate.cosignerCheckpointPath]) {
        // An empty/NUL path claim binds no durable state file and
        // must refuse, never canonicalize to the cwd or crash.
        if (path != null && (typeof path !== 'string' || path === '' ||
            path.includes('\0') || /[/\\]$/.test(path) ||
            /(^|[/\\])\.\.?$/.test(path)))
          throw new TypeError('witness gate malformed');
        // A path claim naming an existing non-regular file ('.',
        // '..', a state dir, /dev/null) binds no durable state
        // file and must refuse.
        if (typeof path === 'string') {
          // A symlinked claim binds no durable state at its target:
          // loading is a no-follow read and saving renames a temp
          // file over the path, replacing the link itself.
          try {
            if (lstatSync(resolve(path)).isSymbolicLink())
              throw new TypeError('witness gate malformed');
          } catch (err) {
            if (err instanceof TypeError) throw err;
            if (!err || err.code !== 'ENOENT')
              throw new TypeError('witness gate malformed');
          }
          try {
            if (!statSync(resolve(path)).isFile())
              throw new TypeError('witness gate malformed');
          } catch (err) {
            if (err instanceof TypeError) throw err;
            // ENOTDIR (under a regular file), ELOOP (symlink loop),
            // ENAMETOOLONG, EACCES: the claimed path can never be
            // verified as a durable state file, so it binds none.
            // ENOENT stays allowed only when the parent directory
            // exists: the state file may not exist yet, but saving
            // never creates directories, so a missing parent binds
            // no durable state file either.
            if (!err || err.code !== 'ENOENT')
              throw new TypeError('witness gate malformed');
            try {
              if (!statSync(dirname(resolve(path))).isDirectory())
                throw new TypeError('witness gate malformed');
            } catch (parentErr) {
              if (parentErr instanceof TypeError) throw parentErr;
              throw new TypeError('witness gate malformed');
            }
          }
          // Saving writes a temp file in the parent directory and
          // renames it over the state file: a parent that is not
          // writable+searchable can never persist anti-rollback
          // state, so the claim binds none and must refuse here,
          // before earlier gates cosign and persist.
          try {
            // Permission bits too: a privileged process could
            // write in a zero-write-bit parent, but the gate
            // process that must save there later may not.
            const parentMode = statSync(dirname(resolve(path))).mode;
            if ((parentMode & 0o222) === 0 || (parentMode & 0o111) === 0)
              throw new TypeError('witness gate malformed');
            accessSync(dirname(resolve(path)),
              constants.W_OK | constants.X_OK);
          } catch { throw new TypeError('witness gate malformed'); }
          // An existing state file the gate cannot read makes its
          // cosign load fail, but only after earlier gates may
          // already have cosigned and persisted. Refuse here; a
          // not-yet-existing state file stays allowed.
          try {
            // Permission bits too: a privileged process could read
            // a 0000 state file, but the gate process that must
            // load it later may not.
            if ((statSync(resolve(path)).mode & 0o444) === 0)
              throw new TypeError('witness gate malformed');
            accessSync(resolve(path), constants.R_OK);
          } catch (err) {
            if (err instanceof TypeError) throw err;
            if (!err || err.code !== 'ENOENT')
              throw new TypeError('witness gate malformed');
          }
          // The registry itself is not witness state: persisting a
          // checkpoint over it would destroy the event log being
          // pinned. Canonical path and inode both count, so an
          // alias/hardlink of the registry refuses too.
          if (typeof registryPath === 'string' && registryPath) {
            if (canonicalStatePath(path) ===
                canonicalStatePath(registryPath))
              throw new TypeError('witness gate malformed');
            try {
              const a = statSync(resolve(path));
              const b = statSync(resolve(registryPath));
              if (a.dev === b.dev && a.ino === b.ino)
                throw new TypeError('witness gate malformed');
            } catch (err) {
              if (err instanceof TypeError) throw err;
            }
          }
          // Saving opens `${path}.tmp-${pid}` exclusively: a stale
          // temp from a crash (or a planted one) makes the save
          // fail closed, but only after earlier gates may already
          // have cosigned and persisted. Refuse in preflight.
          try {
            lstatSync(`${resolve(path)}.tmp-${process.pid}`);
            throw new TypeError('witness gate malformed');
          } catch (err) {
            if (err instanceof TypeError) throw err;
            if (!err || err.code !== 'ENOENT')
              throw new TypeError('witness gate malformed');
          }
        }
      }
    }
    // A claimed state path equal to another gate's exclusive save
    // temp (`${path}.tmp-${pid}`) blocks that gate's save after
    // earlier gates cosigned and persisted. Refuse in preflight.
    const claimedPaths = captured.flatMap((gate) =>
      [gate.checkpointPath, gate.cosignerCheckpointPath])
      .filter((path) => typeof path === 'string')
      .map((path) => resolve(path));
    for (const path of claimedPaths)
      if (claimedPaths.some((other) =>
          other !== path && path === `${other}.tmp-${process.pid}`))
        throw new TypeError('witness gate malformed');
    gateSnapshots = captured.map((gate) => ({
      gate: gate.gate,
      cosign: gate.cosign,
      ownCosign: Object.prototype.hasOwnProperty.call(gate.gate, 'cosign'),
      // A cosign inherited from a real class prototype (whose
      // constructor points back at it) may be shared by distinct
      // instances; Object.create(sharedProto) is one witness.
      classPrototypeCosign: (() => {
        let proto = Object.getPrototypeOf(gate.gate);
        while (proto && proto !== Object.prototype) {
          if (Object.prototype.hasOwnProperty.call(proto, 'cosign') &&
              proto.cosign === gate.cosign)
            return Boolean(proto.constructor &&
              proto.constructor.prototype === proto);
          proto = Object.getPrototypeOf(proto);
        }
        return false;
      })(),
      cosigner: gate.cosigner,
      // Both claimed identities count: a distinct cosigner key must
      // not hide a duplicate direct key (or vice versa).
      publicKeys: [gate.cosignerPublicKey, gate.publicKey]
        .filter(Boolean),
      // Both claimed state paths / last-state objects count: a
      // distinct direct claim must not hide a duplicate on cosigner.
      checkpointPaths: [gate.checkpointPath, gate.cosignerCheckpointPath]
        .filter((v) => typeof v === 'string'),
      lastRefs: [gate.last, gate.cosignerLast]
        .filter((v) => v && (typeof v === 'object' || typeof v === 'function')),
      // Both claimed last states bind preflight: a rollback/fork
      // remembered only on the cosigner must refuse before any
      // gate cosigns, not after earlier witnesses persisted.
      lastStates: [...new Set([gate.last, gate.cosignerLast]
        .filter((v) => v && (typeof v === 'object' ||
          typeof v === 'function')))]
        .map((last) => {
          // A malformed remembered checkpoint (negative/fractional/
          // string size, non-Buffer or short root) is malformed
          // caller input: refuse here instead of crashing preflight
          // with a consistency-proof error. Copy the root bytes so
          // a hostile Buffer subclass cannot swap them later.
          const size = last.size; const root = last.root;
          // Exact shape: extra remembered-state content is
          // presented caller input no signature covers, however
          // hidden, so it refuses instead of binding as absent.
          if (!hasOnlyOwnKeys(last, ['size', 'root']) ||
              !Number.isSafeInteger(size) || size < 0 ||
              !Buffer.isBuffer(root) || root.length !== 32 ||
              last.size !== size || last.root !== root)
            throw new TypeError('witness gate malformed');
          return { size, root: Buffer.from(root) };
        }),
    }));
    // A claimed field that changes on re-read is a swapping
    // getter: the validated claim is not the claim the gate
    // presents now, so refuse fail-closed before any cosign.
    for (const gate of captured) {
      const cosigner = gate.gate.cosigner;
      if (gate.gate.cosign !== gate.cosign || cosigner !== gate.cosigner ||
          gate.gate.last !== gate.last ||
          cosigner?.last !== gate.cosignerLast ||
          gate.gate.publicKey !== gate.publicKey ||
          cosigner?.publicKey !== gate.cosignerPublicKey ||
          gate.gate.checkpointPath !== gate.checkpointPath ||
          cosigner?.checkpointPath !== gate.cosignerCheckpointPath)
        throw new TypeError('witness gate malformed');
    }
  } catch {
    throw new TypeError('witness gate malformed');
  }
  // Anchor creation validates registry integrity/digest first; only a
  // checkpoint bound to a valid registry state reaches the witness.
  const checkpoint = NotificationRecoveryAuditAnchor.createCheckpoint(checkpointArgs);
  const { leaves, head } = eventLeaves(registryPath);
  if (head !== checkpoint.auditHeadSha256)
    throw new Error('registry changed during witnessed checkpoint creation');
  const merkle = { size: leaves.length, root: merkleRoot(leaves) };
  // Every gate cosigns the same Merkle checkpoint; each throws on
  // rollback/fork against its own durable state and persists before
  // returning, so a quorum envelope cannot be assembled over a fork
  // any one witness remembers differently.
  // Preflight every gate before any cosign persists: cosigning is
  // sequential and each gate durably advances its own state, so a
  // later gate refusing a fork must not leave earlier witnesses
  // advanced over a checkpoint no envelope was assembled for.
  // Duplicate gates (same key or same durable state file) can never
  // fill a quorum and are refused here too.
  const seenGates = new Set();
  const seenCosignFns = new Set();
  const seenCosigners = new Set();
  const seenLastStates = new Set();
  const seenKeys = new Set();
  const seenKeyObjects = new Set();
  const seenPaths = new Set();
  const seenInodes = new Set();
  const proofs = gateSnapshots.map((gate) => {
    // The same gate object listed twice is one witness filling a
    // quorum, even if each cosign call returns a different signature
    // (state advanced between calls) and it hides key/path.
    if (seenGates.has(gate.gate))
      throw new Error('duplicate witness gate: same gate object twice');
    seenGates.add(gate.gate);
    // Anonymous gate objects sharing one cosign function are one
    // witness too: a stateful closure returning a different
    // signature per call would otherwise fill a quorum alone while
    // hiding key/path. Class instances sharing a prototype method
    // stay legitimate: their key/path identity checks below apply.
    // A shared cosign is one witness even when gates claim distinct
    // keys/paths, unless it is a real class-prototype method.
    if (!gate.classPrototypeCosign) {
      if (seenCosignFns.has(gate.cosign))
        throw new Error('duplicate witness gate: shared cosign function');
      seenCosignFns.add(gate.cosign);
    }
    // Distinct gate objects sharing one cosigner object are one
    // witness too, even with distinct cosign closures and no
    // public key/path exposed for the identity checks below.
    if (gate.cosigner && (typeof gate.cosigner === 'object' ||
        typeof gate.cosigner === 'function')) {
      if (seenCosigners.has(gate.cosigner))
        throw new Error('duplicate witness gate: same cosigner twice');
      seenCosigners.add(gate.cosigner);
    }
    // Distinct gates sharing one durable last-state object are one
    // witness too, even hiding key/path with distinct closures.
    for (const lastRef of new Set(gate.lastRefs)) {
      if (seenLastStates.has(lastRef))
        throw new Error('duplicate witness gate: same last state twice');
      seenLastStates.add(lastRef);
    }
    const ownIdentities = new Set();
    for (const key of new Set(gate.publicKeys)) {
      // The same key object claimed by two gates is one witness,
      // even if its export mints different DER bytes per call.
      if (seenKeyObjects.has(key))
        throw new Error('duplicate witness gate: one witness cannot fill a quorum');
      seenKeyObjects.add(key);
      let identity;
      try {
        const exported = key.export({ type: 'spki', format: 'der' });
        // A non-Buffer export (or hostile Buffer toString) could
        // mint a fresh identity per call and let one witness fill
        // quorum; encode the DER bytes canonically or refuse.
        if (!Buffer.isBuffer(exported) || exported.length === 0)
          throw new TypeError('witness gate public key is not exportable');
        identity = Buffer.prototype.toString.call(exported, 'hex');
      } catch { throw new TypeError('witness gate public key is not exportable'); }
      if (ownIdentities.has(identity)) continue;
      ownIdentities.add(identity);
      if (seenKeys.has(identity))
        throw new Error('duplicate witness gate: one witness cannot fill a quorum');
      seenKeys.add(identity);
    }
    for (const checkpointPath of new Set(gate.checkpointPaths)) {
      // Canonicalize so path aliases (./, ../, relative, symlinked
      // parent/file) of one durable
      // state file cannot fill a quorum as two witnesses.
      const statePath = canonicalStatePath(checkpointPath);
      if (seenPaths.has(statePath))
        throw new Error('duplicate witness gate state file');
      seenPaths.add(statePath);
      // A hardlink aliases the same durable state under a different
      // canonical path; device+inode identity catches it when the
      // state file already exists.
      try {
        const st = statSync(statePath);
        const inode = `${st.dev}:${st.ino}`;
        if (seenInodes.has(inode))
          throw new Error('duplicate witness gate state file');
        seenInodes.add(inode);
      } catch (err) {
        if (err && err.message === 'duplicate witness gate state file')
          throw err;
      }
    }
    let proof = consistencyProof(0, leaves); let proofSize = 0;
    for (const last of gate.lastStates) {
      if (last.size > leaves.length)
        throw new Error('witness rollback refused: event log shrank');
      const lastProof = consistencyProof(last.size ?? 0, leaves);
      if (!verifyConsistency(
        last.size, last.root, merkle.size, merkle.root, lastProof))
        throw new Error('witness fork refused: inconsistent checkpoint');
      if ((last.size ?? 0) >= proofSize) { proof = lastProof; proofSize = last.size ?? 0; }
    }
    return proof;
  });
  const seenCosignatures = new Set();
  const cosignatures = gateSnapshots.map((gate, i) => {
    const signature = gate.cosign.call(gate.gate, merkle, proofs[i]);
    // A gate returning a non-Buffer (hostile toString included) or a
    // wrong-length signature is malformed, never a crash, a coerced
    // cosignature, or an envelope verification must reject. A
    // duplicate cosignature is one witness filling a quorum twice
    // (e.g. gates hiding their public key), refused the same way.
    if (!Buffer.isBuffer(signature) || signature.length !== 64)
      throw new TypeError('witness gate malformed');
    // Encode the bytes canonically: an own-property toString on the
    // returned Buffer must neither crash creation nor smuggle a
    // non-signature string (or a duplicate-check bypass) into the
    // envelope.
    const encoded = Buffer.prototype.toString.call(signature, 'base64');
    if (seenCosignatures.has(encoded))
      throw new TypeError('witness gate malformed');
    seenCosignatures.add(encoded);
    return encoded;
  });
  return Object.freeze({
    checkpoint,
    witness: Object.freeze({
      size: merkle.size,
      root: merkle.root.toString('hex'),
      cosignature: cosignatures[0],
      cosignatures: Object.freeze(cosignatures),
    }),
  });
}

// Copy a witness key set by index, bounded by the quorum cap:
// spreading would run a custom iterator, which can yield far
// more than the capped length (or never terminate) even when
// length itself passes the cap.
// Same for cosignatures: spreading runs a custom iterator that
// can yield far more than the capped length (or never terminate)
// even when length itself passes the cap of 16.
function copyCosignatures(cosignatures) {
  const length = cosignatures.length;
  if (length > 16) throw new TypeError('witness cosignatures oversized');
  // Exact shape: extra array content is covered by no signature,
  // however hidden, so only length and element indices may appear.
  for (const key of Reflect.ownKeys(cosignatures)) {
    if (key === 'length' || key === Symbol.iterator) continue;
    const index = typeof key === 'string' ? Number(key) : NaN;
    if (!Number.isSafeInteger(index) || index < 0 || index >= length ||
        String(index) !== key)
      throw new TypeError('witness cosignatures malformed');
  }
  const copy = [];
  for (let i = 0; i < length; i += 1) copy.push(cosignatures[i]);
  return copy;
}

// Same for the gate set on the env creation path: spreading runs
// a custom iterator that can yield far more than the capped
// length (or never terminate). Copy by index, one past the cap
// so the downstream oversized refusal still fires.
function copyWitnessGates(gates) {
  // Exact shape: extra gate-set content is presented caller input
  // no signature covers, however hidden; only length, element
  // indices and the already index-copied iterator may appear.
  // Oversized sets skip this: the downstream cap refusal fires
  // without reading element getters.
  const presentedLength = gates.length;
  if (presentedLength <= 16) {
    for (const key of Reflect.ownKeys(gates)) {
      if (key === 'length' || key === Symbol.iterator) continue;
      const index = typeof key === 'string' ? Number(key) : NaN;
      if (!Number.isSafeInteger(index) || index < 0 ||
          index >= presentedLength || String(index) !== key)
        throw new TypeError('witness gates malformed');
    }
  }
  const length = Math.min(presentedLength, 17);
  const copy = [];
  for (let i = 0; i < length; i += 1) copy.push(gates[i]);
  return copy;
}

function copyWitnessKeys(keys) {
  const length = keys.length;
  if (length > 64) throw new TypeError('witness key set oversized');
  // Exact shape: extra key-set content is presented policy no
  // signature covers, however hidden; only length, element
  // indices and the already index-copied iterator may appear.
  for (const key of Reflect.ownKeys(keys)) {
    if (key === 'length' || key === Symbol.iterator) continue;
    const index = typeof key === 'string' ? Number(key) : NaN;
    if (!Number.isSafeInteger(index) || index < 0 || index >= length ||
        String(index) !== key)
      throw new TypeError('witness key set malformed');
  }
  const copy = [];
  for (let i = 0; i < length; i += 1) copy.push(keys[i]);
  return copy;
}

// Snapshot checkpoint fields explicitly: known signed fields may
// be non-enumerable, and rest-spread alone would drop them into a
// malformed checkpoint instead of binding the presented values.
// Extra enumerable fields are preserved so exact-shape checks
// still refuse them.
function snapshotCheckpoint(checkpoint) {
  const snapshot = { ...checkpoint };
  const known = ['schemaVersion', 'registryRevision',
    'registryStateSha256', 'auditHeadSha256', 'signerKeyId',
    'issuedAt', 'previousCheckpointSha256', 'signature'];
  for (const field of known)
    snapshot[field] = checkpoint[field];
  // Hidden extras are presented content the signature does not
  // cover: copy non-enumerable string fields so exact-shape
  // checks refuse them, and mark symbol fields (which Object.keys
  // never counts) the same way.
  for (const key of Reflect.ownKeys(checkpoint)) {
    if (typeof key === 'symbol')
      snapshot.__witnessSymbolField = true;
    else if (!known.includes(key))
      snapshot[key] = checkpoint[key];
  }
  return snapshot;
}

function hasOnlyOwnKeys(value, allowed) {
  return Reflect.ownKeys(value).every((key) => allowed.includes(key));
}

export function verifyWitnessedCheckpoint(envelope, opts = {}) {
  // A primitive/array opts is malformed policy, never silently
  // read as defaults (consistent with chain/transition paths).
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    return { valid: false, code: 'witness-policy-malformed' };
  // Exact shape: extra opts content is presented policy no
  // signature covers, however hidden, so it refuses fail-closed
  // instead of verifying as if absent.
  try {
    if (!hasOnlyOwnKeys(opts, ['quorum', 'requireWitness',
      'minWitnesses', 'registryPath', 'publicKey',
      'witnessPublicKeys', 'expectedSignerKeyId', 'now',
      'maxAgeMs', 'pinnedTip']))
      return { valid: false, code: 'witness-policy-malformed' };
  } catch {
    return { valid: false, code: 'witness-policy-malformed' };
  }
  // Destructure inside a try: a throwing opts getter is malformed
  // policy, refused fail-closed instead of crashing the verifier
  // before any envelope check runs.
  let registryPath, publicKey, witnessPublicKeys, quorum,
    expectedSignerKeyId, now, maxAgeMs;
  try {
    ({ registryPath, publicKey, witnessPublicKeys, quorum = 1,
      expectedSignerKeyId, now, maxAgeMs } = opts ?? {});
    // Copy the witness key set once: a swapping/throwing element
    // getter must not change which keys the quorum check sees
    // between its validation pass and signature matching.
    // Cap before copying: the quorum check accepts at most 64
    // keys, so an oversized set is malformed policy and its
    // element getters must not run at all.
    if (Array.isArray(witnessPublicKeys))
      witnessPublicKeys = copyWitnessKeys(witnessPublicKeys);
  } catch {
    return { valid: false, code: 'witness-policy-malformed' };
  }
  // Snapshot witness fields once: a throwing witness/size/root/
  // cosignature getter is attacker input, refused fail-closed
  // instead of crashing the verifier or changing between checks.
  let witness, checkpoint;
  try {
    // Exact shape: extra envelope/witness content is covered by
    // neither signature, however it is hidden (enumerable,
    // non-enumerable, or symbol), so it refuses fail-closed.
    if (envelope && typeof envelope === 'object' &&
        !hasOnlyOwnKeys(envelope, ['checkpoint', 'witness']))
      return { valid: false, code: 'witness-envelope-malformed' };
    checkpoint = envelope && typeof envelope === 'object'
      ? envelope.checkpoint : null;
    // Snapshot checkpoint fields once too: a swapping field getter
    // (e.g. auditHeadSha256) must not present the signed value to
    // anchor verification and a different head to the registry
    // binding below, pairing a checkpoint with another witness.
    if (checkpoint && typeof checkpoint === 'object' &&
        !Array.isArray(checkpoint))
      checkpoint = snapshotCheckpoint(checkpoint);
    witness = envelope && typeof envelope === 'object'
      ? envelope.witness : null;
    if (witness && typeof witness === 'object' &&
        !hasOnlyOwnKeys(witness,
          ['size', 'root', 'cosignature', 'cosignatures']))
      return { valid: false, code: 'witness-envelope-malformed' };
    if (!witness || !Number.isSafeInteger(witness.size) ||
        witness.size < 0 || !HASH_RE.test(witness.root ?? '') ||
        typeof witness.cosignature !== 'string')
      return { valid: false, code: 'witness-envelope-malformed' };
    witness = { size: witness.size, root: witness.root,
      cosignature: witness.cosignature,
      // Copy the array inside the snapshot try: a proxy/element
      // getter turning hostile later must not crash the quorum
      // checks below or swap signatures between them.
      cosignatures: Array.isArray(witness.cosignatures)
        ? copyCosignatures(witness.cosignatures) : witness.cosignatures };
  } catch {
    return { valid: false, code: 'witness-envelope-malformed' };
  }
  // A malformed quorum (0, fractional, string, NaN) must fail closed
  // as malformed, never be coerced into a weaker floor by Math.max
  // in the policy wrappers or by comparison inside the quorum check.
  if (!Number.isSafeInteger(quorum) || quorum < 1 || quorum > 16)
    return { valid: false, code: 'witness-quorum-malformed' };
  const anchor = NotificationRecoveryAuditAnchor.verifyCheckpoint(
    checkpoint, { publicKey, expectedSignerKeyId, now, maxAgeMs });
  if (!anchor.valid) return anchor;
  // Bind the cosigned Merkle checkpoint to the actual registry: without
  // recomputing leaves, a valid checkpoint could be paired with a
  // cosignature over a different (e.g. older or forked) event log.
  if (typeof registryPath !== 'string' || !registryPath)
    return { valid: false, code: 'witness-registry-required' };
  let leaves, hashes;
  try { ({ leaves, hashes } = eventLeaves(registryPath)); }
  catch { return { valid: false, code: 'witness-registry-unreadable' }; }
  // The registry may have grown since cosigning: the witnessed
  // checkpoint binds a prefix of the log, so verify the prefix root
  // and the head at the witnessed size, not exact-size equality.
  // A shrunk or forked prefix still mismatches fail-closed.
  const size = witness.size;
  const prefixHead = size === 0 ? '0'.repeat(64) : hashes[size - 1];
  if (size > leaves.length ||
      prefixHead !== checkpoint.auditHeadSha256 ||
      merkleRoot(leaves.slice(0, size)).toString('hex') !== witness.root)
    return { valid: false, code: 'witness-registry-mismatch' };
  const encoded = Array.isArray(witness.cosignatures)
    ? witness.cosignatures : [witness.cosignature];
  if (Array.isArray(witness.cosignatures) &&
      witness.cosignatures[0] !== witness.cosignature)
    return { valid: false, code: 'witness-cosignature-malformed' };
  if (encoded.length === 0 || encoded.length > 16 ||
      encoded.some((value) => typeof value !== 'string'))
    return { valid: false, code: 'witness-cosignature-malformed' };
  const cosignatures = encoded.map((value) => Buffer.from(value, 'base64'));
  if (cosignatures.some((sig, i) => sig.length !== 64 ||
      sig.toString('base64') !== encoded[i]))
    return { valid: false, code: 'witness-cosignature-malformed' };
  const merkle = {
    size: witness.size,
    root: Buffer.from(witness.root, 'hex'),
  };
  let ok = false;
  try {
    ok = verifyCosigningQuorum(
      merkle, cosignatures, witnessPublicKeys, quorum);
  } catch { return { valid: false, code: 'witness-quorum-not-met' }; }
  return ok
    ? { valid: true, code: 'witnessed-checkpoint-verified', ...anchor }
    : { valid: false, code: 'witness-quorum-not-met' };
}

// Snapshot an envelope once, before any verification, and confirm
// the envelope still presents the same checkpoint/witness objects
// on re-read: a swapping getter must not let verification bind one
// envelope while monotonicity, quorum counting, or the reported
// chain tip describe another (unverified) one. Any throw or swap
// is malformed input, refused fail-closed by the caller.
function snapshotEnvelope(envelope) {
  try {
    if (!envelope || typeof envelope !== 'object' ||
        Array.isArray(envelope) ||
        !hasOnlyOwnKeys(envelope, ['checkpoint', 'witness']))
      return null;
    const checkpoint = envelope.checkpoint;
    const witness = envelope.witness;
    if (!checkpoint || typeof checkpoint !== 'object' ||
        Array.isArray(checkpoint)) return null;
    if (witness && typeof witness === 'object' &&
        !hasOnlyOwnKeys(witness,
          ['size', 'root', 'cosignature', 'cosignatures']))
      return null;
    const snapshot = {
      checkpoint: snapshotCheckpoint(checkpoint),
      witness: witness && typeof witness === 'object' &&
          !Array.isArray(witness)
        ? { size: witness.size, root: witness.root,
            cosignature: witness.cosignature,
            cosignatures: Array.isArray(witness.cosignatures)
              ? copyCosignatures(witness.cosignatures) : witness.cosignatures }
        : witness,
    };
    if (envelope.checkpoint !== checkpoint ||
        envelope.witness !== witness) return null;
    return snapshot;
  } catch {
    return null;
  }
}

// Verify an advance from one witnessed checkpoint to a later one:
// both envelopes must verify against the registry and the later
// Merkle checkpoint must be a consistency-proof extension of the
// earlier one, so a verifier holding only the old envelope can
// detect a forked or rolled-back successor without trusting the
// registry operator's word for the history between them.
export function verifyWitnessedCheckpointTransition(previous, next, opts = {}) {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    return { valid: false, code: 'witness-policy-malformed' };
  // Snapshot opts once: a swapping registryPath/witnessPublicKeys
  // getter must not verify each endpoint (and the quorum count)
  // under different policy than the one first presented.
  opts = snapshotOpts(opts);
  if (!opts) return { valid: false, code: 'witness-policy-malformed' };
  // Snapshot both endpoints before verification so the envelopes
  // verified are exactly the ones the monotonicity and quorum
  // checks below describe; a swapping/hostile getter is malformed.
  previous = snapshotEnvelope(previous);
  next = snapshotEnvelope(next);
  if (!previous || !next)
    return { valid: false, code: 'witness-envelope-malformed' };
  const prev = verifyWitnessedCheckpoint(previous, opts);
  if (!prev.valid) return prev;
  const curr = verifyWitnessedCheckpoint(next, opts);
  if (!curr.valid) return curr;
  const from = previous.witness.size;
  const to = next.witness.size;
  if (to < from)
    return { valid: false, code: 'witness-transition-rollback' };
  // Signer continuity and revision monotonicity: a successor signed
  // under a different anchor key id, or carrying a lower registry
  // revision than its predecessor, is a fork/rollback even when the
  // Merkle prefix extends cleanly. Key rotation must be explicit via
  // expectedSignerKeyId on both endpoints, never silent mid-chain.
  if (previous.checkpoint.signerKeyId !== next.checkpoint.signerKeyId)
    return { valid: false, code: 'witness-transition-signer-change' };
  if (next.checkpoint.registryRevision <
      previous.checkpoint.registryRevision)
    return { valid: false, code: 'witness-transition-rollback' };
  // Checkpoint-chain linkage: an advancing successor must name the
  // predecessor's hash in previousCheckpointSha256; a successor
  // minted without (or against another) predecessor breaks the
  // signed chain even when the Merkle prefix extends cleanly.
  if (next.checkpoint.registryRevision >
        previous.checkpoint.registryRevision &&
      next.checkpoint.previousCheckpointSha256 !==
        NotificationRecoveryAuditAnchor.checkpointSha256(
          previous.checkpoint))
    return { valid: false, code: 'witness-transition-chain-break' };
  // Temporal monotonicity: a successor issued before its predecessor
  // is a backdated fork even when the Merkle prefix extends cleanly;
  // equal issuance (same batch) stays allowed.
  if (next.checkpoint.issuedAt < previous.checkpoint.issuedAt)
    return { valid: false, code: 'witness-transition-time-rollback' };
  // Witness-count monotonicity: a successor carrying fewer
  // cosignatures than its predecessor is a quorum downgrade even
  // when the caller's floor still passes; strengthening witness
  // coverage must never silently weaken mid-chain.
  // Distinct cosignatures only: a repeated signature is one
  // witness and must not inflate the count past the downgrade
  // check (the quorum verifier already counts distinct keys).
  // Count only cosignatures that verify under distinct witness
  // keys: distinct garbage padding is not another witness and
  // must not mask a quorum downgrade.
  let previousCount; let nextCount;
  try {
    const count = (envelope) => countCosigningQuorum(
      { size: envelope.witness.size,
        root: Buffer.from(envelope.witness.root, 'hex') },
      (Array.isArray(envelope.witness.cosignatures)
        ? envelope.witness.cosignatures
        : [envelope.witness.cosignature])
        .map((value) => Buffer.from(value, 'base64')),
      opts.witnessPublicKeys);
    previousCount = count(previous); nextCount = count(next);
  } catch {
    return { valid: false, code: 'witness-quorum-not-met' };
  }
  if (nextCount < previousCount)
    return { valid: false, code: 'witness-transition-quorum-downgrade' };
  if (next.checkpoint.registryRevision ===
        previous.checkpoint.registryRevision &&
      (next.checkpoint.registryStateSha256 !==
        previous.checkpoint.registryStateSha256 ||
       next.checkpoint.auditHeadSha256 !==
        previous.checkpoint.auditHeadSha256))
    return { valid: false, code: 'witness-transition-same-revision-fork' };
  // Same-size reissue: a successor at the same witnessed size that
  // is not the identical checkpoint is a re-anchoring of the same
  // prefix under new metadata; only the identical envelope (or a
  // genuine extension) may follow.
  if (to === from &&
      (next.witness.root !== previous.witness.root ||
       JSON.stringify(next.checkpoint) !==
         JSON.stringify(previous.checkpoint)))
    return { valid: false, code: 'witness-transition-same-size-reissue' };
  let leaves;
  try { ({ leaves } = eventLeaves(opts.registryPath)); }
  catch { return { valid: false, code: 'witness-registry-unreadable' }; }
  const proof = consistencyProof(from, leaves.slice(0, to));
  const ok = verifyConsistency(
    from, Buffer.from(previous.witness.root, 'hex'),
    to, Buffer.from(next.witness.root, 'hex'), proof);
  return ok
    ? { valid: true, code: 'witnessed-transition-verified', from, to }
    : { valid: false, code: 'witness-transition-inconsistent' };
}

// Deployment policy gate: the step from opt-in wiring to a default
// requirement is a policy flip, not a format change. With
// requireWitness, a bare (unwitnessed) checkpoint is refused
// fail-closed; without it, the legacy anchor-only verification is
// unchanged. A witnessed envelope always gets full verification.
// A throwing witness getter is attacker input: it can never prove
// the envelope is witnessed, so every policy path fails closed
// instead of crashing the verifier.
function hasWitness(input) {
  try {
    return Boolean(input && typeof input === 'object' && input.witness);
  } catch {
    return false;
  }
}

export function verifyCheckpointPolicy(input, policyOpts = {}) {
  // A primitive/array policy is malformed, never silently read
  // as no witness requirement on the legacy bare path.
  if (!policyOpts || typeof policyOpts !== 'object' ||
      Array.isArray(policyOpts))
    return { valid: false, code: 'witness-policy-malformed' };
  // Snapshot explicitly: non-enumerable policy/verify fields
  // (quorum, registryPath, keys) must bind exactly as enumerable
  // ones, never be dropped by rest-spread into weaker defaults,
  // and a throwing getter is malformed policy, never a crash.
  const snapshot = snapshotOpts(policyOpts,
    ['registryPath', 'publicKey', 'witnessPublicKeys',
     'expectedSignerKeyId', 'now', 'maxAgeMs']);
  if (!snapshot)
    return { valid: false, code: 'witness-policy-malformed' };
  const { requireWitness = false, minWitnesses = 0, ...opts } = snapshot;
  if (typeof requireWitness !== 'boolean' ||
      !Number.isSafeInteger(minWitnesses) ||
      minWitnesses < 0 || minWitnesses > 16)
    return { valid: false, code: 'witness-policy-malformed' };
  if (opts.quorum !== undefined &&
      (!Number.isSafeInteger(opts.quorum) ||
        opts.quorum < 1 || opts.quorum > 16))
    return { valid: false, code: 'witness-quorum-malformed' };
  const witnessed = hasWitness(input);
  if (witnessed) {
    // A deployment can demand a k-of-n witness quorum as policy:
    // minWitnesses raises the quorum floor, never lowers a quorum
    // the caller already set, and a single-witness envelope cannot
    // satisfy a multi-witness policy by omission.
    const quorum = Math.max(opts.quorum ?? 1, minWitnesses);
    return verifyWitnessedCheckpoint(input, { ...opts, quorum });
  }
  if (requireWitness || minWitnesses > 0)
    return { valid: false, code: 'witness-required' };
  return NotificationRecoveryAuditAnchor.verifyCheckpoint(input, opts);
}

// Deployment wiring: parse the witness policy from environment-style
// config so flipping a deployment to witnessed-by-default is a
// config change, not a code change. Strict and fail-closed: an
// unrecognized value throws instead of silently downgrading to the
// legacy unwitnessed path. Absent variables keep the legacy default.
export function witnessPolicyFromEnv(env = {}) {
  if (!env || typeof env !== 'object' || Array.isArray(env))
    throw new TypeError('witness policy env must be an object');
  let rawRequire; let rawMin;
  try {
    rawRequire = env.ZION_REQUIRE_WITNESS;
    rawMin = env.ZION_MIN_WITNESSES;
  } catch {
    // A throwing env getter is malformed config, never a crash or a
    // silent downgrade to the legacy unwitnessed path.
    throw new TypeError('witness policy env must be readable');
  }
  let requireWitness = false;
  if (rawRequire !== undefined) {
    if (rawRequire === '1' || rawRequire === 'true') requireWitness = true;
    else if (rawRequire === '0' || rawRequire === 'false') requireWitness = false;
    else throw new TypeError('ZION_REQUIRE_WITNESS must be 1/true/0/false');
  }
  let minWitnesses = 0;
  if (rawMin !== undefined) {
    if (typeof rawMin !== 'string' || !/^(0|[1-9]\d*)$/.test(rawMin))
      throw new TypeError('ZION_MIN_WITNESSES must be a non-negative integer');
    minWitnesses = Number(rawMin);
    if (minWitnesses > 16)
      throw new TypeError('ZION_MIN_WITNESSES must be at most 16');
  }
  return Object.freeze({ requireWitness, minWitnesses });
}

// One-call deployment wiring: verify under the env-declared witness
// policy. The env policy is a floor the caller cannot lower through
// opts (a stray requireWitness:false in code must not undo a
// deployment that flipped ZION_REQUIRE_WITNESS=1), and malformed env
// throws via witnessPolicyFromEnv instead of downgrading.
// Caller-side policy opts are validated, never silently dropped: a
// malformed minWitnesses/requireWitness must fail closed as a
// malformed policy instead of being read as "no floor".
function callerPolicyMalformed(opts) {
  try {
    return callerPolicyMalformedFields(opts);
  } catch {
    // A throwing policy getter is malformed policy, never a crash
    // on the env-policy paths.
    return true;
  }
}

function callerPolicyMalformedFields(opts) {
  return !opts || typeof opts !== 'object' || Array.isArray(opts) ||
    (opts.quorum !== undefined &&
      (!Number.isSafeInteger(opts.quorum) ||
        opts.quorum < 1 || opts.quorum > 16)) ||
    (opts.requireWitness !== undefined &&
      typeof opts.requireWitness !== 'boolean') ||
    (opts.minWitnesses !== undefined &&
      (!Number.isSafeInteger(opts.minWitnesses) ||
        opts.minWitnesses < 0 || opts.minWitnesses > 16));
}

// Snapshot caller opts once: spreading opts with a throwing getter
// (any enumerable field, not only policy fields) is malformed
// caller input, never a verifier crash on the env-policy paths.
function snapshotOpts(opts, extraFields = []) {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    return null;
  try {
    // Read policy fields explicitly first (they may be
    // non-enumerable, so spread alone would miss a throwing
    // getter), then spread, then restore the first-read values:
    // a swapping getter cannot change the presented policy.
    // Verify fields too: non-enumerable registryPath/publicKey/
    // keys/expectedSignerKeyId/now/maxAgeMs/pinnedTip must bind on
    // every
    // snapshot path (env/transition/chain), never be dropped by
    // spread into missing defaults.
    const fields = ['quorum', 'requireWitness', 'minWitnesses',
      'registryPath', 'publicKey', 'witnessPublicKeys',
      'expectedSignerKeyId', 'now', 'maxAgeMs', 'pinnedTip',
      ...extraFields];
    // Exact shape on the snapshot paths too (policy/env/
    // transition/chain): extra presented content refuses
    // instead of being dropped by the snapshot.
    if (!hasOnlyOwnKeys(opts, fields)) return null;
    const presented = {};
    for (const field of fields) presented[field] = opts[field];
    const snapshot = { ...opts };
    // Copy the witness key set too: a swapping element getter must
    // not present one witness set while the first endpoint (or
    // chain link) verifies and another while the next does, so no
    // single presented key set ever verified the whole history.
    for (const field of fields) {
      if (presented[field] === undefined) delete snapshot[field];
      else snapshot[field] = presented[field];
    }
    if (Array.isArray(presented.witnessPublicKeys))
      snapshot.witnessPublicKeys =
        copyWitnessKeys(presented.witnessPublicKeys);
    return snapshot;
  } catch {
    return null;
  }
}

export function verifyCheckpointWithEnvPolicy(input, env = {}, opts = {}) {
  const policy = witnessPolicyFromEnv(env);
  // Snapshot before validating: a swapping policy getter must not
  // present one floor to validation and a lower one to application.
  const snapshot = snapshotOpts(opts);
  if (!snapshot || callerPolicyMalformed(snapshot))
    return { valid: false, code: 'witness-policy-malformed' };
  return verifyCheckpointPolicy(input, {
    ...snapshot,
    requireWitness: policy.requireWitness || snapshot.requireWitness === true,
    minWitnesses: Math.max(policy.minWitnesses,
      Number.isSafeInteger(snapshot.minWitnesses)
        ? snapshot.minWitnesses : 0),
  });
}

// Creation-side deployment wiring: the env witness policy binds at
// checkpoint creation too, not only verification, so a deployment
// that flipped ZION_REQUIRE_WITNESS=1 cannot mint a bare checkpoint
// through the one-call path, and ZION_MIN_WITNESSES refuses to
// assemble an envelope with fewer gates than the quorum floor --
// before any gate persists state. With no policy and no gates the
// legacy bare checkpoint is unchanged; with gates it delegates to
// the witnessed creation above.
export function createCheckpointWithEnvPolicy(args = {}, env = {}) {
  const policy = witnessPolicyFromEnv(env);
  // Caller-declared policy binds creation too, exactly as on the
  // verify paths: requireWitness/minWitnesses in args raise the
  // floor (never lower the env floor), and a malformed caller
  // policy throws instead of being silently read as no floor --
  // otherwise code that asked for a witnessed checkpoint could
  // mint a bare one by omission.
  let gates; let floor; let rest;
  try {
    // Snapshot args once, before validating: a swapping policy or
    // witnessGates getter must not present one floor/gate set to
    // validation and a weaker one to creation. A throwing getter
    // is malformed caller input, never a crash (or a silently bare
    // checkpoint) on the creation path.
    // Exact shape on the presented args too: snapshotOpts would
    // drop a hidden extra, so refuse it before snapshotting.
    if (args && typeof args === 'object' &&
        !hasOnlyOwnKeys(args, ['witnessGate', 'witnessGates',
          'registryPath', 'signerKeyId', 'privateKey', 'issuedAt',
          'previousCheckpoint', 'requireWitness', 'minWitnesses']))
      throw new TypeError('witness policy malformed');
    const snapshot = snapshotOpts(args, ['witnessGate', 'witnessGates',
      'signerKeyId', 'privateKey', 'issuedAt', 'previousCheckpoint']);
    if (!snapshot) throw new TypeError('witness policy malformed');
    if (callerPolicyMalformed(snapshot))
      throw new TypeError('witness policy malformed');
    const presented = snapshot.witnessGates ??
      (snapshot.witnessGate ? [snapshot.witnessGate] : []);
    gates = Array.isArray(presented) ? copyWitnessGates(presented) : presented;
    floor = Math.max(policy.requireWitness ? 1 : 0,
      policy.minWitnesses,
      snapshot.requireWitness === true ? 1 : 0,
      Number.isSafeInteger(snapshot.minWitnesses)
        ? snapshot.minWitnesses : 0);
    const { requireWitness, minWitnesses, ...checkpointArgs } = snapshot;
    rest = checkpointArgs;
    if (Array.isArray(gates)) rest.witnessGates = gates;
  } catch {
    throw new TypeError('witness policy malformed');
  }
  if (!Array.isArray(gates) || gates.length < floor)
    throw new TypeError(
      'witness policy requires at least ' + floor + ' witness gate(s)');
  if (gates.length === 0) {
    const { witnessGate, witnessGates, ...checkpointArgs } = rest;
    return NotificationRecoveryAuditAnchor.createCheckpoint(checkpointArgs);
  }
  return createWitnessedCheckpoint(rest);
}

// Transition-side deployment wiring: a checkpoint transition is only
// as strong as its weaker endpoint, so the env witness policy binds
// both sides -- a bare endpoint is refused under ZION_REQUIRE_WITNESS
// instead of slipping through the transition path, and the quorum
// floor applies to previous and next alike. Without policy this is
// exactly verifyWitnessedCheckpointTransition.
export function verifyCheckpointTransitionWithEnvPolicy(
  previous, next, env = {}, opts = {},
) {
  const policy = witnessPolicyFromEnv(env);
  const snapshot = snapshotOpts(opts);
  if (!snapshot || callerPolicyMalformed(snapshot))
    return { valid: false, code: 'witness-policy-malformed' };
  const floor = Math.max(policy.requireWitness ? 1 : 0,
    snapshot.requireWitness === true ? 1 : 0,
    policy.minWitnesses,
    Number.isSafeInteger(snapshot.minWitnesses)
      ? snapshot.minWitnesses : 0);
  if (floor > 0) {
    for (const input of [previous, next]) {
      if (!hasWitness(input))
        return { valid: false, code: 'witness-required' };
    }
  }
  const quorum = Math.max(snapshot.quorum ?? 1, floor);
  return verifyWitnessedCheckpointTransition(
    previous, next, { ...snapshot, quorum });
}

// Verify a whole chain of witnessed checkpoints in order: every
// adjacent transition must verify, so a verifier holding the full
// envelope history detects a fork, rollback, or downgrade anywhere
// in the chain, not only at the endpoints. An empty or oversized
// chain fails closed; a single envelope verifies on its own.
// Tip pinning: a verified chain reports its tip (size, root and
// checkpoint hash) so callers can pin it and refuse a later chain
// that ends earlier or elsewhere -- anti-rollback across calls,
// not only within one chain.
function chainTip(envelope) {
  return {
    size: envelope.witness.size,
    root: envelope.witness.root,
    checkpointSha256: NotificationRecoveryAuditAnchor
      .checkpointSha256(envelope.checkpoint),
  };
}

// Pinned-tip anti-rollback: when the caller pins a previously
// verified tip, the presented chain must still contain that exact
// checkpoint (same hash, size and root); a chain that ends earlier,
// forks away, or never included the pinned checkpoint is refused
// even if internally consistent. Malformed pins fail closed.
function pinnedTipRefusal(envelopes, opts) {
  let pin;
  try {
    if (opts.pinnedTip === undefined) return null;
    const presented = opts.pinnedTip;
    if (!presented || typeof presented !== 'object' ||
        Array.isArray(presented))
      return { valid: false, code: 'witness-policy-malformed' };
    // Exact shape: extra pin content is presented policy no
    // signature covers, however hidden; only the tip fields the
    // chain itself reports may appear.
    if (!hasOnlyOwnKeys(presented,
        ['size', 'root', 'checkpointSha256']))
      return { valid: false, code: 'witness-policy-malformed' };
    // Snapshot the pin fields once: a swapping getter must not
    // present one (valid, non-matching) pin to validation and the
    // chain tip itself to the containment check below.
    pin = { size: presented.size, root: presented.root,
      checkpointSha256: presented.checkpointSha256 };
    if (!Number.isSafeInteger(pin.size) || pin.size < 0 ||
        !HASH_RE.test(pin.root ?? '') ||
        !HASH_RE.test(pin.checkpointSha256 ?? ''))
      return { valid: false, code: 'witness-policy-malformed' };
  } catch {
    // A throwing pinnedTip/pin getter is attacker input, never a
    // verifier crash on the anti-rollback path.
    return { valid: false, code: 'witness-policy-malformed' };
  }
  let found = false;
  try {
    found = envelopes.some((envelope) => envelope &&
      typeof envelope === 'object' && envelope.witness &&
      envelope.witness.size === pin.size &&
      envelope.witness.root === pin.root &&
      NotificationRecoveryAuditAnchor
        .checkpointSha256(envelope.checkpoint) ===
          pin.checkpointSha256);
  } catch {
    // A throwing witness/checkpoint getter is attacker input, never
    // a verifier crash on the pinned-tip path.
    return { valid: false, code: 'witness-chain-malformed' };
  }
  return found ? null
    : { valid: false, code: 'witness-chain-tip-mismatch' };
}

export function verifyWitnessedCheckpointChain(envelopes, opts = {}) {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    return { valid: false, code: 'witness-policy-malformed' };
  // Snapshot opts once, as in the transition path: every link and
  // the pinned tip are judged under the same presented policy.
  opts = snapshotOpts(opts);
  if (!opts) return { valid: false, code: 'witness-policy-malformed' };
  // Read length once: a throwing or swapping length getter is
  // attacker input and must neither crash the verifier nor grow
  // the chain past the cap between the check and the snapshot.
  let chainLength;
  try { chainLength = Array.isArray(envelopes) ? envelopes.length : 0; }
  catch { return { valid: false, code: 'witness-chain-malformed' }; }
  if (!Number.isSafeInteger(chainLength) || chainLength === 0 ||
      chainLength > 1024)
    return { valid: false, code: 'witness-chain-malformed' };
  // Exact shape: extra chain-array content is presented content
  // no signature covers, however hidden; only length, element
  // indices and the already index-copied iterator may appear.
  try {
    for (const key of Reflect.ownKeys(envelopes)) {
      if (key === 'length' || key === Symbol.iterator) continue;
      const index = typeof key === 'string' ? Number(key) : NaN;
      if (!Number.isSafeInteger(index) || index < 0 ||
          index >= chainLength || String(index) !== key)
        return { valid: false, code: 'witness-chain-malformed' };
    }
  } catch {
    return { valid: false, code: 'witness-chain-malformed' };
  }
  // Snapshot every envelope before the pin, duplicate, transition
  // and tip checks so all of them describe the same envelopes that
  // get verified; a swapping getter cannot present a pin-matching
  // or verified envelope and then report an unverified tip. A
  // non-envelope entry is malformed at its index, never skipped.
  const snapshots = [];
  for (let i = 0; i < chainLength; i += 1) {
    let input;
    try { input = envelopes[i]; } catch {
      return { valid: false, code: 'witness-chain-malformed', index: i };
    }
    const snapshot = snapshotEnvelope(input);
    if (!snapshot)
      return { valid: false, code: 'witness-chain-malformed', index: i };
    snapshots.push(snapshot);
  }
  envelopes = snapshots;
  const pinRefusal = pinnedTipRefusal(envelopes, opts);
  if (pinRefusal) return pinRefusal;
  // A repeated envelope pads chain length without advancing the log;
  // refuse duplicate checkpoint hashes anywhere in the chain.
  const seenHashes = new Set();
  for (let i = 0; i < envelopes.length; i += 1) {
    let hash;
    try {
      hash = NotificationRecoveryAuditAnchor
        .checkpointSha256(envelopes[i].checkpoint);
    } catch {
      return { valid: false, code: 'witness-chain-malformed', index: i };
    }
    if (seenHashes.has(hash))
      return { valid: false, code: 'witness-chain-duplicate', index: i };
    seenHashes.add(hash);
  }
  if (envelopes.length === 1) {
    const only = verifyWitnessedCheckpoint(envelopes[0], opts);
    if (!only.valid) return only;
    try {
      return { valid: true, code: 'witnessed-chain-verified', length: 1,
        tip: chainTip(envelopes[0]) };
    } catch {
      return { valid: false, code: 'witness-chain-malformed', index: 0 };
    }
  }
  for (let i = 1; i < envelopes.length; i += 1) {
    const step = verifyWitnessedCheckpointTransition(
      envelopes[i - 1], envelopes[i], opts);
    if (!step.valid) return { ...step, index: i };
  }
  try {
    return {
      valid: true, code: 'witnessed-chain-verified',
      length: envelopes.length,
      tip: chainTip(envelopes[envelopes.length - 1]),
    };
  } catch {
    // Getter turning hostile after the transitions verified must
    // not crash tip reporting on the anti-rollback path.
    return { valid: false, code: 'witness-chain-malformed',
      index: envelopes.length - 1 };
  }
}

// Chain-side deployment wiring: the env witness policy binds every
// envelope in the chain, not only the endpoints -- a bare or
// under-quorum link anywhere refuses the whole history under
// ZION_REQUIRE_WITNESS/ZION_MIN_WITNESSES, with its index. Without
// policy this is exactly verifyWitnessedCheckpointChain.
export function verifyCheckpointChainWithEnvPolicy(
  envelopes, env = {}, opts = {},
) {
  const policy = witnessPolicyFromEnv(env);
  const snapshot = snapshotOpts(opts);
  if (!snapshot || callerPolicyMalformed(snapshot))
    return { valid: false, code: 'witness-policy-malformed' };
  const floor = Math.max(policy.requireWitness ? 1 : 0,
    snapshot.requireWitness === true ? 1 : 0,
    policy.minWitnesses,
    Number.isSafeInteger(snapshot.minWitnesses)
      ? snapshot.minWitnesses : 0);
  if (floor > 0 && Array.isArray(envelopes)) {
    // A throwing index/length getter is attacker input: it cannot
    // prove the link is witnessed, so refuse fail-closed at its
    // index instead of crashing the verifier before the chain
    // snapshot below ever runs.
    let length;
    try { length = envelopes.length; } catch {
      return { valid: false, code: 'witness-chain-malformed', index: 0 };
    }
    // Enforce the chain cap before walking links: an oversized
    // presented length must not make the floor check read (and
    // run getters on) unbounded elements before the chain
    // snapshot below ever refuses it.
    if (!Number.isSafeInteger(length) || length > 1024)
      return { valid: false, code: 'witness-chain-malformed' };
    for (let i = 0; i < length; i += 1) {
      let input;
      try { input = envelopes[i]; } catch {
        return { valid: false, code: 'witness-chain-malformed', index: i };
      }
      if (!hasWitness(input))
        return { valid: false, code: 'witness-required', index: i };
    }
  }
  const quorum = Math.max(snapshot.quorum ?? 1, floor);
  return verifyWitnessedCheckpointChain(envelopes, { ...snapshot, quorum });
}
