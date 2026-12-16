import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { collectOptState, createOptStateAutosaver, loadOptState }
  from '../src/opt-state-store.js';
import { FairResourceManager } from '../src/fair-resource-manager.js';

// Cycle 13: autosaver wired to live verifier + fair manager.
test('opt wiring: collect/autosave snapshots newest live state', async (t) => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-opt-wiring-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const revoked = [];
  const verifier = { exportRevocations: () => [...revoked].sort() };
  const fair = new FairResourceManager({ capacityBytes: 100 * 1024 * 1024 });
  fair.registerUser('alice');

  assert.deepEqual(collectOptState({}),
    { revocations: [], fair: { schema: 1, users: [] } });
  assert.throws(() => collectOptState({ verifier: {} }),
    /exportRevocations/);
  assert.throws(() => createOptStateAutosaver(
    { filePath: path.join(root, 'x.json'), fairManager: {} }), /exportState/);

  const file = path.join(root, 'opt-state.json');
  const saver = createOptStateAutosaver(
    { filePath: file, verifier, fairManager: fair, debounceMs: 60_000, maxWaitMs: 60_000 });
  saver.markDirty();
  revoked.push('a'.repeat(64)); // mutation after mark, before flush
  fair.registerUser('bob');
  await saver.flush();
  const loaded = await loadOptState(file);
  assert.deepEqual(loaded.revocations, ['a'.repeat(64)]);
  assert.equal(loaded.fair.users.length, 2);
  await saver.close();
  console.log(`opt wiring: revocations=${loaded.revocations.length} ` +
    `fairUsers=${loaded.fair.users.length} writes=${saver.stats.writes}`);
});
