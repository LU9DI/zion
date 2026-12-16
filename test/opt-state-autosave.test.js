import test from 'node:test';
import assert from 'node:assert/strict';
import { access, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { loadOptState, OptStateAutosaver } from '../src/opt-state-store.js';

// Optimization cycle 10: autosave coalescing for opt state.
const payload = n => ({
  revocations: Array.from({ length: n },
    (_, i) => i.toString(16).padStart(64, '0')),
  fair: { schema: 1, users: [] },
});

test('opt autosave: 100 marks coalesce to 1 write, errors retry', async (t) => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-opt-autosave-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'opt-state.json');
  // Control: no autosaver, no file.
  await assert.rejects(access(file), /ENOENT/);
  assert.throws(() => new OptStateAutosaver({ filePath: file }),
    /invalid opt state autosaver/);
  assert.throws(() => new OptStateAutosaver(
    { filePath: file, collect: () => payload(0), debounceMs: 10, maxWaitMs: 5 }),
    /invalid opt state autosaver/);

  let n = 0;
  const saver = new OptStateAutosaver(
    { filePath: file, collect: () => payload(n), debounceMs: 60_000, maxWaitMs: 60_000 });
  for (let i = 1; i <= 100; i++) { n = i; saver.markDirty(); }
  assert.equal(saver.stats.writes, 0);
  await saver.flush();
  assert.equal(saver.stats.marks, 100);
  assert.equal(saver.stats.writes, 1); // baseline manual: 100 saves
  assert.equal((await loadOptState(file)).revocations.length, 100);
  await saver.flush(); // clean: no extra write
  assert.equal(saver.stats.writes, 1);

  // Mark during an in-flight write => exactly one follow-up, newest wins.
  n = 101; saver.markDirty();
  const flushing = saver.flush();
  n = 102; saver.markDirty();
  await flushing;
  assert.equal(saver.stats.writes, 3);
  assert.equal((await loadOptState(file)).revocations.length, 102);
  await saver.close();
  assert.throws(() => saver.markDirty(), /closed/);

  // Timer path fires on its own after the debounce.
  const timerFile = path.join(root, 'timer.json');
  const timed = new OptStateAutosaver(
    { filePath: timerFile, collect: () => payload(7), debounceMs: 15 });
  timed.markDirty();
  await new Promise(resolve => setTimeout(resolve, 120));
  assert.equal(timed.stats.writes, 1);
  assert.equal((await loadOptState(timerFile)).revocations.length, 7);
  await timed.close();

  // collect failure: flush rejects, previous file intact, dirty kept,
  // retry after fixing collect succeeds.
  let broken = true;
  const errors = [];
  const flaky = new OptStateAutosaver({ filePath: timerFile,
    collect: () => { if (broken) throw new Error('collect boom'); return payload(9); },
    debounceMs: 15, onError: e => errors.push(e.message) });
  flaky.markDirty();
  await new Promise(resolve => setTimeout(resolve, 120)); // timer-path error
  assert.deepEqual(errors, ['collect boom']);
  assert.equal(flaky.stats.dirty, true);
  assert.equal(flaky.stats.failures, 1);
  assert.match(flaky.stats.lastError, /collect boom/);
  assert.equal((await loadOptState(timerFile)).revocations.length, 7);
  await assert.rejects(flaky.flush(), /collect boom/);
  broken = false;
  await flaky.flush();
  assert.equal(flaky.stats.dirty, false);
  assert.equal((await loadOptState(timerFile)).revocations.length, 9);
  console.log(`opt autosave: marks=100 writes=1 coalesced=99 ` +
    `followUpWrites=${saver.stats.writes} failures=${flaky.stats.failures}`);
  await flaky.close();
});
