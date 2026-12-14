import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialMessageInbox } from '../src/social-message-inbox.js';

async function fixture(options = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-social-inbox-'));
  const filePath = join(dir, 'inbox.json');
  const inbox = new SocialMessageInbox({ filePath, ...options });
  await inbox.init();
  return { dir, filePath, inbox };
}
function envelope(id, recipientId = 'bob', senderId = 'alice', createdAt = 1_000) {
  return { version: 1, id, senderId, recipientId, createdAt, ciphertext: 'ciphertext-only', signature: 'signature' };
}

test('encrypted envelope persists across inbox restart and is scoped to recipient', async t => {
  let now = 1_000;
  const f = await fixture({ now: () => now, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  const result = await f.inbox.enqueue(envelope('msg-1'));
  assert.equal(result.accepted, true);
  assert.equal(result.duplicate, false);
  const saved = JSON.parse(await readFile(f.filePath, 'utf8'));
  assert.equal(JSON.stringify(saved).includes('plaintext'), false);
  const restarted = new SocialMessageInbox({ filePath: f.filePath, now: () => now, ttlMs: 10_000 });
  assert.equal((await restarted.list('bob')).length, 1);
  assert.equal((await restarted.list('mallory')).length, 0);
});

test('enqueue is idempotent by sender and message id', async t => {
  const f = await fixture({ now: () => 1_000, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  assert.equal((await f.inbox.enqueue(envelope('same'))).duplicate, false);
  assert.equal((await f.inbox.enqueue(envelope('same'))).duplicate, true);
  assert.equal((await f.inbox.stats()).messages, 1);
});

test('recipient quota and global quota reject overflow without losing queued messages', async t => {
  const f = await fixture({ now: () => 1_000, ttlMs: 10_000, maxMessages: 2, maxPerRecipient: 1 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await f.inbox.enqueue(envelope('one'));
  await assert.rejects(f.inbox.enqueue(envelope('two')), /recipient inbox capacity/);
  await f.inbox.enqueue(envelope('three', 'carol'));
  await assert.rejects(f.inbox.enqueue(envelope('four', 'dave')), /inbox capacity/);
  assert.equal((await f.inbox.stats()).messages, 2);
});

test('acknowledgement removes only matching recipient queue entries', async t => {
  const f = await fixture({ now: () => 1_000, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await f.inbox.enqueue(envelope('one'));
  await f.inbox.enqueue(envelope('two', 'carol'));
  const [entry] = await f.inbox.list('bob');
  assert.deepEqual(await f.inbox.acknowledge('bob', [entry.queueId]), { acknowledged: 1 });
  assert.equal((await f.inbox.list('bob')).length, 0);
  assert.equal((await f.inbox.list('carol')).length, 1);
});

test('invalid, oversized, and stale envelopes are rejected', async t => {
  const f = await fixture({ now: () => 20_000, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await assert.rejects(f.inbox.enqueue(envelope('old', 'bob', 'alice', 1_000)), /timestamp/);
  await assert.rejects(f.inbox.enqueue({ ...envelope('bad', 'bob', 'alice', 20_000), version: 3 }), /version/);
  // Version 2 (hybrid KEM) envelopes are stored opaquely under the same bounds.
  assert.equal((await f.inbox.enqueue({ ...envelope('hybrid', 'bob', 'alice', 20_000), version: 2 })).accepted, true);
  await assert.rejects(f.inbox.enqueue(envelope('huge', 'bob', 'alice', 20_000) && { ...envelope('huge', 'bob', 'alice', 20_000), ciphertext: 'x'.repeat(92_000), signature: 's'.repeat(8_000) }), /maximum size/);
});

test('expired records are pruned on restart rather than poisoning the whole inbox', async t => {
  let now = 1_000;
  const f = await fixture({ now: () => now, ttlMs: 100 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await f.inbox.enqueue(envelope('expiring'));
  now = 2_000;
  const restarted = new SocialMessageInbox({ filePath: f.filePath, now: () => now, ttlMs: 100 });
  assert.equal((await restarted.list('bob')).length, 0);
});

test('M3: list does not rewrite the store file and byte accounting matches the persisted size', async t => {
  const { stat } = await import('node:fs/promises');
  let now = 1_000;
  const f = await fixture({ now: () => now, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await f.inbox.enqueue(envelope('one'));
  await f.inbox.enqueue(envelope('two', 'carol'));
  const stats = await f.inbox.stats();
  assert.equal(stats.bytes, (await stat(f.filePath)).size, 'incremental accounting must equal serialized size');
  assert.equal(stats.recipients, 2);
  const before = await stat(f.filePath);
  now = 2_000;
  assert.equal((await f.inbox.list('bob')).length, 1);
  assert.equal((await f.inbox.list('carol')).length, 1);
  const after = await stat(f.filePath);
  assert.equal(after.mtimeMs, before.mtimeMs, 'list must not persist');
  assert.equal(after.size, before.size);
  // Duplicate and quota accounting stay correct after acknowledgement frees space.
  const [entry] = await f.inbox.list('bob');
  await f.inbox.acknowledge('bob', [entry.queueId]);
  assert.equal((await f.inbox.stats()).bytes, (await stat(f.filePath)).size);
  assert.equal((await f.inbox.enqueue(envelope('one'))).duplicate, false, 'acknowledged envelope can be queued again');
});

test('persisted store with unknown fields fails closed on load', async t => {
  const { writeFile } = await import('node:fs/promises');
  const f = await fixture({ now: () => 1_000, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await f.inbox.enqueue(envelope('one'));
  const saved = JSON.parse(await readFile(f.filePath, 'utf8'));
  await writeFile(f.filePath, JSON.stringify({ ...saved, admin: true }));
  await assert.rejects(new SocialMessageInbox({ filePath: f.filePath, now: () => 1_000, ttlMs: 10_000 }).init(), /invalid inbox store schema/);
  saved.records[0].admin = true;
  await writeFile(f.filePath, JSON.stringify(saved));
  await assert.rejects(new SocialMessageInbox({ filePath: f.filePath, now: () => 1_000, ttlMs: 10_000 }).init(), /invalid inbox record/);
});

test('bad clock fails closed instead of persisting a queuedAt load rejects or pruning everything', async t => {
  const f = await fixture({ now: () => 1_000, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  await f.inbox.enqueue(envelope('kept'));
  const before = await readFile(f.filePath, 'utf8');
  for (const bad of [Number.NaN, 1.5, -1, Number.MAX_SAFE_INTEGER + 1, Number.POSITIVE_INFINITY]) {
    const broken = new SocialMessageInbox({ filePath: f.filePath, now: () => bad, ttlMs: 10_000 });
    await assert.rejects(broken.enqueue(envelope('lost')), /Invalid inbox clock timestamp/);
    await assert.rejects(broken.list('bob'), /Invalid inbox clock timestamp/);
    assert.equal(await readFile(f.filePath, 'utf8'), before, 'bad clock must not rewrite or prune the store');
  }
  // The queued message survives and the inbox still loads with a sane clock.
  const restarted = new SocialMessageInbox({ filePath: f.filePath, now: () => 1_000, ttlMs: 10_000 });
  assert.equal((await restarted.list('bob')).length, 1);
  // A clock that turns bad after init also fails the write, keeping prior state.
  let now = 1_000;
  const live = new SocialMessageInbox({ filePath: f.filePath, now: () => now, ttlMs: 10_000 });
  await live.init();
  now = Number.NaN;
  await assert.rejects(live.enqueue(envelope('second')), /Invalid inbox clock timestamp/);
  assert.equal(await readFile(f.filePath, 'utf8'), before);
});

test('inbox limits have ceilings and opaque envelope extras are bounded before serialising', async t => {
  const f = await fixture({ now: () => 20_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  for (const bad of [{ ttlMs: 90 * 24 * 60 * 60 * 1000 + 1 }, { maxMessages: 1_000_001 },
    { maxPerRecipient: 1_000_001 }, { maxBytes: 1024 * 1024 * 1024 + 1 }]) {
    assert.throws(() => new SocialMessageInbox({ filePath: f.filePath, ...bad }), /invalid inbox limits/);
  }
  // A huge string hiding in an opaque extra field is rejected by total size,
  // not after an unbounded JSON.stringify of it.
  await assert.rejects(f.inbox.enqueue({ ...envelope('extra', 'bob', 'alice', 20_000), blob: 'x'.repeat(200_000) }),
    /maximum size/);
  let deep = { v: 1 }; for (let i = 0; i < 200; i++) deep = { next: deep };
  await assert.rejects(f.inbox.enqueue({ ...envelope('deep', 'bob', 'alice', 20_000), extra: deep }),
    /maximum nesting depth/);
  const cyclic = { ...envelope('cyclic', 'bob', 'alice', 20_000) }; cyclic.self = cyclic;
  await assert.rejects(f.inbox.enqueue(cyclic), /maximum nesting depth/);
  await assert.rejects(f.inbox.enqueue({ ...envelope('wide', 'bob', 'alice', 20_000),
    extra: Array.from({ length: 100_001 }, (_, i) => i) }), /maximum node count/);
  assert.equal((await f.inbox.stats()).messages, 0, 'rejected envelopes must not be queued');
  // Legitimate opaque protocol extras still queue.
  const ok = await f.inbox.enqueue({ ...envelope('ok', 'bob', 'alice', 20_000), salt: 'c2FsdA==', nonce: 'bm9uY2U=', tag: 'dGFn' });
  assert.equal(ok.accepted, true);
});

test('envelope hidden or symbol fields are refused, not silently dropped', async t => {
  const f = await fixture({ now: () => 1_000, ttlMs: 10_000 });
  t.after(() => rm(f.dir, { recursive: true, force: true }));
  const hidden = envelope('hidden');
  Object.defineProperty(hidden, 'extra', { value: 'x', enumerable: false });
  await assert.rejects(f.inbox.enqueue(hidden), /hidden extra fields/);
  const symbol = envelope('symbol');
  symbol[Symbol('extra')] = 'x';
  await assert.rejects(f.inbox.enqueue(symbol), /hidden extra fields/);
  const nested = envelope('nested');
  nested.meta = {};
  Object.defineProperty(nested.meta, 'extra', { value: 'x', enumerable: false });
  await assert.rejects(f.inbox.enqueue(nested), /hidden extra fields/);
  const arrayExtra = envelope('array');
  arrayExtra.tags = ['a'];
  arrayExtra.tags.extra = 'x';
  await assert.rejects(f.inbox.enqueue(arrayExtra), /hidden extra fields/);
  assert.equal((await f.inbox.enqueue(envelope('clean'))).accepted, true);
});

test('social message inbox refuses extra presented option fields', () => {
  const base = { filePath: '/tmp/inbox.json' };
  const hidden = { ...base };
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new SocialMessageInbox(options), /Unknown social message inbox option/);
  }
});
