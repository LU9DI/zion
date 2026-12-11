import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { readBoundedFile } from '../src/bounded-file-read.js';
import { EncryptedChunkStore } from '../src/crypto-store.js';
import { SocialMessageInbox } from '../src/social-message-inbox.js';
import { SocialIdentityDirectory } from '../src/social-identity-directory.js';

test('B5: bounded read returns files at the ceiling and refuses larger ones before parsing', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'zion-bounded-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'data.bin');
  await writeFile(file, Buffer.alloc(1024, 7));
  assert.equal((await readBoundedFile(file, 1024)).length, 1024);
  await assert.rejects(readBoundedFile(file, 1023), error => error.code === 'REA_FILE_TOO_LARGE');
  await assert.rejects(readBoundedFile(dir, 1024), /not a regular file/);
});

test('B5: crypto store refuses an oversized planted chunk file at read time', async t => {
  const root = await mkdtemp(join(tmpdir(), 'zion-bounded-crypto-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = new EncryptedChunkStore(root, randomBytes(32), { maxChunkBytes: 64, maxStorageBytes: 4096 });
  await store.init();
  const ref = await store.put(Buffer.alloc(10, 1));
  await writeFile(store.chunkPath(ref.id), Buffer.alloc(64 + 33 + 5000, 2));
  await assert.rejects(store.get(ref.id), error => error.code === 'REA_FILE_TOO_LARGE');
});

test('B5: inbox refuses an oversized store file and an over-count record list on load', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'zion-bounded-inbox-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const filePath = join(dir, 'inbox.json');
  await writeFile(filePath, JSON.stringify({ schema: 1, records: [], padding: 'x'.repeat(200_000) }));
  const inbox = new SocialMessageInbox({ filePath, maxBytes: 96 * 1024 });
  await assert.rejects(inbox.init(), /read ceiling/);

  const record = { queueId: 'a'.repeat(32), queuedAt: 1000, envelope: { version: 1, id: 'm', senderId: 'alice', recipientId: 'bob', createdAt: 1000, ciphertext: 'c', signature: 's' } };
  await writeFile(filePath, JSON.stringify({ schema: 1, records: [record, record, record] }));
  const capped = new SocialMessageInbox({ filePath, now: () => 1000, maxMessages: 2 });
  await assert.rejects(capped.init(), /record limit exceeded/);
});

test('B5: identity directory refuses an oversized store file on load', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'zion-bounded-directory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const filePath = join(dir, 'profiles.json');
  await mkdir(dir, { recursive: true });
  await writeFile(filePath, JSON.stringify({ schema: 1, profiles: [], padding: 'x'.repeat(5000) }));
  const directory = new SocialIdentityDirectory({ filePath, maxFileBytes: 1024 });
  await assert.rejects(directory.init(), /read ceiling/);
});
