import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialMessageInbox } from '../src/social-message-inbox.js';
const env = (id, recipientId='bob', senderId='alice') => ({version:1,id,senderId,recipientId,createdAt:1000,ciphertext:'c',signature:'s'});
async function fx(t, options={}) {
  const dir = await mkdtemp(join(tmpdir(),'zion-inbox-tomb-')); t.after(()=>rm(dir,{recursive:true,force:true}));
  const filePath = join(dir,'inbox.json');
  return { filePath, inbox: new SocialMessageInbox({filePath, now:()=>1000, ttlMs:10000, ...options}) };
}
test('seed refuses revoked sender/recipient pre-slot, default off unchanged', async t => {
  const { inbox } = await fx(t, { revokedIdentityIds: ['mallory'] });
  await assert.rejects(inbox.enqueue(env('a','bob','mallory')), e=>e.message==='sender_forbidden'&&e.statusCode===403);
  await assert.rejects(inbox.enqueue(env('b','mallory')), e=>e.message==='recipient_forbidden'&&e.statusCode===403);
  assert.equal((await inbox.stats()).messages, 0);
  assert.equal((await inbox.enqueue(env('c'))).accepted, true);
  const plain = await fx(t); assert.equal((await plain.inbox.enqueue(env('d','bob','mallory'))).accepted, true);
});
test('restart with seed purges persisted revoked envelopes from disk', async t => {
  const { filePath, inbox } = await fx(t);
  await inbox.enqueue(env('keep')); await inbox.enqueue(env('drop-s','bob','mallory')); await inbox.enqueue(env('drop-r','mallory'));
  const restarted = new SocialMessageInbox({filePath, now:()=>1000, ttlMs:10000, revokedIdentityIds:['mallory']});
  assert.deepEqual((await restarted.list('bob')).map(r=>r.envelope.id), ['keep']);
  assert.equal((await restarted.list('mallory')).length, 0);
  assert.equal(JSON.parse(await readFile(filePath,'utf8')).records.length, 1);
});
test('live Set add hides, purges on next mutation, blocks re-enqueue incl duplicate', async t => {
  const live = new Set(); const { filePath, inbox } = await fx(t, { revokedIdentityIds: live });
  await inbox.enqueue(env('one'));
  live.add('alice');
  assert.equal((await inbox.list('bob')).length, 0);
  await assert.rejects(inbox.enqueue(env('one')), /sender_forbidden/);
  await inbox.enqueue(env('two','bob','carol'));
  assert.equal(JSON.parse(await readFile(filePath,'utf8')).records.length, 1);
  assert.deepEqual((await inbox.list('bob')).map(r=>r.envelope.id), ['two']);
});
test('invalid seeds fail closed at construction; array is snapshot', async t => {
  const { filePath, inbox } = await fx(t);
  for (const bad of ['mallory', 42, [''], ['x'.repeat(129)], ['a\nb'], Array(4097).fill('x'), new Set([1])])
    assert.throws(()=>new SocialMessageInbox({filePath, revokedIdentityIds:bad}), /revokedIdentityIds/);
  const arr=['mallory']; const snap=new SocialMessageInbox({filePath, now:()=>1000, ttlMs:10000, revokedIdentityIds:arr});
  arr.length=0; await assert.rejects(snap.enqueue(env('z','bob','mallory')), /sender_forbidden/);
  assert.equal((await inbox.stats()).messages, 0);
});
