import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { FileStorageAuditStateStore } from '../src/storage-audit-state-store.js';

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'zion-audit-state-'));
  t.after(() => rmSync(dir, { recursive:true, force:true }));
  return join(dir, 'nested', 'audit-state.json');
}
test('durable audit state round-trips through an atomic snapshot', t => {
  const path = fixture(t), store = new FileStorageAuditStateStore(path);
  assert.deepEqual(store.load(), { pending:[], consumed:[] });
  const state = { pending:[{ id:'a'.repeat(32), peerNodeId:'b'.repeat(64), issuedAt:100, expiresAt:123,
    challenge:{ version:1, challengeId:'a'.repeat(32), root:'d'.repeat(64), byteLength:512, leafSize:512, leafCount:1, indices:[0] } }],
    consumed:[['c'.repeat(32),456]] };
  store.save(state);
  assert.deepEqual(new FileStorageAuditStateStore(path).load(), state);
});
test('rejects corrupted snapshots instead of silently resetting replay state', t => {
  const path = fixture(t), store = new FileStorageAuditStateStore(path);
  store.save({ pending:[], consumed:[] });
  writeFileSync(path, '{"version":1,"state":{"pending":[],"consumed":[]},"checksum":"bad"}');
  assert.throws(() => store.load(), { code:'ZION_AUDIT_STATE_CORRUPT' });
});
test('rejects oversized snapshots on read and write', t => {
  const path = fixture(t), store = new FileStorageAuditStateStore(path, { maxBytes:1024 });
  const many = Array.from({ length:40 }, (_, i) => [i.toString(16).padStart(32, '0'), 456]);
  assert.throws(() => store.save({ pending:[], consumed:many }), { code:'ZION_AUDIT_STATE_TOO_LARGE' });
  mkdirSync(dirname(path), { recursive:true });
  writeFileSync(path, 'x'.repeat(1025));
  assert.throws(() => store.load(), { code:'ZION_AUDIT_STATE_TOO_LARGE' });
});

test('save rejects state that load or restart would reject as corrupt', t => {
  const path = fixture(t), store = new FileStorageAuditStateStore(path);
  const good = { pending:[], consumed:[['c'.repeat(32),456]] };
  store.save(good);
  const challenge = { version:1, challengeId:'a'.repeat(32), root:'d'.repeat(64), byteLength:512, leafSize:512, leafCount:1, indices:[0] };
  const pending = { id:'a'.repeat(32), peerNodeId:'b'.repeat(64), issuedAt:100, expiresAt:123, challenge };
  // Reproduced before the fix: each of these persisted successfully and then
  // bricked the anti-replay state on the next load/restart.
  const invalid = [
    { pending:Array(1_000_001).fill(null), consumed:[] },
    { pending:[], consumed:[['c'.repeat(32),1],['c'.repeat(32),2]] },
    { pending:[pending], consumed:[['a'.repeat(32),456]] },
    { pending:[{ ...pending, admin:true }], consumed:[] },
    { pending:[{ ...pending, challenge:{ ...challenge, challengeId:'e'.repeat(32) } }], consumed:[] },
    { pending:[{ ...pending, challenge:{ ...challenge, indices:[1] } }], consumed:[] },
    { pending:[], consumed:[['not-an-id',456]] },
    { pending:[], consumed:[['c'.repeat(32), Number.NaN]] },
  ];
  for (const state of invalid) assert.throws(() => store.save(state), TypeError);
  assert.deepEqual(store.load(), good);
});

test('audit state store refuses extra presented option fields', () => {
  const hidden = {};
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ bogus: 1 }, hidden, { [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new FileStorageAuditStateStore('/tmp/zion-x', options),
      /Unknown audit state store option/);
  }
});
