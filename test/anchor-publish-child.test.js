import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const script = resolve('scripts/anchor-publish-child.js');
const run = args => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });

test('anchor publish child rejects non-canonical checkpoint and unbounded timeout', () => {
  const checkpoint = Buffer.from(JSON.stringify({ schemaVersion: 1 })).toString('base64');
  for (const args of [
    ['/tmp/anchor.json', '!!!', '3000'],
    ['/tmp/anchor.json', checkpoint, '999999'],
    ['/tmp/anchor.json', checkpoint, '3000', 'extra'],
    ['/tmp/anchor.json', Buffer.from('[]').toString('base64'), '3000'],
    ...['0x10', '1e3', ' 3000', '+3000', '03000'].map(timeout => ['/tmp/no-such-dir-r7/anchor.json', checkpoint, timeout]),
  ]) {
    const result = run(args);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /Usage:/);
  }
});
