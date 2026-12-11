import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const script = resolve('scripts/create-release-manifest.js');
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'zion-release-manifest-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keys = generateKeyPairSync('ed25519');
  const keyPath = join(dir, 'key.pem');
  writeFileSync(keyPath, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(join(dir, 'app.js'), 'console.log("zion");\n');
  const run = (args = ['1.0.0', 'app.js']) => spawnSync(process.execPath, [script, ...args], {
    cwd: dir, encoding: 'utf8', env: { ...process.env, ZION_RELEASE_SIGNING_KEY: keyPath },
  });
  return { dir, keyPath, run };
}

test('release manifest script signs regular files and refuses overwrite', t => {
  const { dir, run } = fixture(t);
  const first = run();
  assert.equal(first.status, 0, first.stderr);
  const manifestPath = join(dir, 'zion-release-manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  assert.equal(manifest.releaseVersion, '1.0.0');
  assert.equal(manifest.files[0].path, 'app.js');
  const second = run();
  assert.notEqual(second.status, 0);
  assert.equal(JSON.parse(readFileSync(manifestPath, 'utf8')).signature, manifest.signature);
});

test('release manifest script rejects symlinked release files', t => {
  const { dir, run } = fixture(t);
  symlinkSync(join(dir, 'app.js'), join(dir, 'link.js'));
  const result = run(['1.0.0', 'link.js']);
  assert.notEqual(result.status, 0);
  assert.equal(existsSync(join(dir, 'zion-release-manifest.json')), false);
});
