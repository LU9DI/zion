// Protocolo test-speed (tools/test-speed/, Python stdlib): roda a suíte
// Python dentro do `npm test` para o CI existente cobri-la sem tocar em
// .github/workflows. Regra central (Lucas, 2026-12-19): triagem/smoke
// credita 0h sempre; só o agregador de janela canary válida soma horas,
// e só com o gate estrutural aberto (hoje BLOCKED, canary 0/72h).
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.join(
  path.dirname(fileURLToPath(import.meta.url)), '..', 'tools', 'test-speed');

test('test-speed: suíte Python passa (triagem 0h, gate BLOCKED)', () => {
  const r = spawnSync('python3', ['-m', 'unittest', '-v'], {
    cwd: dir, encoding: 'utf8', timeout: 60_000,
  });
  assert.equal(r.status, 0, `python3 -m unittest falhou:\n${r.stderr}\n${r.stdout}`);
  assert.match(r.stderr, /Ran \d+ tests/);
  assert.match(r.stderr, /\bOK\b/);
});
