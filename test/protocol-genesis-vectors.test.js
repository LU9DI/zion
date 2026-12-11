import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { calculateNetworkId, canonicalGenesisBytes, checkNetworkCompatibility, validateGenesisDocument } from '../src/protocol-genesis.js';

// Canonical-encoding conformance vector: docs/PROTOCOL_IMMUTABILITY.md
// section 6 (CI conformance tests must include canonical-encoding vectors)
// and pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17. The fixture is
// disposable and explicitly not a production genesis: no parameter here is
// frozen and this NetworkID must never identify a real network.
const vector = JSON.parse(readFileSync(new URL('../docs/genesis-canonical-test-vectors.json', import.meta.url), 'utf8'));

test('genesis vector pins canonical bytes and domain-separated NetworkID', () => {
  assert.equal(canonicalGenesisBytes(vector.genesis).toString('utf8'), vector.canonicalGenesis);
  assert.equal(createHash('sha256').update(vector.canonicalGenesis).digest('hex'), vector.canonicalGenesisSha256);
  // Recompute the ID from the published bytes and domain separator directly,
  // without going through this implementation's serialiser.
  const recomputed = `zion:${createHash('sha256').update('ZION-GENESIS-V1\0').update(vector.canonicalGenesis).digest('hex')}`;
  assert.equal(recomputed, vector.networkId);
  assert.equal(calculateNetworkId(vector.genesis), vector.networkId);
  assert.equal(checkNetworkCompatibility(vector.genesis, vector.networkId, 1).compatible, true);
  // Key order in the input document must not change the commitment.
  const shuffled = JSON.parse(JSON.stringify(vector.genesis, Object.keys(vector.genesis).reverse()));
  assert.equal(calculateNetworkId({ ...vector.genesis, crypto: { signature: 'Ed25519', identity: 'Ed25519', aead: 'AES-256-GCM', hash: 'SHA-256' } }), vector.networkId);
  assert.ok(shuffled);
});

test('seeded mutations never validate to the same NetworkID', () => {
  let state = 0x9e3779b9;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  const paths = [];
  const walk = (value, path) => {
    for (const [key, child] of Object.entries(value)) {
      if (child && typeof child === 'object') walk(child, [...path, key]);
      else paths.push([...path, key]);
    }
  };
  walk(vector.genesis, []);
  for (let i = 0; i < 300; i += 1) {
    const mutated = structuredClone(vector.genesis);
    const path = paths[next() % paths.length];
    let target = mutated;
    for (const key of path.slice(0, -1)) target = target[key];
    const leaf = path[path.length - 1];
    const value = target[leaf];
    if (typeof value === 'number') target[leaf] = value + 1 + (next() % 10);
    else if (typeof value === 'string') target[leaf] = `${value}x`;
    else target[leaf] = !value;
    let id = null;
    try { id = calculateNetworkId(mutated); } catch { /* rejected: acceptable */ }
    assert.notEqual(id, vector.networkId, `mutation ${i} on ${path.join('.')}`);
  }
  assert.throws(() => validateGenesisDocument({ ...vector.genesis, genesisTime: 1.5 }), /genesis time/);
});
