import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { GossipRelay } from '../src/gossip-relay.js';

// Strict v1 conformance + public vector for signed gossip:
// docs/PROTOCOL_IMMUTABILITY.md section 4 (Ed25519 origin signature,
// unknown fields rejected) and section 6 (conformance vectors), plus
// pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17. The seed in the vector
// file is a public test-only value.
const vector = JSON.parse(readFileSync(new URL('../docs/gossip-event-v1-test-vectors.json', import.meta.url), 'utf8'));
const relayAt = () => new GossipRelay({ now: () => vector.event.createdAt + 1000 });

test('gossip event v1 vector reproduces and is accepted with hop decrement', () => {
  const { event } = vector;
  assert.equal(createHash('sha256').update(vector.canonicalBody).digest('hex'), event.eventId);
  assert.equal(verify(null, Buffer.from(vector.canonicalBody), event.originPublicKeyPem,
    Buffer.from(event.originSignature, 'base64')), true);
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(vector.originSeedHex, 'hex')]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const identity = {
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    nodeId: createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
  };
  const reproduced = new GossipRelay({ now: () => event.createdAt })
    .create({ identity, type: event.type, chunkId: event.chunkId, ttlMs: event.ttlMs, hopsRemaining: event.hopsRemaining });
  assert.deepEqual({ ...reproduced }, event);
  const accepted = relayAt().accept(event);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.forward.hopsRemaining, event.hopsRemaining - 1);
});

test('strict conformance rejects non-canonical encodings and non-Ed25519 origins', () => {
  const { event } = vector;
  for (const bad of [
    { ...event, originSignature: `${event.originSignature.replace(/=+$/, '')} \n` },
    { ...event, originSignature: 'A'.repeat(500) },
    { ...event, originPublicKeyPem: `${'\n'.repeat(7000)}${event.originPublicKeyPem}` },
    { ...event, unknown: true },
  ]) {
    assert.equal(relayAt().accept(bad).accepted, false);
  }
  // An EC origin whose ID and signature are internally consistent is still
  // not a v1 gossip origin.
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const originId = createHash('sha256').update(ec.publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  const body = { originId, type: 'peer-seen', createdAt: event.createdAt, ttlMs: 5000 };
  const canonical = `{${Object.keys(body).sort().map(k => `${JSON.stringify(k)}:${JSON.stringify(body[k])}`).join(',')}}`;
  const ecEvent = {
    ...body,
    eventId: createHash('sha256').update(canonical).digest('hex'),
    hopsRemaining: 3,
    originPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }),
    originSignature: sign(null, Buffer.from(canonical), ec.privateKey).toString('base64'),
  };
  assert.equal(relayAt().accept(ecEvent).accepted, false);
});

test('seeded adversarial mutations of the gossip event are never accepted', () => {
  const { event } = vector;
  let state = 0x2545f491;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  const fields = Object.keys(event);
  for (let i = 0; i < 300; i += 1) {
    const mutated = { ...event };
    const field = fields[next() % fields.length];
    const value = mutated[field];
    if (typeof value === 'string' && value.length > 0) {
      const at = next() % value.length;
      mutated[field] = value.slice(0, at) + (value[at] === 'A' ? 'B' : 'A') + value.slice(at + 1);
    } else if (typeof value === 'number') {
      mutated[field] = value + 1 + (next() % 1000);
    }
    // hopsRemaining is unsigned forwarding metadata: a mutated-but-in-range
    // hop count is the one mutation a relay may legitimately accept.
    if (field === 'hopsRemaining' && mutated.hopsRemaining <= 16) continue;
    assert.equal(relayAt().accept(mutated).accepted, false, `mutation ${i} on ${field}`);
  }
});
