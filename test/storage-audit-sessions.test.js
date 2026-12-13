import test from 'node:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FileStorageAuditStateStore } from '../src/storage-audit-state-store.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { createStorageCommitment, answerStorageChallenge } from '../src/storage-challenge.js';
import { StorageAuditSessions, signStorageAuditResponse, verifyStorageAuditChallenge } from '../src/storage-audit-sessions.js';

function identity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type:'spki', format:'pem' });
  return { publicKeyPem, privateKey, nodeId:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex') };
}
test('storage audit binds challenge and response signatures to identities and consumes proof once', () => {
  const auditor = identity(), peer = identity(), data = Buffer.alloc(9000, 31);
  const sessions = new StorageAuditSessions({ auditorIdentity:auditor, isTrustedPeer:id=>id===peer.nodeId });
  const envelope = sessions.issue({ commitment:createStorageCommitment(data,{leafSize:512}), peerNodeId:peer.nodeId, sampleCount:4 });
  assert.equal(verifyStorageAuditChallenge(envelope,{isTrustedAuditor:id=>id===auditor.nodeId}).ok,true);
  const response = answerStorageChallenge(data,envelope.challenge);
  const signedResponse = signStorageAuditResponse({response,peerIdentity:peer});
  const result = sessions.verify({envelope,signedResponse});
  assert.equal(result.ok,true);
  assert.equal(result.verifiedSamples,4);
  assert.equal(sessions.pendingCount,0);
  assert.equal(sessions.verify({envelope,signedResponse}).reason,'replay');
});
test('storage audit rejects wrong peer, tampered signature, untrusted auditor and invalid proof', () => {
  const auditor=identity(), peer=identity(), other=identity(), data=Buffer.alloc(6000, 8);
  const sessions=new StorageAuditSessions({auditorIdentity:auditor,isTrustedPeer:id=>id===peer.nodeId});
  const envelope=sessions.issue({commitment:createStorageCommitment(data,{leafSize:512}),peerNodeId:peer.nodeId});
  assert.equal(verifyStorageAuditChallenge(envelope,{isTrustedAuditor:()=>false}).ok,false);
  const response=answerStorageChallenge(data,envelope.challenge);
  assert.equal(sessions.verify({envelope,signedResponse:signStorageAuditResponse({response,peerIdentity:other})}).ok,false);
  const signed=signStorageAuditResponse({response,peerIdentity:peer});
  assert.equal(sessions.verify({envelope,signedResponse:{...signed,signature:Buffer.from('invalid').toString('base64')}}).ok,false);
  const badResponse={...response,root:'f'.repeat(64)};
  assert.equal(sessions.verify({envelope,signedResponse:signStorageAuditResponse({response:badResponse,peerIdentity:peer})}).ok,false);
});
test('storage audit expires pending sessions and enforces bounded capacity', () => {
  const auditor=identity(), peer=identity(), data=Buffer.alloc(2048, 2); let now=1000;
  const sessions=new StorageAuditSessions({auditorIdentity:auditor,now:()=>now,ttlMs:1000,maxPending:1});
  const commitment=createStorageCommitment(data,{leafSize:512});
  sessions.issue({commitment,peerNodeId:peer.nodeId});
  assert.throws(()=>sessions.issue({commitment,peerNodeId:peer.nodeId}),{code:'ZION_AUDIT_CAPACITY'});
  now=2001;
  assert.equal(sessions.verify({envelope:{challenge:{challengeId:'a'.repeat(32)}}}).reason,'unknown-or-expired-challenge');
  assert.equal(sessions.issue({commitment,peerNodeId:peer.nodeId}).challenge.root,commitment.root);
});

test('persists pending and consumed audit IDs across auditor restart', t => {
  const dir=mkdtempSync(join(tmpdir(),'zion-audit-session-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const path=join(dir,'audit-state.json'), auditor=identity(), peer=identity(), data=Buffer.alloc(5000,19);
  const store=()=>new FileStorageAuditStateStore(path);
  const first=new StorageAuditSessions({auditorIdentity:auditor,stateStore:store(),isTrustedPeer:id=>id===peer.nodeId});
  const envelope=first.issue({commitment:createStorageCommitment(data,{leafSize:512}),peerNodeId:peer.nodeId});
  const restarted=new StorageAuditSessions({auditorIdentity:auditor,stateStore:store(),isTrustedPeer:id=>id===peer.nodeId});
  assert.equal(restarted.pendingCount,1);
  const response=answerStorageChallenge(data,envelope.challenge);
  const signedResponse=signStorageAuditResponse({response,peerIdentity:peer});
  assert.equal(restarted.verify({envelope,signedResponse}).ok,true);
  const afterSuccess=new StorageAuditSessions({auditorIdentity:auditor,stateStore:store(),isTrustedPeer:id=>id===peer.nodeId});
  assert.equal(afterSuccess.verify({envelope,signedResponse}).reason,'replay');
});
test('fails closed on corrupted durable audit state', t => {
  const dir=mkdtempSync(join(tmpdir(),'zion-audit-session-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const path=join(dir,'audit-state.json'), auditor=identity();
  const store=new FileStorageAuditStateStore(path);
  store.save({pending:[],consumed:[]});
    writeFileSync(path,'corrupt');
  assert.throws(()=>new StorageAuditSessions({auditorIdentity:auditor,stateStore:store}),{code:'ZION_AUDIT_STATE_CORRUPT'});
});

// Strict v1 conformance (docs/WHITEPAPER.md section 12; P2-17).
// Reproduced before fixing: unknown envelope fields and non-canonical
// signatures verified on both challenge and response envelopes.
test('strict conformance rejects unknown fields and non-canonical signatures', () => {
  const auditor = identity(), peer = identity(), data = Buffer.alloc(5000, 7);
  const sessions = new StorageAuditSessions({ auditorIdentity: auditor, now: () => 1_000_000 });
  const envelope = sessions.issue({ commitment: createStorageCommitment(data, { leafSize: 1024 }), peerNodeId: peer.nodeId, sampleCount: 2 });
  const trusted = { isTrustedAuditor: () => true, now: 1_000_000 };
  assert.equal(verifyStorageAuditChallenge(envelope, trusted).ok, true);
  assert.equal(verifyStorageAuditChallenge({ ...envelope, admin: true }, trusted).ok, false);
  assert.equal(verifyStorageAuditChallenge(
    { ...envelope, signature: `${envelope.signature.replace(/=+$/, '')} \n` }, trusted).ok, false);
  assert.equal(verifyStorageAuditChallenge(
    { ...envelope, challenge: { ...envelope.challenge, admin: true } }, trusted).ok, false);
  const signed = signStorageAuditResponse({ response: answerStorageChallenge(data, envelope.challenge), peerIdentity: peer });
  assert.equal(sessions.verify({ envelope, signedResponse: { ...signed, admin: true } }).reason, 'invalid-peer-envelope');
  // Rejected envelopes do not consume the challenge.
  assert.equal(sessions.verify({ envelope, signedResponse: signed }).ok, true);
  assert.throws(() => signStorageAuditResponse({
    response: answerStorageChallenge(data, envelope.challenge),
    peerIdentity: { ...peer, privateKey: identity().privateKey },
  }), /Invalid peer identity/);
});

// Consumed-count ceiling symmetry: restart load rejects consumed >
// maxPending*10, so verify() must fail closed before the crossing consume
// persists a snapshot no restart can load (anti-replay state bricked).
test('verify at the consumed ceiling fails closed and restart stays loadable', t => {
  const dir=mkdtempSync(join(tmpdir(),'zion-audit-consumed-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const path=join(dir,'audit-state.json'), auditor=identity(), peer=identity(), data=Buffer.alloc(5000,23);
  let now=1_000_000;
  const store=()=>new FileStorageAuditStateStore(path);
  const opts=()=>({auditorIdentity:auditor,now:()=>now,ttlMs:60_000,maxPending:1,stateStore:store(),isTrustedPeer:id=>id===peer.nodeId});
  const sessions=new StorageAuditSessions(opts());
  const commitment=createStorageCommitment(data,{leafSize:512});
  const cycle=()=>{
    const envelope=sessions.issue({commitment,peerNodeId:peer.nodeId});
    const signedResponse=signStorageAuditResponse({response:answerStorageChallenge(data,envelope.challenge),peerIdentity:peer});
    return sessions.verify({envelope,signedResponse});
  };
  for (let i=0;i<10;i++) assert.equal(cycle().ok,true);
  const blocked=cycle();
  assert.equal(blocked.ok,false);
  assert.equal(blocked.reason,'consumed-capacity-reached');
  assert.equal(sessions.pendingCount,1);
  assert.equal(store().load().consumed.length,10);
  const restarted=new StorageAuditSessions(opts());
  assert.equal(restarted.pendingCount,1);
  // After the consumed window expires, auditing resumes.
  now+=60_001;
  assert.equal(cycle().ok,true);
});
test('strict conformance rejects hidden extra envelope/challenge fields', () => {
  const auditor=identity(), peer=identity(), data=Buffer.alloc(2048, 3);
  const sessions=new StorageAuditSessions({auditorIdentity:auditor,isTrustedPeer:id=>id===peer.nodeId});
  const envelope=sessions.issue({commitment:createStorageCommitment(data,{leafSize:512}),peerNodeId:peer.nodeId});
  const trust={isTrustedAuditor:id=>id===auditor.nodeId};
  assert.equal(verifyStorageAuditChallenge(envelope,trust).ok,true);
  const hidden={...envelope}; Object.defineProperty(hidden,'extra',{value:1,enumerable:false});
  assert.equal(verifyStorageAuditChallenge(hidden,trust).ok,false);
  const sym={...envelope}; sym[Symbol('extra')]=1;
  assert.equal(verifyStorageAuditChallenge(sym,trust).ok,false);
  const hidCh={...envelope,challenge:{...envelope.challenge}};
  Object.defineProperty(hidCh.challenge,'extra',{value:1,enumerable:false});
  assert.equal(verifyStorageAuditChallenge(hidCh,trust).ok,false);
});

test('storage audit sessions refuses extra presented option fields', () => {
  const base = { auditorIdentity: identity() };
  const hidden = { ...base };
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new StorageAuditSessions(options),
      /Unknown storage audit sessions option/);
  }
});
