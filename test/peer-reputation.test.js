import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createStoreRequest, createStoreReceipt } from '../src/replication-receipts.js';
import { PeerReputation } from '../src/peer-reputation.js';

test('counts only valid signed receipts and authenticated unique audit outcomes',async()=>{
 let now=1000;const peer=createNodeIdentity();
 const request=createStoreRequest({chunkId:'a'.repeat(64),bytes:100,targetNodeId:peer.nodeId,now});
 const message=createStoreReceipt(peer,request,{storedBytes:100,now:1001});
 const reputation=new PeerReputation({now:()=>now,verifyAuditEvidence:async evidence=>evidence?.signature==='trusted'});
 now=1001;assert.equal(reputation.recordReceipt({message,request}).ok,true);
 assert.equal(reputation.recordReceipt({message,request}).reason,'duplicate-receipt-evidence');
 assert.equal((await reputation.recordAuditOutcome({nodeId:peer.nodeId,outcome:'failure',evidenceId:'audit-1',evidence:{signature:'untrusted'}})).ok,false);
 assert.equal((await reputation.recordAuditOutcome({nodeId:peer.nodeId,outcome:'failure',evidenceId:'audit-1',evidence:{signature:'trusted'}})).ok,true);
 assert.equal((await reputation.recordAuditOutcome({nodeId:peer.nodeId,outcome:'failure',evidenceId:'audit-1',evidence:{signature:'trusted'}})).reason,'duplicate-audit-evidence');
 assert.equal(reputation.summary(peer.nodeId).auditFailures,1);
});

test('reputation ceilings, pre-verifier validation and duplicate indexes',async()=>{
 assert.throws(()=>new PeerReputation({maxEvents:1_000_001}),/Invalid reputation configuration/);
 assert.ok(new PeerReputation({maxEvents:1_000_000}));
 let verifierCalls=0;
 const reputation=new PeerReputation({verifyAuditEvidence:async()=>{verifierCalls++;return true;}});
 // Malformed/oversized fields are rejected before the evidence verifier runs.
 assert.equal((await reputation.recordAuditOutcome({nodeId:'x'.repeat(1_000_000),outcome:'success',evidenceId:'e1',evidence:{}})).reason,'invalid-audit-outcome');
 assert.equal((await reputation.recordAuditOutcome({nodeId:'a'.repeat(64),outcome:'success',evidenceId:'e'.repeat(257),evidence:{}})).reason,'invalid-audit-outcome');
 assert.equal((await reputation.recordAuditOutcome()).reason,'invalid-audit-outcome');
 assert.equal(verifierCalls,0);
 assert.equal((await reputation.recordAuditOutcome({nodeId:'a'.repeat(64),outcome:'success',evidenceId:'e1',evidence:{}})).ok,true);
 assert.equal((await reputation.recordAuditOutcome({nodeId:'a'.repeat(64),outcome:'success',evidenceId:'e1',evidence:{}})).reason,'duplicate-audit-evidence');
 assert.equal(reputation.score('a'.repeat(64)),2);
});

test('reputation refuses extra presented option fields',()=>{
  for(const extra of [{extra:1},{[Symbol('x')]:1}]){
    assert.throws(()=>new PeerReputation(extra),/Unknown reputation option/);
  }
  const hidden={};Object.defineProperty(hidden,'hidden',{value:1});
  assert.throws(()=>new PeerReputation(hidden),/Unknown reputation option/);
  assert.ok(new PeerReputation({maxEvents:10}));
});
