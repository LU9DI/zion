import { verifyStoreReceipt, readNodeTombstoneSeed } from './replication-receipts.js';

const ID=/^[a-f0-9]{64}$/;
/**
 * Local, bounded reputation derived only from cryptographically verified receipts and
 * externally authenticated audit outcomes. It is a ranking signal, never proof of identity uniqueness.
 */
export class PeerReputation {
  constructor(options={}) {
    const known=['now','maxEvents','receiptWeight','successWeight','failurePenalty','verifyAuditEvidence','revokedNodeIds'];
    if(!options||typeof options!=='object'||Array.isArray(options)||
      Reflect.ownKeys(options).some(k=>!known.includes(k)))throw new TypeError('Unknown reputation option');
    const { now=()=>Date.now(), maxEvents=100_000, receiptWeight=1, successWeight=2, failurePenalty=5, verifyAuditEvidence=async()=>false, revokedNodeIds=null }=options;
    this.revokedNodeIds=readNodeTombstoneSeed(revokedNodeIds);
    if(this.revokedNodeIds===undefined)throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 node ids');
    if(typeof now!=='function'||typeof verifyAuditEvidence!=='function'||![maxEvents].every(n=>Number.isSafeInteger(n)&&n>0&&n<=1_000_000)||
      ![receiptWeight,successWeight,failurePenalty].every(n=>Number.isFinite(n)&&n>=0&&n<=100))throw new TypeError('Invalid reputation configuration');
    this.now=now;this.maxEvents=maxEvents;this.verifyAuditEvidence=verifyAuditEvidence;this.weights={receiptWeight,successWeight,failurePenalty};this.events=[];this.receiptEvidence=new Set();this.auditEvidence=new Set();
  }
  // Live-Set re-read/re-validate per use; malformed seed fails closed.
  #revoked(){return readNodeTombstoneSeed(this.revokedNodeIds);}
  recordReceipt({message, request}) {
    const result=verifyStoreReceipt(message,request,{now:this.now(),revokedNodeIds:this.revokedNodeIds});
    if(!result.ok)return result;
    if(this.receiptEvidence.has(request.requestId))return {ok:false,reason:'duplicate-receipt-evidence'};
    if(this.events.length>=this.maxEvents)return {ok:false,reason:'event-capacity-reached'};
    this.receiptEvidence.add(request.requestId);this.events.push(Object.freeze({nodeId:result.nodeId,type:'receipt',at:this.now(),weight:this.weights.receiptWeight, evidenceId:request.requestId}));
    return {ok:true,nodeId:result.nodeId};
  }
  async recordAuditOutcome({nodeId, outcome, evidenceId, evidence}={}) {
    const revoked=this.#revoked();
    if(revoked===undefined)return {ok:false,reason:'invalid-revocation-seed'};
    if(revoked?.has(nodeId))return {ok:false,reason:'node-revoked'};
    if(!ID.test(nodeId??'')||!['success','failure'].includes(outcome)||typeof evidenceId!=='string'||evidenceId.length<1||evidenceId.length>256)
      return {ok:false,reason:'invalid-audit-outcome'};
    let authenticated=false;try{authenticated=await this.verifyAuditEvidence(evidence,{nodeId,outcome,evidenceId});}catch{}
    if(authenticated!==true)return {ok:false,reason:'unauthenticated-audit-outcome'};
    if(this.events.length>=this.maxEvents)return {ok:false,reason:'event-capacity-reached'};
    if(this.auditEvidence.has(evidenceId))return {ok:false,reason:'duplicate-audit-evidence'};
    this.auditEvidence.add(evidenceId);this.events.push(Object.freeze({nodeId,type:'audit',outcome,at:this.now(),weight:outcome==='success'?this.weights.successWeight:-this.weights.failurePenalty,evidenceId}));
    return {ok:true,nodeId};
  }
  // Events from a node tombstoned after recording stop counting while the
  // seed lists it; entries are kept, so lifting the seed restores them.
  #visible(nodeId){const revoked=this.#revoked();if(revoked===undefined||revoked?.has(nodeId))return [];return this.events.filter(e=>e.nodeId===nodeId);}
  score(nodeId) { if(!ID.test(nodeId??''))throw new TypeError('Invalid node ID'); return this.#visible(nodeId).reduce((s,e)=>s+e.weight,0); }
  summary(nodeId) { const events=this.#visible(nodeId); return Object.freeze({nodeId,score:this.score(nodeId),verifiedReceipts:events.filter(e=>e.type==='receipt').length,auditSuccesses:events.filter(e=>e.type==='audit'&&e.outcome==='success').length,auditFailures:events.filter(e=>e.type==='audit'&&e.outcome==='failure').length}); }
}
