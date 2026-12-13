import test from 'node:test';
import assert from 'node:assert/strict';
import { LocalFirstStore, hashLocalFirstRecord } from '../src/local-first-store.js';

test('commits locally before async replication settles',async()=>{
 let resolveReplication;let persisted=0;
 const store=new LocalFirstStore({persistLocal:async()=>{persisted++},replicateAsync:()=>new Promise(resolve=>{resolveReplication=resolve})});
 const result=await store.write({key:'doc',deviceId:'laptop',value:{text:'local'}});
 assert.equal(persisted,1);assert.equal(result.localCommitted,true);assert.equal(store.get('doc').value.text,'local');
 resolveReplication({ok:true});await result.replication;
});

test('detects same-parent forks and blocks writes until explicit resolution',async()=>{
 const store=new LocalFirstStore({verifyRemoteRecord:async record=>record?.deviceId==='phone'});
 const local=await store.write({key:'doc',deviceId:'laptop',value:{v:1}});
 const remoteBase={version:1,key:'doc',parentHash:null,deviceId:'phone',createdAt:2,recordId:'remote',value:{v:2}};
 const remote={...remoteBase,hash:hashLocalFirstRecord(remoteBase)};
 const fork=await store.ingestRemote(remote);
 assert.equal(fork.reason,'fork-detected');
 assert.equal(store.records.has(remote.hash),true,'remote fork must be preserved locally');
 await assert.rejects(store.write({key:'doc',parentHash:local.record.hash,deviceId:'laptop',value:{v:3}}),{code:'ZION_CONFLICT_UNRESOLVED'});
 const resolution=await store.resolveConflict('doc',{keepHashes:fork.conflict.branches,mergedValue:{v:3},deviceId:'laptop'});
 assert.equal(resolution.parentHashes.length,2);assert.equal(store.getConflict('doc'),null);assert.equal(store.get('doc').value.v,3);
});

test('rejects unauthenticated remote records',async()=>{
 const store=new LocalFirstStore();
 assert.deepEqual(await store.ingestRemote({key:'doc',hash:'a'.repeat(64),parentHash:null}),{ok:false,reason:'unauthenticated-record'});
 assert.deepEqual(await new LocalFirstStore({verifyRemoteRecord:async()=>true}).ingestRemote({key:'doc',hash:'a'.repeat(64),parentHash:null}),{ok:false,reason:'record-hash-mismatch'});
});

test('ingestRemote cannot bypass maxRecords capacity',async()=>{
 let persisted=0;
 const store=new LocalFirstStore({maxRecords:1,persistLocal:async()=>{persisted++},verifyRemoteRecord:async()=>true});
 await store.write({key:'doc',deviceId:'laptop',value:{v:1}});
 const remoteBase={version:1,key:'other',parentHash:null,deviceId:'phone',createdAt:2,recordId:'r1',value:{v:2}};
 const remote={...remoteBase,hash:hashLocalFirstRecord(remoteBase)};
 assert.deepEqual(await store.ingestRemote(remote),{ok:false,reason:'capacity-reached'});
 assert.equal(store.records.has(remote.hash),false);
 assert.equal(persisted,1,'capacity rejection must happen before persistence');
 // Fork path is capped too, and does not register a conflict it cannot store.
 const forkBase={version:1,key:'doc',parentHash:null,deviceId:'phone',createdAt:3,recordId:'r2',value:{v:3}};
 const fork={...forkBase,hash:hashLocalFirstRecord(forkBase)};
 assert.deepEqual(await store.ingestRemote(fork),{ok:false,reason:'capacity-reached'});
 assert.equal(store.getConflict('doc'),null);
 assert.equal(persisted,1);
});

test('duplicate ingestRemote still succeeds at capacity',async()=>{
 const store=new LocalFirstStore({maxRecords:1,verifyRemoteRecord:async()=>true});
 const base={version:1,key:'doc',parentHash:null,deviceId:'phone',createdAt:2,recordId:'r1',value:{v:1}};
 const remote={...base,hash:hashLocalFirstRecord(base)};
 assert.deepEqual(await store.ingestRemote(remote),{ok:true});
 assert.deepEqual(await store.ingestRemote(remote),{ok:true,duplicate:true});
});

test('maxRecords ceiling cannot be disabled by configuration',()=>{
 assert.throws(()=>new LocalFirstStore({maxRecords:1_000_001}),/Invalid local-first store configuration/);
 assert.throws(()=>new LocalFirstStore({maxRecords:Number.MAX_SAFE_INTEGER}),/Invalid local-first store configuration/);
 assert.ok(new LocalFirstStore({maxRecords:1_000_000}));
});

test('canonical hashing fails closed on deep, cyclic and oversized values',async()=>{
 let deep={v:1};for(let i=0;i<200;i++)deep={next:deep};
 assert.throws(()=>hashLocalFirstRecord({value:deep}),/maximum nesting depth/);
 const cyclic={};cyclic.self=cyclic;
 assert.throws(()=>hashLocalFirstRecord({value:cyclic}),/maximum nesting depth/);
 const wide={items:Array.from({length:100_001},(_,i)=>i)};
 assert.throws(()=>hashLocalFirstRecord({value:wide}),/maximum node count/);
 // Legitimate nesting still hashes deterministically and writes.
 let ok={v:1};for(let i=0;i<32;i++)ok={next:ok};
 assert.equal(hashLocalFirstRecord({value:ok}),hashLocalFirstRecord({value:ok}));
 const store=new LocalFirstStore();
 await assert.rejects(store.write({key:'doc',deviceId:'laptop',value:deep}),/maximum nesting depth/);
 assert.equal(store.get('doc'),null,'rejected write must not commit a head');
});

test('resolveConflict rejects oversized keepHashes before scanning',async()=>{
 const store=new LocalFirstStore({verifyRemoteRecord:async()=>true});
 await store.write({key:'doc',deviceId:'laptop',value:{v:1}});
 const base={version:1,key:'doc',parentHash:null,deviceId:'phone',createdAt:2,recordId:'r1',value:{v:2}};
 const fork=await store.ingestRemote({...base,hash:hashLocalFirstRecord(base)});
 const branch=fork.conflict.branches[0];
 await assert.rejects(
   store.resolveConflict('doc',{keepHashes:Array(1025).fill(branch),mergedValue:{v:3},deviceId:'laptop'}),
   /Resolution must explicitly reference known branches/);
 assert.ok(store.getConflict('doc'),'conflict must remain unresolved after rejected resolution');
});

test('hidden extra record fields are refused fail-closed instead of hashed as absent',async()=>{
 const hidden={version:1,key:'doc',value:{v:1}};
 Object.defineProperty(hidden,'evil',{value:1});
 assert.throws(()=>hashLocalFirstRecord(hidden),/Hidden extra fields are forbidden/);
 const symbol={version:1,key:'doc',value:{v:1}}; symbol[Symbol('x')]=1;
 assert.throws(()=>hashLocalFirstRecord(symbol),/Hidden extra fields are forbidden/);
 const nested={version:1,key:'doc',value:{v:1}};
 Object.defineProperty(nested.value,'evil',{value:1});
 assert.throws(()=>hashLocalFirstRecord(nested),/Hidden extra fields are forbidden/);
 const arr={version:1,key:'doc',value:{v:[1,2]}}; arr.value.v.extra=9;
 assert.throws(()=>hashLocalFirstRecord(arr),/Hidden extra fields are forbidden/);
 const store=new LocalFirstStore({verifyRemoteRecord:async()=>true});
 const forged={version:1,key:'doc',parentHash:null,deviceId:'phone',createdAt:2,recordId:'r1',value:{v:2}};
 forged.hash=hashLocalFirstRecord(forged);
 Object.defineProperty(forged,'evil',{value:1});
 const result=await store.ingestRemote(forged);
 assert.equal(result.ok,false);
 assert.equal(store.get('doc'),null);
});

test('local-first store refuses extra presented option fields', () => {
  for (const extra of [{ extra: 1 }, { [Symbol('x')]: 1 }]) {
    assert.throws(() => new LocalFirstStore(extra), /Unknown local-first store option/);
  }
  const hidden = {}; Object.defineProperty(hidden, 'hidden', { value: 1 });
  assert.throws(() => new LocalFirstStore(hidden), /Unknown local-first store option/);
  assert.ok(new LocalFirstStore({ maxRecords: 5 }));
});
