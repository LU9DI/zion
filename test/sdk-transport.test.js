import test from 'node:test';
import assert from 'node:assert/strict';
import { LocalSandboxTransport, initZionSDK, raceValidatedRequests, assertTransportAdapter } from '../src/sdk-transport.js';

test('local sandbox creates independent in-process nodes and deterministic packet loss',async()=>{
 const sdk=initZionSDK({mode:'local-sandbox',nodeCount:5,dropEvery:2,seed:'test'});
 assert.equal(sdk.nodes.length,5);assert.notEqual(sdk.nodes[0].state,sdk.nodes[1].state);
 const first=await sdk.transport.send('sandbox-01',{x:1});assert.equal(first.nodeId,'sandbox-01');
 await assert.rejects(sdk.transport.send('sandbox-02',{x:2}),{code:'ZION_SANDBOX_PACKET_LOSS'});
 assert.equal(sdk.transport.snapshot().requests,2);await sdk.close();
});

test('racing rejects faster invalid responses and returns first validated response',async()=>{
 const transport=new LocalSandboxTransport();
 transport.registerNode({nodeId:'slow',handler:async()=>({ok:true,value:'slow'})});
 transport.registerNode({nodeId:'fast-invalid',handler:async()=>({ok:false,value:'bad'})});
 transport.registerNode({nodeId:'fast-valid',handler:async()=>({ok:true,value:'good'})});
 const winner=await raceValidatedRequests({transport,peerIds:['fast-invalid','fast-valid','slow'],message:{},validate:r=>r.ok&&r.value==='good'});
 assert.equal(winner.peerId,'fast-valid');assert.equal(winner.response.value,'good');await transport.close();
});

test('production mode refuses to invent a P2P transport',()=>{
 assert.throws(()=>initZionSDK({mode:'p2p-net'}),/TransportAdapter/);
 assert.throws(()=>assertTransportAdapter({}),/implement send/);
});

test('sandbox transport refuses extra presented option fields',()=>{
  for(const extra of [{extra:1},{[Symbol('x')]:1}]){
    assert.throws(()=>new LocalSandboxTransport(extra),/Unknown sandbox transport option/);
  }
  const hidden={};Object.defineProperty(hidden,'hidden',{value:1});
  assert.throws(()=>new LocalSandboxTransport(hidden),/Unknown sandbox transport option/);
  assert.ok(new LocalSandboxTransport({maxNodes:4}));
});

test('sandbox node registration refuses extra presented option fields',()=>{
  const base={nodeId:'a',handler:()=>1};
  const hidden={...base};Object.defineProperty(hidden,'bogus',{value:1});
  for(const options of [{...base,bogus:1},hidden,{...base,[Symbol('bogus')]:1}]){
    assert.throws(()=>new LocalSandboxTransport().registerNode(options),/Unknown sandbox node option/);
  }
});

test('Zion SDK init refuses extra presented option fields',()=>{
  const hidden={};Object.defineProperty(hidden,'bogus',{value:1});
  for(const options of [{bogus:1},hidden,{[Symbol('bogus')]:1}]){
    assert.throws(()=>initZionSDK(options),/Unknown Zion SDK option/);
  }
});

test('racing requests refuse extra presented option fields',async()=>{
  const hidden={transport:{send:async()=>'ok'},peerIds:['a'],message:1,validate:async()=>true};
  Object.defineProperty(hidden,'bogus',{value:1});
  for(const options of [{transport:{send:async()=>'ok'},peerIds:['a'],message:1,validate:async()=>true,bogus:1},hidden,{transport:{send:async()=>'ok'},peerIds:['a'],message:1,validate:async()=>true,[Symbol('bogus')]:1}]){
    await assert.rejects(raceValidatedRequests(options),/Unknown racing request option/);
  }
});
