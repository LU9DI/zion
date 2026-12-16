import test from 'node:test';
import assert from 'node:assert/strict';
import { IntegrityRecoveryController } from '../src/integrity-recovery-controller.js';
const releaseVersion='0.32.10', digest='a'.repeat(64);
function fixture(overrides={}) {
  const events=[]; let authorizerCalls=0;
  const controller=new IntegrityRecoveryController({
    integrityGuard:{status:{quarantined:true,reason:'x'},assertHealthy(){throw new Error('q');}},
    releaseProvider:{async fetchApprovedRelease(){return{releaseVersion,digest,stagingHandle:'h'};}},
    releaseVerifier:{async verifyStagedRelease(){return{ok:true,releaseVersion,digest,signatureVerified:true,trustRootIndependent:true};}},
    releaseInstaller:{async installVerifiedRelease(){events.push('install');return{ok:true,releaseVersion,digest};}},
    operatorAuthorizer:{async authorizeRecovery(){authorizerCalls++;return true;}},
    nodeController:{async stopNetworkOperations(){},async requireRestart(){events.push('restart');}},
    ...overrides});
  return{controller,events,get calls(){return authorizerCalls;}};
}
async function staged(f){await f.controller.begin();await f.controller.stage({releaseVersion,expectedDigest:digest});}
test('seeded revoked operator refused pre-authorizer, exact-true never consulted',async()=>{
  const f=fixture({revokedOperatorIds:['operator-1']});await staged(f);
  await assert.rejects(f.controller.approve({operatorId:' operator-1 ',authorization:'t'}),/not authorized/);
  assert.equal(f.calls,0);assert.equal(f.controller.status.state,'STAGED');
  await f.controller.approve({operatorId:'operator-2',authorization:'t'}); // others unaffected
});
test('live Set add during authorizer await wins post-await',async()=>{
  const live=new Set();const f=fixture({revokedOperatorIds:live,
    operatorAuthorizer:{async authorizeRecovery(){live.add('operator-1');return true;}}});await staged(f);
  await assert.rejects(f.controller.approve({operatorId:'operator-1',authorization:'t'}),/not authorized/);
  assert.equal(f.controller.status.state,'STAGED');
});
test('live revocation between approve and install blocks install fail-closed',async()=>{
  const live=new Set();const f=fixture({revokedOperatorIds:live});await staged(f);
  await f.controller.approve({operatorId:'operator-1',authorization:'t'});live.add('operator-1');
  await assert.rejects(f.controller.install(),/not authorized/);
  assert.equal(f.controller.status.state,'FAILED');assert.deepEqual(f.events,[]);
});
test('invalid seeds throw; absent seed keeps previous behavior',async()=>{
  for(const bad of ['op',123,[''],['a\nb'],['x'.repeat(129)],Array(4097).fill('op')])
    assert.throws(()=>fixture({revokedOperatorIds:bad}),/revokedOperatorIds/);
  const f=fixture();await staged(f);
  await f.controller.approve({operatorId:'operator-1',authorization:'t'});
  assert.equal((await f.controller.install()).state,'RESTART_REQUIRED');
});
