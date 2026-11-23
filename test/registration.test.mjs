import test from 'node:test';
import assert from 'node:assert/strict';
import {setup,identity,signedRequest,proof,registerPeer} from './helpers.mjs';

test('new identity needs work, proof is binary and existing peer refresh needs no new work',async t=>{
  const {base}=await setup(t),peer=identity();
  const old=await fetch(base+'/v1/peers',signedRequest(peer,'/v1/peers',{protocols:[]}));
  assert.equal(old.status,428);assert.equal((await old.json()).error,'registration_challenge_required');
  const body=await proof(base,peer);
  const registered=await fetch(base+'/v1/registration',signedRequest(peer,'/v1/registration',body));
  assert.equal(registered.status,200);assert.deepEqual(Buffer.from(await registered.arrayBuffer()),Buffer.from([0]));
  const refresh=await fetch(base+'/v1/peers',signedRequest(peer,'/v1/peers',{protocols:['bytes/1']}));
  assert.equal(refresh.status,201);assert.equal((await refresh.json()).id,peer.id);
  const replay=await fetch(base+'/v1/registration',signedRequest(peer,'/v1/registration',body));
  assert.equal(replay.status,409);assert.deepEqual(Buffer.from(await replay.arrayBuffer()),Buffer.from([4]));
  assert.equal((await(await fetch(base+'/v1/peers')).json()).peers.length,1);
});

test('challenge secret and spent nonces survive restart, and failed registration rolls back work consumption',async t=>{
  const {mkdirSync,mkdtempSync,rmSync}=await import('node:fs');
  const {join}=await import('node:path');const {DatabaseSync}=await import('node:sqlite');
  const {createSpace}=await import('../server.mjs');
  mkdirSync('.test-data',{recursive:true});const directory=mkdtempSync(join('.test-data','pow-')),dbPath=join(directory,'space.sqlite');
  let app;const stop=async()=>{if(app){app.server.closeAllConnections();await new Promise(r=>app.server.close(r));app.close();app=null;}};
  t.after(async()=>{await stop();rmSync(directory,{recursive:true,force:true});});
  const start=async()=>{app=createSpace({dbPath,powBits:8});await new Promise(r=>app.server.listen(0,'127.0.0.1',r));return `http://127.0.0.1:${app.server.address().port}`;};
  let base=await start();const a=identity(),b=identity(),pa=await proof(base,a),pb=await proof(base,b);
  await stop();base=await start();
  let response=await fetch(base+'/v1/registration',signedRequest(a,'/v1/registration',pa));
  assert.equal(response.status,200);assert.deepEqual(Buffer.from(await response.arrayBuffer()),Buffer.from([0]));
  await stop();base=await start();
  response=await fetch(base+'/v1/registration',signedRequest(a,'/v1/registration',pa));
  assert.equal(response.status,409);assert.deepEqual(Buffer.from(await response.arrayBuffer()),Buffer.from([4]));
  assert.equal((await fetch(base+'/v1/registration',signedRequest(b,'/v1/registration',pb))).status,200);
  const c=identity(),pc=await proof(base,c),db=new DatabaseSync(dbPath);
  db.exec("CREATE TRIGGER fail_registration BEFORE INSERT ON peers BEGIN SELECT RAISE(ABORT,'injected_failure'); END;");
  assert.equal((await fetch(base+'/v1/peers',signedRequest(a,'/v1/peers',{protocols:['bytes/1']}))).status,201);
  assert.equal((await fetch(base+'/v1/registration',signedRequest(c,'/v1/registration',pc))).status,400);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM challenge_spent WHERE nonce=?').get(pc.subarray(32,48).toString('hex')).n,0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM peers WHERE id=?').get(c.id).n,0);
  db.exec('DROP TRIGGER fail_registration');db.close();
  assert.equal((await fetch(base+'/v1/registration',signedRequest(c,'/v1/registration',pc))).status,200);
});

test('proof validation uses numeric errors and never spends invalid or signer-mismatched work',async t=>{
  const secret=Buffer.alloc(32,0x44),{base}=await setup(t,{powSecret:secret}),a=identity(),b=identity();
  const valid=await proof(base,a);
  const check=async(peer,body,status,code)=>{const r=await fetch(base+'/v1/registration',signedRequest(peer,'/v1/registration',body));assert.equal(r.status,status);assert.deepEqual(Buffer.from(await r.arrayBuffer()),Buffer.from([code]));};
  await check(b,valid,400,1);
  await check(a,valid.subarray(0,80),400,1);
  const badMac=Buffer.from(valid);badMac[57]^=1;await check(a,badMac,401,2);
  const {issue,submit,verify,Spent,R}=await import('../challenge.mjs');
  const pub=Buffer.from(a.pub,'base64').subarray(-32),ch=valid.subarray(32,73),now=BigInt(Math.floor(Date.now()/1000));
  const expired=issue(secret,now-2n,8,1n);await check(a,await proof(base,a,expired),410,3);
  let bad;
  for(let c=0n;c<1000n;c++){const candidate=submit(pub,ch,c);if(verify(secret,now,candidate,new Spent())===R.WORK){bad=candidate;break;}}
  assert.ok(bad);await check(a,bad,403,5);
  await check(a,valid,200,0);
  await check(a,valid,409,4);
});

test('noncanonical SPKI aliases cannot create distinct identities for the same raw public key',async t=>{
  const {base}=await setup(t),peer=identity();
  const alias={...peer,pub:Buffer.concat([Buffer.from(peer.pub,'base64'),Buffer.from([0])]).toString('base64')};
  const r=await fetch(base+'/v1/peers',signedRequest(alias,'/v1/peers',{protocols:[]}));
  assert.equal(r.status,401);
});

test('challenge issuance is bounded, binary and stateless',async t=>{
  const {base}=await setup(t,{challengeRequestLimit:2});
  for(let i=0;i<2;i++){
    const r=await fetch(base+'/v1/registration/challenge');assert.equal(r.status,200);
    assert.equal(r.headers.get('content-type'),'application/octet-stream');
    const ch=Buffer.from(await r.arrayBuffer());assert.equal(ch.length,41);assert.equal(ch[24],8);
  }
  assert.equal((await fetch(base+'/v1/registration/challenge')).status,429);
  assert.deepEqual((await(await fetch(base+'/v1/peers')).json()).peers,[]);
});
