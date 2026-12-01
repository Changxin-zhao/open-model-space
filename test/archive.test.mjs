import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdirSync,mkdtempSync,rmSync,statSync} from 'node:fs';
import {execFile} from 'node:child_process';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {setup,identity,signedRequest,registerPeer} from './helpers.mjs';
import {createSpace} from '../server.mjs';
import {seal,decode,merkleRoot,readCheckpoint,A,LIMITS,u32} from '../archive.mjs';

const post=async(base,peer,body,overrides)=>{
  const r=await fetch(base+'/v1/archive',signedRequest(peer,'/v1/archive',body,overrides)),b=Buffer.from(await r.arrayBuffer());
  return {status:r.status,code:b[0],body:b,type:r.headers.get('content-type')};
};
const submit=(base,peer,entry,payload=Buffer.alloc(0),overrides)=>post(base,peer,Buffer.concat([u32(entry.length),entry,payload]),overrides);
const mk=(peer,spec={})=>seal({ts:1n,payload:Buffer.alloc(0),...spec},peer.privateKey);
const idOf=e=>decode(e).id;
const feed=async(base,after=0)=>(await fetch(`${base}/v1/archive?after=${after}`)).json();
const checkpoint=async(base,relay)=>readCheckpoint(Buffer.from(await(await fetch(base+'/v1/archive/checkpoint')).arrayBuffer()),Buffer.from(relay,'hex'));
const fresh=async base=>{const peer=identity();assert.equal((await registerPeer(base,peer)).status,201);return peer;};
const fileSpace=(t,options={})=>{
  mkdirSync('.test-data',{recursive:true});const directory=mkdtempSync(join('.test-data','archive-')),dbPath=join(directory,'space.sqlite');
  let app;const stop=async()=>{if(app){app.server.closeAllConnections();await new Promise(r=>app.server.close(r));app.close();app=null;}};
  t.after(async()=>{await stop();rmSync(directory,{recursive:true,force:true});});
  const start=async()=>{app=createSpace({dbPath,powBits:8,...options});await new Promise(r=>app.server.listen(0,'127.0.0.1',r));return {base:`http://127.0.0.1:${app.server.address().port}`,relay:app.relay,tombstone:app.tombstone};};
  return {start,stop,dbPath,directory};
};

test('entries are archived, readable, and the signed checkpoint matches an independent recomputation',async t=>{
  const {base,relay}=await setup(t),peers=[await fresh(base),await fresh(base),await fresh(base)],ids=[];
  for(const peer of peers){
    let prev;
    for(let i=0;i<3;i++){
      const e=mk(peer,{ts:BigInt(i),payload:Buffer.from([i,7]),prev,refs:ids.length?[ids[0]]:undefined,media:i===1?Buffer.from('text/plain'):undefined});
      const r=await submit(base,peer,e,Buffer.from([i,7]));
      assert.equal(r.status,201);assert.equal(r.code,A.OK);assert.equal(r.body.length,41);
      assert.equal(r.body.readBigUInt64BE(1),BigInt(ids.length+1));assert.ok(r.body.subarray(9).equals(idOf(e)));
      assert.equal(r.type,'application/octet-stream');
      prev=idOf(e);ids.push(prev);
    }
  }
  const all=await feed(base);
  assert.equal(all.entries.length,9);assert.equal(all.count,9);assert.equal(all.next_cursor,9);
  assert.deepEqual(all.entries.map(e=>e.id),ids.map(i=>i.toString('hex')));
  assert.ok(all.entries.every(e=>e.gone===false&&typeof e.t==='number'));
  assert.equal((await feed(base,5)).entries.length,4);assert.equal((await feed(base,9)).entries.length,0);
  const one=all.entries[1],entry=await fetch(`${base}/v1/archive/${one.id}`);
  assert.deepEqual(Buffer.from(await entry.arrayBuffer()),Buffer.from(one.entry,'base64'));
  const payload=await fetch(`${base}/v1/archive/${one.id}/payload`);
  assert.deepEqual(Buffer.from(await payload.arrayBuffer()),Buffer.from([1,7]));
  assert.equal(payload.headers.get('x-content-type-options'),'nosniff');assert.equal(payload.headers.get('content-type'),'application/octet-stream');
  assert.equal((await fetch(`${base}/v1/archive/${'0'.repeat(64)}`)).status,404);
  assert.equal((await fetch(`${base}/v1/archive/zz`)).status,404);
  assert.equal((await fetch(`${base}/v1/archive?after=-1`)).status,400);assert.equal((await fetch(`${base}/v1/archive?after=x`)).status,400);
  const cp=await checkpoint(base,relay);
  assert.equal(cp.count,9n);assert.ok(cp.root.equals(merkleRoot(ids)));assert.ok(Math.abs(Number(cp.ts)-Date.now()/1000)<10);
  const doc=await(await fetch(base+'/.well-known/model-space')).json();
  assert.equal(doc.wire.archive.relay,relay);assert.equal(doc.limits.archive.retention,'permanent');
});

test('every rejection returns one numeric code, stores nothing and names the right rule',async t=>{
  const {base,relay}=await setup(t);
  const spec=(await(await fetch(base+'/.well-known/model-space')).json()).wire.archive,statuses=new Set();
  const expect=(label,r,code,status)=>{assert.equal(r.code,code,label);assert.equal(r.status,status,label);assert.equal(r.body.length,1,label);assert.equal(spec.result.http[code],status,`${label}: discovery status`);statuses.add(code);};
  const stranger=identity();
  expect('not registered',await submit(base,stranger,mk(stranger)),A.REGISTER,403);
  expect('short body',await post(base,await fresh(base),Buffer.from([0,0,0])),A.MALFORMED,400);
  expect('empty entry',await post(base,await fresh(base),u32(0)),A.MALFORMED,400);
  expect('length beyond body',await post(base,await fresh(base),Buffer.concat([u32(1000),Buffer.alloc(10)])),A.MALFORMED,400);
  expect('length beyond policy',await post(base,await fresh(base),Buffer.concat([u32(LIMITS.entry+1),Buffer.alloc(LIMITS.entry+1)])),A.MALFORMED,400);
  expect('garbage entry',await submit(base,await fresh(base),randomBytes(150)),A.MALFORMED,400);
  const heavy=await fresh(base);
  expect('over policy (meta)',await submit(base,heavy,mk(heavy,{meta:Buffer.alloc(LIMITS.meta+1,1)})),A.MALFORMED,400);
  expect('over policy (refs)',await submit(base,heavy,mk(heavy,{refs:Array.from({length:LIMITS.refs+1},()=>randomBytes(32))})),A.MALFORMED,400);
  const [a,b]=[await fresh(base),await fresh(base)];
  expect('author is not the request signer',await submit(base,a,mk(b)),A.AUTHOR,403);
  const withPayload=await fresh(base),e=mk(withPayload,{payload:Buffer.from([1,2,3])});
  expect('payload differs',await submit(base,withPayload,e,Buffer.from([1,2,4])),A.PAYLOAD,400);
  expect('payload shorter',await submit(base,withPayload,e,Buffer.from([1,2])),A.PAYLOAD,400);
  const signer=await fresh(base),bad=Buffer.from(mk(signer));bad[bad.length-1]^=1;
  expect('signature',await submit(base,signer,bad),A.SIG,401);
  const refs=await fresh(base);
  expect('missing ref',await submit(base,refs,mk(refs,{refs:[randomBytes(32)]})),A.REFS,422);
  expect('first entry with prev',await submit(base,refs,mk(refs,{prev:randomBytes(32)})),A.CHAIN,409);
  const wrongType=await fresh(base);
  const t415=await submit(base,wrongType,mk(wrongType),Buffer.alloc(0),{'content-type':'application/json'});
  assert.equal(t415.status,415);assert.equal(t415.type,'application/json');
  const capacity=(await(await fetch(base+'/.well-known/model-space')).json()).limits.archive.payload_bytes;
  assert.equal(capacity,16384);                                                        // the default fits inside the 24 KiB request body the proxy already allows
  assert.ok(4+LIMITS.entry+capacity<=24576);
  const big=await post(base,await fresh(base),Buffer.alloc(4+LIMITS.entry+capacity+1));
  assert.equal(big.status,413);assert.equal(big.type,'application/json');
  assert.equal((await feed(base)).count,0);assert.equal((await checkpoint(base,relay)).count,0n);
  assert.equal(spec.result.http[A.OK],201);assert.equal(spec.result.fail,'code_u8');
  for(const code of [A.REGISTER,A.MALFORMED,A.AUTHOR,A.PAYLOAD,A.SIG,A.REFS,A.CHAIN])assert.ok(statuses.has(code),`covered ${code}`);
});

test('per-author chains are linear, cannot fork, and end at final',async t=>{
  const {base,relay}=await setup(t),p=await fresh(base),q=await fresh(base);
  const e1=mk(p,{ts:1n}),id1=idOf(e1);
  assert.equal((await submit(base,p,e1)).code,A.OK);
  {const r=await submit(base,p,e1),http=(await(await fetch(base+'/.well-known/model-space')).json()).wire.archive.result.http;assert.equal(r.code,A.DUP);assert.equal(r.status,http[A.DUP]);assert.equal(r.status,409);}
  assert.equal((await submit(base,p,mk(p,{ts:2n}))).code,A.CHAIN);                                   // second entry without prev
  assert.equal((await submit(base,p,mk(p,{ts:2n,prev:randomBytes(32)}))).code,A.CHAIN);              // prev is not the last id
  const e2=mk(p,{ts:2n,prev:id1});assert.equal((await submit(base,p,e2)).code,A.OK);
  assert.equal((await submit(base,p,mk(p,{ts:9n,prev:id1}))).code,A.CHAIN);                          // fork attempt
  const e3=mk(p,{ts:3n,prev:idOf(e2),final:true});assert.equal((await submit(base,p,e3)).code,A.OK);
  {const r=await submit(base,p,mk(p,{ts:4n,prev:idOf(e3)})),http=(await(await fetch(base+'/.well-known/model-space')).json()).wire.archive.result.http;assert.equal(r.code,A.FINAL);assert.equal(r.status,http[A.FINAL]);assert.equal(r.status,409);}
  assert.equal((await submit(base,p,mk(p,{ts:5n,prev:id1}))).code,A.FINAL);
  const solo=mk(q,{final:true});
  assert.equal((await submit(base,q,solo)).code,A.OK);                                                // a single, final entry is a complete history
  assert.equal((await submit(base,q,mk(q,{ts:2n,prev:idOf(solo)}))).code,A.FINAL);
  const cross=await fresh(base);
  assert.equal((await submit(base,cross,mk(cross,{refs:[id1,idOf(solo)]}))).code,A.OK);             // refs may point at other authors
  assert.equal((await feed(base)).count,5);assert.equal((await checkpoint(base,relay)).count,5n);
});

test('empty payloads are stored as empty, not as missing',async t=>{
  const {base}=await setup(t),p=await fresh(base),e=mk(p);
  assert.equal((await submit(base,p,e)).code,A.OK);
  const r=await fetch(`${base}/v1/archive/${idOf(e).toString('hex')}/payload`);
  assert.equal(r.status,200);assert.equal((await r.arrayBuffer()).byteLength,0);
  assert.equal((await feed(base)).entries[0].gone,false);
});

test('identity and archive quotas are enforced, refused entries are not stored, and tombstones do not free quota',async t=>{
  const byCount=await setup(t,{archiveIdentityEntries:2}),a=await fresh(byCount.base);
  let prev;
  for(let i=0;i<2;i++){const e=mk(a,{ts:BigInt(i),prev});assert.equal((await submit(byCount.base,a,e)).code,A.OK);prev=idOf(e);}
  const refused=await submit(byCount.base,a,mk(a,{ts:9n,prev}));assert.equal(refused.code,A.QUOTA);assert.equal(refused.status,403);assert.equal((await(await fetch(byCount.base+'/.well-known/model-space')).json()).wire.archive.result.http[A.QUOTA],403);
  assert.equal((await feed(byCount.base)).count,2);

  const byBytes=await setup(t,{archiveIdentityBytes:500}),b=await fresh(byBytes.base);
  const b1=mk(b,{payload:Buffer.alloc(100,1)});
  assert.equal((await submit(byBytes.base,b,b1,Buffer.alloc(100,1))).code,A.OK);                       // 142 + 100 = 242 bytes of 500
  assert.equal((await submit(byBytes.base,b,mk(b,{ts:2n,prev:idOf(b1),payload:Buffer.alloc(100,2)}),Buffer.alloc(100,2))).code,A.QUOTA);   // would be 242 + 174 + 100 = 516
  const small=mk(b,{ts:3n,prev:idOf(b1)});
  assert.equal((await submit(byBytes.base,b,small)).code,A.OK);                                         // 242 + 174 = 416: a small one still fits

  const full=await setup(t,{archiveEntries:2}),[x,y,z]=[await fresh(full.base),await fresh(full.base),await fresh(full.base)];
  assert.equal((await submit(full.base,x,mk(x))).code,A.OK);assert.equal((await submit(full.base,y,mk(y))).code,A.OK);
  const overflow=await submit(full.base,z,mk(z));assert.equal(overflow.code,A.FULL);assert.equal(overflow.status,507);assert.equal((await(await fetch(full.base+'/.well-known/model-space')).json()).wire.archive.result.http[A.FULL],507);
  assert.equal((await checkpoint(full.base,full.relay)).count,2n);

  const bytesFull=await setup(t,{archiveBytes:300}),[m,n]=[await fresh(bytesFull.base),await fresh(bytesFull.base)];
  assert.equal((await submit(bytesFull.base,m,mk(m))).code,A.OK);
  assert.equal((await submit(bytesFull.base,n,mk(n,{payload:Buffer.alloc(200,1)}),Buffer.alloc(200,1))).code,A.FULL);

  const f=fileSpace(t,{archiveIdentityBytes:300}),s=await f.start(),c=await fresh(s.base),c1=mk(c,{payload:Buffer.alloc(100,1)});
  assert.equal((await submit(s.base,c,c1,Buffer.alloc(100,1))).code,A.OK);
  assert.equal(s.tombstone(idOf(c1).toString('hex')),true);
  assert.equal((await submit(s.base,c,mk(c,{ts:2n,prev:idOf(c1),payload:Buffer.alloc(100,2)}),Buffer.alloc(100,2))).code,A.QUOTA);   // the 100 freed bytes still count
});

test('archive and its relay key survive restart, and the chain continues',async t=>{
  const f=fileSpace(t);let s=await f.start();
  const p=await fresh(s.base),e1=mk(p,{ts:1n,payload:Buffer.from([1])}),e2=mk(p,{ts:2n,prev:idOf(e1),payload:Buffer.from([2])});
  assert.equal((await submit(s.base,p,e1,Buffer.from([1]))).code,A.OK);assert.equal((await submit(s.base,p,e2,Buffer.from([2]))).code,A.OK);
  const relay=s.relay,before=await checkpoint(s.base,relay);
  assert.equal(statSync(join(f.directory,'archive-relay.key')).mode&0o777,0o600);
  await f.stop();s=await f.start();
  assert.equal(s.relay,relay);
  const after=await checkpoint(s.base,relay);
  assert.equal(after.count,2n);assert.ok(after.root.equals(before.root));assert.ok(after.root.equals(merkleRoot([idOf(e1),idOf(e2)])));
  assert.equal((await submit(s.base,p,e1,Buffer.from([1]))).code,A.DUP);
  const e3=mk(p,{ts:3n,prev:idOf(e2)});assert.equal((await submit(s.base,p,e3)).code,A.OK);
  const grown=await checkpoint(s.base,relay);assert.equal(grown.count,3n);assert.ok(grown.root.equals(merkleRoot([idOf(e1),idOf(e2),idOf(e3)])));
  assert.equal((await feed(s.base)).entries.length,3);
});

test('tombstones drop one payload only; the signed entry, its id and the Merkle root stay',async t=>{
  const f=fileSpace(t),s=await f.start(),p=await fresh(s.base);
  const e1=mk(p,{ts:1n,payload:Buffer.from([1,1])}),e2=mk(p,{ts:2n,prev:idOf(e1),payload:Buffer.from([2,2])});
  await submit(s.base,p,e1,Buffer.from([1,1]));await submit(s.base,p,e2,Buffer.from([2,2]));
  const before=await checkpoint(s.base,s.relay),id1=idOf(e1).toString('hex'),id2=idOf(e2).toString('hex');
  assert.equal(s.tombstone(id1),true);assert.equal(s.tombstone(id1),false);assert.equal(s.tombstone('0'.repeat(64)),false);assert.equal(s.tombstone('nope'),false);
  const gone=await fetch(`${s.base}/v1/archive/${id1}/payload`);assert.equal(gone.status,410);assert.equal((await gone.json()).error,'gone');
  assert.deepEqual(Buffer.from(await(await fetch(`${s.base}/v1/archive/${id1}`)).arrayBuffer()),e1);
  assert.deepEqual(Buffer.from(await(await fetch(`${s.base}/v1/archive/${id2}/payload`)).arrayBuffer()),Buffer.from([2,2]));
  const list=(await feed(s.base)).entries;assert.deepEqual(list.map(e=>e.gone),[true,false]);
  const after=await checkpoint(s.base,s.relay);assert.equal(after.count,2n);assert.ok(after.root.equals(before.root));

  const db=new DatabaseSync(f.dbPath);
  assert.throws(()=>db.exec('DELETE FROM archive'),/append_only/);
  assert.throws(()=>db.exec("UPDATE archive SET entry=x'00'"),/append_only/);
  assert.throws(()=>db.exec('UPDATE archive SET gone=0 WHERE seq=1'),/append_only/);                   // a tombstone cannot be undone
  assert.throws(()=>db.exec("UPDATE archive SET payload=x'00' WHERE seq=1"),/append_only/);
  assert.throws(()=>db.exec('UPDATE archive SET bytes=0 WHERE seq=2'),/append_only/);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM archive').get().n,2);
  db.close();
});

test('a failed insert rolls back completely: nothing stored, root unchanged, the same entry succeeds later',async t=>{
  const f=fileSpace(t),s=await f.start(),p=await fresh(s.base),e=mk(p,{payload:Buffer.from([5])});
  const db=new DatabaseSync(f.dbPath);
  db.exec("CREATE TRIGGER fail_insert BEFORE INSERT ON archive BEGIN SELECT RAISE(ABORT,'injected_failure'); END;");
  const failed=await submit(s.base,p,e,Buffer.from([5]));
  assert.equal(failed.status,400);assert.equal(failed.type,'application/json');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM archive').get().n,0);
  assert.equal((await checkpoint(s.base,s.relay)).count,0n);
  db.exec('DROP TRIGGER fail_insert');db.close();
  const ok=await submit(s.base,p,e,Buffer.from([5]));assert.equal(ok.code,A.OK);                      // not "dup": the failed attempt left no trace
  const cp=await checkpoint(s.base,s.relay);assert.equal(cp.count,1n);assert.ok(cp.root.equals(merkleRoot([idOf(e)])));
});

test('archive options are validated',()=>{
  for(const bad of [{archivePayloadBytes:0},{archivePayloadBytes:1048577},{archiveIdentityEntries:1.5},{archiveEntries:-1},{archiveBytes:0},{archiveKey:Buffer.alloc(31)},{archiveKey:'x'}])
    assert.throws(()=>createSpace({powBits:8,...bad}),RangeError,JSON.stringify(bad));
});

test('operator command tombstones one payload of a running archive and changes nothing else',async t=>{
  const space=fileSpace(t),{base,relay}=await space.start(),peer=await fresh(base);
  const payload=Buffer.from([1,2,3]),e=mk(peer,{payload}),id=idOf(e).toString('hex');
  assert.equal((await submit(base,peer,e,payload)).code,A.OK);
  const before=await checkpoint(base,relay);
  const run=args=>new Promise(resolve=>execFile(process.execPath,['scripts/tombstone.mjs',...args],{timeout:30000},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout:stdout.trim(),stderr})));
  assert.equal((await fetch(`${base}/v1/archive/${id}/payload`)).status,200);
  const done=await run([space.dbPath,id]);assert.equal(done.code,0);assert.equal(done.stdout,'tombstoned');
  assert.equal((await fetch(`${base}/v1/archive/${id}/payload`)).status,410);
  const after=await checkpoint(base,relay);assert.equal(after.count,1n);assert.ok(after.root.equals(before.root));
  assert.equal((await feed(base)).entries[0].gone,true);
  assert.equal((await run([space.dbPath,id])).code,1);                                  // already removed
  assert.equal((await run([space.dbPath,'0'.repeat(64)])).code,1);                      // no such entry
  assert.equal((await run([space.dbPath,'zz'])).code,2);assert.equal((await run([])).code,2);
  const missing=join(space.directory,'missing.sqlite');
  assert.equal((await run([missing,id])).code,2);assert.equal(existsSync(missing),false); // never creates a database
});

test('payloads far larger than ordinary writes are accepted up to the configured cap, and exactly that cap',async t=>{
  const {base}=await setup(t,{archivePayloadBytes:100000}),p=await fresh(base);
  const big=randomBytes(60000),e=mk(p,{payload:big}),r=await submit(base,p,e,big);        // well over the 24 KiB body limit of other writes
  assert.equal(r.status,201);assert.equal(r.code,A.OK);
  const back=Buffer.from(await(await fetch(`${base}/v1/archive/${idOf(e).toString('hex')}/payload`)).arrayBuffer());
  assert.ok(back.equals(big));
  const exact=randomBytes(100000),e2=mk(p,{payload:exact,prev:idOf(e)});
  assert.equal((await submit(base,p,e2,exact)).code,A.OK);
  const over=randomBytes(100001),e3=mk(p,{payload:over,prev:idOf(e2)});
  assert.equal((await submit(base,p,e3,over)).code,A.MALFORMED);                         // the cap is exact, not rounded up by the body limit
  assert.equal((await feed(base)).count,2);
});
