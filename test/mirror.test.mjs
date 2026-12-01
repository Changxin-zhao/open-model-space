import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,mkdtempSync,readdirSync,readFileSync,writeFileSync,rmSync,existsSync,unlinkSync,cpSync} from 'node:fs';
import http from 'node:http';
import {join} from 'node:path';
import {execFile} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {setup,identity,signedRequest,registerPeer} from './helpers.mjs';
import {mirror,MirrorError} from '../mirror.mjs';
import {seal,decode,merkleRoot,signCheckpoint,keyFromSeed,sha,u32,A,MerkleFrontier} from '../archive.mjs';

const submit=async(base,peer,entry,payload=Buffer.alloc(0))=>{
  const r=await fetch(base+'/v1/archive',signedRequest(peer,'/v1/archive',Buffer.concat([u32(entry.length),entry,payload])));
  const b=Buffer.from(await r.arrayBuffer());assert.equal(b[0],A.OK,`submit code ${b[0]}`);return b;
};
const fresh=async base=>{const p=identity();assert.equal((await registerPeer(base,p)).status,201);return p;};
const workDir=t=>{mkdirSync('.test-data',{recursive:true});const d=mkdtempSync(join('.test-data','mirror-'));t.after(()=>rmSync(d,{recursive:true,force:true}));return d;};
const opts={pace:0,retries:0,sleep:async()=>{}};
const fails=async(promise,code)=>{await assert.rejects(promise,e=>{assert.ok(e instanceof MirrorError,String(e));if(code)assert.equal(e.code,code,e.message);return true;});};

// n entries per peer, a chain per peer; every later entry refers to the very first entry so refs are exercised
async function fill(base,peers,perPeer,state={ids:[],log:[],last:new Map(),n:0}){
  for(const peer of peers)for(let i=0;i<perPeer;i++){
    const payload=Buffer.from([state.n&255,i,7]),prev=state.last.get(peer);
    const e=seal({ts:BigInt(state.n),payload,prev,refs:state.ids.length?[state.ids[0]]:undefined},peer.privateKey);
    await submit(base,peer,e,payload);
    const id=decode(e).id;state.last.set(peer,id);state.ids.push(id);state.log.push({peer,e,payload});state.n++;
  }
  return state;
}
const files=(dir,sub)=>readdirSync(join(dir,sub)).sort();

test('mirror stores, verifies and resumes: entries, payloads, pinned relay key and checkpoints',async t=>{
  const {base,relay}=await setup(t),dir=workDir(t),peers=[await fresh(base),await fresh(base)];
  const state=await fill(base,peers,3);
  const first=await mirror(base,dir,opts);
  assert.equal(first.count,6);assert.equal(first.committed,6);assert.equal(first.fetched,6);assert.equal(first.payloads,6);assert.equal(first.pending,0);
  assert.equal(first.relay,relay);assert.equal(first.root,merkleRoot(state.ids).toString('hex'));
  assert.equal(readFileSync(join(dir,'relay.key'),'utf8').trim(),relay);
  assert.equal(files(dir,'entries').length,6);assert.equal(files(dir,'payloads').length,6);assert.equal(files(dir,'checkpoints').length,1);
  state.ids.forEach(id=>assert.deepEqual(readFileSync(join(dir,'payloads',`${id.toString('hex')}.bin`)).length,3));

  const again=await mirror(base,dir,opts);                                       // nothing new: nothing fetched
  assert.equal(again.fetched,0);assert.equal(again.payloads,0);assert.equal(again.count,6);assert.equal(files(dir,'checkpoints').length,1);

  await fill(base,peers,2,state);
  const more=await mirror(base,dir,opts);
  assert.equal(more.local_before,6);assert.equal(more.fetched,4);assert.equal(more.count,10);assert.equal(more.root,merkleRoot(state.ids).toString('hex'));
  assert.equal(files(dir,'checkpoints').length,2);

  const second=workDir(t),copy=await mirror(base,second,{...opts,relay});        // a second mirror pinned by the key given up front
  assert.equal(copy.root,more.root);assert.equal(copy.count,10);
});

test('an empty archive can be mirrored and then followed',async t=>{
  const {base}=await setup(t),dir=workDir(t);
  const empty=await mirror(base,dir,opts);
  assert.equal(empty.count,0);assert.equal(empty.fetched,0);assert.equal(empty.root,merkleRoot([]).toString('hex'));
  const peer=await fresh(base),state=await fill(base,[peer],1);
  assert.equal((await mirror(base,dir,opts)).root,merkleRoot(state.ids).toString('hex'));
});

test('a payload the relay later tombstones stays in the mirror; one removed before mirroring is recorded as gone',async t=>{
  const {base,tombstone}=await setup(t),dir=workDir(t),peer=await fresh(base);
  const state=await fill(base,[peer],3);
  await mirror(base,dir,opts);
  assert.equal(tombstone(state.ids[0].toString('hex')),true);
  const after=await mirror(base,dir,opts);
  assert.equal(after.fetched,0);assert.equal(after.count,3);
  assert.equal(readFileSync(join(dir,'payloads',`${state.ids[0].toString('hex')}.bin`)).length,3);   // we kept what was removed upstream

  assert.equal(tombstone(state.ids[1].toString('hex')),true);
  const late=workDir(t),fromScratch=await mirror(base,late,opts);
  assert.equal(fromScratch.count,3);assert.equal(fromScratch.payloads,1);assert.equal(fromScratch.gone,2);
  assert.equal(files(late,'gone').length,2);assert.ok(existsSync(join(late,'gone',state.ids[1].toString('hex'))));
  assert.equal(fromScratch.root,merkleRoot(state.ids).toString('hex'));                                // the Merkle root is unchanged by tombstones
});

test('local files are re-verified on every run: tampering with an entry, a payload or the history is detected',async t=>{
  const {base}=await setup(t),peers=[await fresh(base),await fresh(base)];
  await fill(base,peers,3);
  const dir=workDir(t);await mirror(base,dir,opts);
  const entryFiles=files(dir,'entries'),target=join(dir,'entries',entryFiles[2]);
  const original=readFileSync(target);

  const flipped=Buffer.from(original);flipped[100]^=1;writeFileSync(target,flipped);
  await fails(mirror(base,dir,opts),'local_corrupt');
  writeFileSync(target,original);
  assert.equal((await mirror(base,dir,opts)).count,6);                           // restoring the bytes restores the mirror

  const payloadFile=join(dir,'payloads',files(dir,'payloads')[0]);
  const payload=readFileSync(payloadFile);writeFileSync(payloadFile,Buffer.from([9,9,9]));
  await fails(mirror(base,dir,opts),'local_corrupt');
  writeFileSync(payloadFile,payload);

  const middle=join(dir,'entries',entryFiles[1]),middleBytes=readFileSync(middle);
  unlinkSync(middle);                                                              // a hole in the middle cannot pass
  await assert.rejects(mirror(base,dir,opts),e=>e instanceof MirrorError);
  writeFileSync(middle,middleBytes);
  assert.equal((await mirror(base,dir,opts)).count,6);
  const rebuilt=workDir(t);assert.equal((await mirror(base,rebuilt,opts)).count,6);

  unlinkSync(join(rebuilt,'entries',files(rebuilt,'entries').at(-1)));             // losing the newest entry is simply fetched again
  assert.equal((await mirror(base,rebuilt,opts)).fetched,1);

  writeFileSync(join(rebuilt,'relay.key'),'00'.repeat(32)+'\n');                   // a pinned key that is not the relay's
  await fails(mirror(base,rebuilt,opts),'relay_changed');
  writeFileSync(join(rebuilt,'relay.key'),'zz\n');
  await fails(mirror(base,rebuilt,opts),'local_corrupt');
});

// A relay under test control: same real server, but every response passes through `edit`, and the relay key is known so a forged checkpoint is correctly signed.
async function hostile(t,edit){
  const seed=randomBytes(32),app=await setup(t,{archiveKey:seed});
  const relayKey=keyFromSeed(seed),real=globalThis.fetch;
  const wrapped=async(url,init)=>{
    const res=await real(url,init),path=new URL(url).pathname+new URL(url).search;
    const replaced=await edit({path,res,relayKey,body:async()=>Buffer.from(await res.clone().arrayBuffer())});
    return replaced??res;
  };
  return {...app,seed,relayKey,wrapped};
}
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{'content-type':'application/json'}});
const bytes=(buf,status=200)=>new Response(buf,{status});

test('a relay that cannot account for its own history is caught, and a failed sync leaves the mirror as it was',async t=>{
  let mode='honest';const modes={};
  const r=await hostile(t,async({path,res,relayKey,body})=>{
    const fn=modes[mode];return fn?fn({path,res,relayKey,body}):undefined;
  });
  const peers=[await fresh(r.base),await fresh(r.base)];
  const state=await fill(r.base,peers,3);
  const dir=workDir(t),run=(d=dir,extra={})=>mirror(r.base,d,{...opts,fetch:r.wrapped,...extra});
  await run();
  const stored=files(dir,'entries');assert.equal(stored.length,6);
  await fill(r.base,peers,1,state);                                              // 8 entries on the relay now

  const listOf=async(path,res,edit)=>{const j=await res.json();edit(j);return json(j);};
  const forged=(relayKey,count,ids)=>bytes(signCheckpoint(relayKey,BigInt(count),merkleRoot(ids),BigInt(Math.floor(Date.now()/1000))));

  modes.rootlie=async({path,relayKey})=>path==='/v1/archive/checkpoint'?forged(relayKey,8,state.ids.map(()=>randomBytes(32))):undefined;
  mode='rootlie';await fails(run(),'root_mismatch');
  assert.deepEqual(files(dir,'entries'),stored);                                  // the two new entries were not kept

  modes.shrunk=async({path,relayKey})=>path==='/v1/archive/checkpoint'?forged(relayKey,4,state.ids.slice(0,4)):undefined;     // honest prefix, but the relay lost entries
  mode='shrunk';await fails(run(),'history_shrank');

  modes.forgetful=async({path,res})=>path.startsWith('/v1/archive?after=')?listOf(path,res,j=>{j.entries=[];}):undefined;   // lists less than it committed to
  mode='forgetful';await fails(run(),'incomplete');
  assert.deepEqual(files(dir,'entries'),stored);

  modes.reorder=async({path,res})=>path.startsWith('/v1/archive?after=')?listOf(path,res,j=>{j.entries.reverse();}):undefined;
  mode='reorder';await fails(run(),'order');

  modes.skipped=async({path,res})=>path.startsWith('/v1/archive?after=')?listOf(path,res,j=>{j.entries.splice(0,1);}):undefined;
  mode='skipped';await assert.rejects(run(),e=>e instanceof MirrorError);
  assert.deepEqual(files(dir,'entries'),stored);

  modes.badid=async({path,res})=>path.startsWith('/v1/archive?after=')?listOf(path,res,j=>{j.entries[0].id='ab'.repeat(32);}):undefined;
  mode='badid';await fails(run(),'id_mismatch');

  modes.b64=async({path,res})=>path.startsWith('/v1/archive?after=')?listOf(path,res,j=>{j.entries[0].entry+='\n';}):undefined;     // same bytes, not the canonical base64 text
  mode='b64';await fails(run(),'list_invalid');
  modes.junk=async({path,res})=>path.startsWith('/v1/archive?after=')?listOf(path,res,j=>{j.entries[0].entry='AAAA';}):undefined;
  mode='junk';await fails(run(),'malformed');
  modes.notjson=async({path})=>path.startsWith('/v1/archive?after=')?new Response('nope',{status:200}):undefined;
  mode='notjson';await fails(run(),'list_invalid');
  assert.deepEqual(files(dir,'entries'),stored);
  modes.status=async({path})=>path.startsWith('/v1/archive?after=')?new Response('x',{status:500}):undefined;
  mode='status';await fails(run(),'http');
  assert.deepEqual(files(dir,'entries'),stored);

  modes.badpayload=async({path})=>/\/payload$/.test(path)?bytes(Buffer.from([1,2,3])):undefined;
  mode='badpayload';await fails(run(),'payload_mismatch');

  modes.badcheckpoint=async({path,body})=>{if(path!=='/v1/archive/checkpoint')return;const b=await body();b[100]^=1;return bytes(b);};
  mode='badcheckpoint';await fails(run(),'checkpoint_invalid');
  modes.shortcheckpoint=async({path})=>path==='/v1/archive/checkpoint'?bytes(Buffer.alloc(300,1)):undefined;
  mode='shortcheckpoint';await fails(run(),'too_large');

  modes.otherkey=async({path})=>{if(path!=='/v1/archive/checkpoint')return;const k=keyFromSeed(randomBytes(32));return bytes(signCheckpoint(k,8n,merkleRoot(state.ids),1n));};
  mode='otherkey';await fails(run(),'relay_changed');

  modes.huge=async({path})=>path.startsWith('/v1/archive?after=')?bytes(Buffer.alloc(5000,32)):undefined;
  mode='huge';await fails(run(workDir(t),{maxPage:1000}),'too_large');                   // a fresh mirror: this one has to list from the start (dir is already complete)

  mode='honest';                                                                    // after all of that, the honest relay still syncs
  const ok=await run();
  assert.equal(ok.count,8);assert.equal(ok.root,merkleRoot(state.ids).toString('hex'));
  assert.equal(ok.fetched,0);assert.equal(ok.payloads,2);                           // the two entries were stored once the real checkpoint vouched for them; their payloads are fetched now
});

test('a relay restored from an older backup is detected even though every entry in it is genuine',async t=>{
  const seed=randomBytes(32),old=await setup(t,{archiveKey:seed}),peers=[await fresh(old.base),await fresh(old.base)];
  const state=await fill(old.base,peers,2);
  const dir=workDir(t);
  assert.equal((await mirror(old.base,dir,opts)).count,4);                         // the mirror saw 4 ...
  await fill(old.base,peers,1,state);
  assert.equal((await mirror(old.base,dir,opts)).count,6);                         // ... and then 6

  const restored=await setup(t,{archiveKey:seed});                                 // same relay key; its state is the backup taken at 4 entries
  for(const peer of peers)assert.equal((await registerPeer(restored.base,peer)).status,201);
  for(const {peer,e,payload} of state.log.slice(0,4))await submit(restored.base,peer,e,payload);
  const cp=await(await fetch(restored.base+'/v1/archive/checkpoint')).arrayBuffer();
  assert.equal(Buffer.from(cp).readBigUInt64BE(0),4n);
  await fails(mirror(restored.base,dir,opts),'history_shrank');
  const fresh4=workDir(t);assert.equal((await mirror(restored.base,fresh4,opts)).count,4);   // a mirror with no memory cannot tell, which is why mirrors keep their checkpoints
});

test('a mirror that was interrupted resumes where it stopped',async t=>{
  const {base}=await setup(t),peers=[];
  for(let i=0;i<5;i++)peers.push(await fresh(base));
  const state=await fill(base,peers,8);                                            // 40 entries: two list pages
  const dir=workDir(t);let lists=0;
  const flaky=async(url,init)=>{if(new URL(url).pathname==='/v1/archive'&&++lists===2)throw new TypeError('fetch failed');return fetch(url,init);};
  await fails(mirror(base,dir,{...opts,fetch:flaky}),'network');
  assert.equal(files(dir,'entries').length,32);
  const done=await mirror(base,dir,opts);
  assert.equal(done.local_before,32);assert.equal(done.fetched,8);assert.equal(done.count,40);assert.equal(done.root,merkleRoot(state.ids).toString('hex'));
  assert.equal(files(dir,'payloads').length,40);
});

test('a rate-limited relay is waited for, then given up on',async t=>{
  const {base}=await setup(t),peer=await fresh(base);
  await fill(base,[peer],1);
  const waits=[];let denied=2;
  const limited=async(url,init)=>denied-->0?new Response('{}',{status:429}):fetch(url,init);
  const ok=await mirror(base,workDir(t),{...opts,retries:4,sleep:async ms=>{waits.push(ms);},fetch:limited});
  assert.equal(ok.count,1);assert.deepEqual(waits,[2000,4000]);
  await fails(mirror(base,workDir(t),{...opts,retries:1,fetch:async()=>new Response('{}',{status:429})}),'rate_limited');
});

test('command line: prints one JSON line on success and exits non-zero with the reason on failure',async t=>{
  const {base}=await setup(t),peer=await fresh(base);
  await fill(base,[peer],2);
  const run=args=>new Promise(resolve=>execFile(process.execPath,['mirror.mjs',...args],{timeout:30000,env:{...process.env,OMS_MIRROR_PACE_MS:'0'}},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout,stderr})));
  const dir=workDir(t),ok=await run([base,dir]);
  assert.equal(ok.code,0);const out=JSON.parse(ok.stdout);assert.equal(out.count,2);assert.equal(out.fetched,2);
  const bad=await run([base,dir,'00'.repeat(32)]);
  assert.equal(bad.code,1);assert.match(bad.stderr,/^relay_changed/);
  const usage=await run([]);assert.equal(usage.code,2);
});

test('entries held locally but not yet vouched for still count against a relay that now commits to less',async t=>{
  const seed=randomBytes(32),peers=[];
  const app=await setup(t,{archiveKey:seed}),base=app.base,relayKey=keyFromSeed(seed);
  for(let i=0;i<5;i++)peers.push(await fresh(base));
  const state=await fill(base,peers,8);
  const dir=workDir(t);let lists=0;
  const flaky=async(url,init)=>{if(new URL(url).pathname==='/v1/archive'&&++lists===2)throw new TypeError('fetch failed');return fetch(url,init);};
  await fails(mirror(base,dir,{...opts,fetch:flaky}),'network');
  assert.equal(files(dir,'entries').length,32);assert.equal(files(dir,'checkpoints').length,0);
  const forging=async(url,init)=>new URL(url).pathname==='/v1/archive/checkpoint'?bytes(signCheckpoint(relayKey,10n,merkleRoot(state.ids.slice(0,10)),1n)):fetch(url,init);
  await fails(mirror(base,dir,{...opts,fetch:forging}),'history_shrank');
});

test('a local store swapped for another history is caught by the checkpoints stored earlier',async t=>{
  const seed=randomBytes(32),one=await setup(t,{archiveKey:seed}),two=await setup(t,{archiveKey:seed});
  await fill(one.base,[await fresh(one.base)],3);
  await fill(two.base,[await fresh(two.base)],5);
  const a=workDir(t),b=workDir(t);
  assert.equal((await mirror(one.base,a,opts)).count,3);assert.equal((await mirror(two.base,b,opts)).count,5);
  for(const sub of ['entries','payloads','gone']){rmSync(join(a,sub),{recursive:true,force:true});cpSync(join(b,sub),join(a,sub),{recursive:true});}
  await fails(mirror(two.base,a,opts),'history_changed');
});

test('requests never follow redirects and always carry a timeout',async t=>{
  const {base}=await setup(t),peer=await fresh(base);
  await fill(base,[peer],1);
  const seen=[],spy=async(url,init)=>{seen.push(init);return fetch(url,init);};
  await mirror(base,workDir(t),{...opts,fetch:spy});
  assert.ok(seen.length>=3);assert.ok(seen.every(i=>i.redirect==='error'&&i.signal instanceof AbortSignal));
  const hop=http.createServer((req,res)=>{res.writeHead(302,{location:`http://127.0.0.1:${hop.address().port}/elsewhere`});res.end();});
  await new Promise(r=>hop.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>{hop.closeAllConnections();hop.close(r);}));
  await fails(mirror(`http://127.0.0.1:${hop.address().port}`,workDir(t),opts),'network');
});

test('size bounds: an entry over maxEntry is refused and nothing is kept',async t=>{
  const {base}=await setup(t),peer=await fresh(base);
  await fill(base,[peer],2);
  const dir=workDir(t);
  await fails(mirror(base,dir,{...opts,maxEntry:100}),'too_large');
  assert.equal(files(dir,'entries').length,0);
  assert.equal((await mirror(base,dir,opts)).count,2);
});

// A relay that follows no rules: it commits, with a key of its own, to exactly the history it is given.
// The mirror must hold such a history to the archive rules itself, because a correct signature and Merkle root prove only who said it.
function fakeRelay(history,{payloadStatus=200,seed=randomBytes(32),commit=history.length}={}){
  const relayKey=keyFromSeed(seed),ids=history.map(e=>sha(e)),seen=[];
  const fetchFn=async url=>{
    const u=new URL(url),path=u.pathname;seen.push(path);
    if(path==='/v1/archive/checkpoint')return bytes(signCheckpoint(relayKey,BigInt(commit),merkleRoot(ids.slice(0,commit)),1n));
    if(path==='/v1/archive'){
      const after=Number(u.searchParams.get('after'));
      const entries=history.map((e,i)=>({seq:i+1,id:ids[i].toString('hex'),entry:e.toString('base64'),gone:false,t:0})).filter(x=>x.seq>after).slice(0,32);
      return json({entries,next_cursor:entries.at(-1)?.seq??after,count:history.length});
    }
    if(/\/payload$/.test(path))return bytes(Buffer.alloc(0),payloadStatus);
    return new Response('',{status:404});
  };
  return {fetch:fetchFn,seen};
}
const entry=(peer,spec={})=>seal({ts:1n,payload:Buffer.alloc(0),...spec},peer.privateKey);
const idOf=e=>decode(e).id;

test('a relay that commits to a history breaking the archive rules is refused for the specific rule, and nothing is kept',async t=>{
  const a=identity(),b=identity();
  const a1=entry(a),a2=entry(a,{ts:2n,prev:idOf(a1),refs:[idOf(a1)]}),b1=entry(b,{ts:3n,refs:[idOf(a2)]}),a3=entry(a,{ts:4n,prev:idOf(a2),final:true});

  const good=fakeRelay([a1,a2,b1,a3]),dir=workDir(t);                            // control: a rule-abiding history passes
  const ok=await mirror('http://relay.invalid',dir,{...opts,fetch:good.fetch});
  assert.equal(ok.count,4);assert.equal(ok.payloads,4);assert.equal(ok.root,merkleRoot([a1,a2,b1,a3].map(idOf)).toString('hex'));

  const forgedSig=Buffer.from(a1);forgedSig[forgedSig.length-1]^=1;
  const forkA=entry(a,{ts:5n,prev:idOf(a1)}),afterFinal=entry(a,{ts:5n,prev:idOf(a3)});
  const cases=[
    ['signature',[forgedSig]],
    ['duplicate',[a1,a1]],
    ['after_final',[a1,a2,a3,afterFinal]],
    ['chain',[entry(a,{prev:randomBytes(32)})]],                                  // a first entry that claims a predecessor
    ['chain',[a1,entry(a,{ts:2n})]],                                              // a later entry that claims none
    ['chain',[a1,a2,forkA]],                                                      // two entries following the same predecessor
    ['refs',[entry(a,{refs:[randomBytes(32)]})]],                                 // refers to something that does not exist
    ['refs',[entry(a,{refs:[idOf(b1)]}),b1]],                                     // refers to something that comes later
    ['malformed',[Buffer.alloc(200,1)]],
  ];
  for(const [code,history] of cases){
    const into=workDir(t);
    await fails(mirror('http://relay.invalid',into,{...opts,fetch:fakeRelay(history).fetch}),code);
    assert.equal(files(into,'entries').length,0,code);assert.equal(files(into,'checkpoints').length,0,code);assert.ok(!existsSync(join(into,'relay.key')),code);
  }
});

test('a payload removed between listing and download is recorded as gone; any other failure leaves it to be fetched later',async t=>{
  const a=identity(),a1=entry(a),a2=entry(a,{ts:2n,prev:idOf(a1)});
  const seed=randomBytes(32),dir=workDir(t),gone=await mirror('http://relay.invalid',dir,{...opts,fetch:fakeRelay([a1,a2],{payloadStatus:410,seed}).fetch});
  assert.equal(gone.gone,2);assert.equal(gone.payloads,0);assert.equal(gone.pending,0);
  assert.equal(files(dir,'gone').length,2);assert.equal(files(dir,'payloads').length,0);
  const again=fakeRelay([a1,a2],{payloadStatus:410,seed});
  assert.equal((await mirror('http://relay.invalid',dir,{...opts,fetch:again.fetch})).gone,0);
  assert.ok(!again.seen.some(p=>p.endsWith('/payload')));                          // a payload recorded as gone is not asked for again

  const later=workDir(t),failing=await mirror('http://relay.invalid',later,{...opts,fetch:fakeRelay([a1,a2],{payloadStatus:500,seed}).fetch});
  assert.equal(failing.pending,2);assert.equal(failing.gone,0);assert.equal(files(later,'gone').length,0);
  const recovered=await mirror('http://relay.invalid',later,{...opts,fetch:fakeRelay([a1,a2],{seed}).fetch});
  assert.equal(recovered.payloads,2);assert.equal(recovered.pending,0);
});

test('real 410 JSON after listing is gone even for small and empty payloads',async t=>{
  const {base,tombstone}=await setup(t),peer=await fresh(base);
  let prev;
  for(const payload of [Buffer.alloc(0),Buffer.from('x')]){
    const e=entry(peer,{payload,prev});await submit(base,peer,e,payload);prev=idOf(e);
  }
  let removed=0;
  const fetchFn=async(url,init)=>{
    const match=new URL(url).pathname.match(/\/([0-9a-f]{64})\/payload$/);
    if(match){assert.equal(tombstone(match[1]),true);removed++;}
    return fetch(url,init);
  };
  const dir=workDir(t),result=await mirror(base,dir,{...opts,fetch:fetchFn});
  assert.equal(removed,2);assert.equal(result.gone,2);assert.equal(result.pending,0);
  assert.equal(files(dir,'gone').length,2);assert.equal(files(dir,'payloads').length,0);
});

test('by default a mirror makes at most one request per second, and the pace can be changed',async t=>{
  const {base}=await setup(t),peer=await fresh(base);
  await fill(base,[peer],2);
  const waits=[];let requests=0;
  const spy=async(url,init)=>{requests++;return fetch(url,init);};
  const ok=await mirror(base,workDir(t),{retries:0,sleep:async ms=>{waits.push(ms);},fetch:spy});   // no pace given: the default applies
  assert.equal(ok.count,2);assert.equal(requests,4);                                                 // checkpoint, one list page (no further page once the committed count is reached), two payloads
  assert.equal(waits.length,requests-1);assert.ok(waits.every(ms=>ms>800&&ms<=1000),waits.join());
  const quick=[];await mirror(base,workDir(t),{retries:0,pace:250,sleep:async ms=>{quick.push(ms);},fetch:spy});
  assert.ok(quick.length>0&&quick.every(ms=>ms>150&&ms<=250),quick.join());
});

const chain=(peer,n)=>{const out=[];for(let i=0;i<n;i++)out.push(entry(peer,{ts:BigInt(i),prev:i?idOf(out[i-1]):undefined}));return out;};
const lists=relay=>relay.seen.filter(p=>p.startsWith('/v1/archive')&&!p.includes('checkpoint')&&!p.endsWith('/payload')).length;

test('a mirror syncs only up to the count its relay committed to, however much more the relay is willing to list',async t=>{
  const a=identity(),history=chain(a,40),seed=randomBytes(32),dir=workDir(t);
  const first=fakeRelay(history,{commit:5,seed});                                   // lists 40 entries but has only vouched for 5
  const r=await mirror('http://relay.invalid',dir,{...opts,fetch:first.fetch});
  assert.equal(r.count,5);assert.equal(r.committed,5);assert.equal(r.fetched,5);
  assert.equal(files(dir,'entries').length,5);assert.equal(lists(first),1);          // one page, and no request for another
  assert.equal(r.root,merkleRoot(history.slice(0,5).map(idOf)).toString('hex'));

  const again=fakeRelay(history,{commit:5,seed});
  assert.equal((await mirror('http://relay.invalid',dir,{...opts,fetch:again.fetch})).fetched,0);
  assert.equal(lists(again),0);                                                      // already complete: nothing to ask for

  const later=fakeRelay(history,{commit:12,seed});                                  // the relay's next checkpoint covers more
  const l=await mirror('http://relay.invalid',dir,{...opts,fetch:later.fetch});
  assert.equal(l.count,12);assert.equal(l.fetched,7);assert.equal(files(dir,'entries').length,12);
});

test('a run has a budget for requests, bytes, entries and time; what was verified is kept and the next run continues',async t=>{
  const a=identity(),history=chain(a,200),seed=randomBytes(32),relay=()=>fakeRelay(history,{seed});
  const budgeted=async(extra,what)=>{
    const dir=workDir(t);
    await assert.rejects(mirror('http://relay.invalid',dir,{...opts,fetch:relay().fetch,...extra}),e=>{assert.ok(e instanceof MirrorError);assert.equal(e.code,'budget',e.message);assert.equal(e.message,`budget: ${what}`);return true;});
    assert.equal(files(dir,'checkpoints').length,0);                                 // nothing unverified is vouched for
    return dir;
  };

  const byEntries=await budgeted({maxEntries:50},'entries');
  assert.equal(files(byEntries,'entries').length,50);                                // the verified prefix was kept ...
  const resumed=await mirror('http://relay.invalid',byEntries,{...opts,fetch:relay().fetch});
  assert.equal(resumed.count,200);assert.equal(resumed.local_before,50);assert.equal(resumed.fetched,150);   // ... and the next run carries on from it
  assert.equal(resumed.budget,null);assert.equal(resumed.pending,0);

  const byRequests=await budgeted({maxRequests:3},'requests');                       // checkpoint, two list pages, then no more
  assert.equal(files(byRequests,'entries').length,64);

  const byBytes=await budgeted({maxBytes:2000},'bytes');                             // the first list page alone is larger than what is left
  assert.equal(files(byBytes,'entries').length,0);

  let clock=0;
  const slow=fakeRelay(history,{seed}),timed=async(url,init)=>{clock+=1000;return slow.fetch(url,init);};   // every request takes a second
  const byTime=workDir(t);
  await assert.rejects(mirror('http://relay.invalid',byTime,{...opts,fetch:timed,now:()=>clock,sleep:async ms=>{clock+=ms;},maxMs:4500}),e=>e instanceof MirrorError&&e.message==='budget: time');
  assert.ok(files(byTime,'entries').length>0&&files(byTime,'entries').length<200);

  const full=await mirror('http://relay.invalid',workDir(t),{...opts,fetch:relay().fetch});            // what a complete run receives in all
  const exact=await mirror('http://relay.invalid',workDir(t),{...opts,fetch:relay().fetch,maxBytes:full.bytes});
  assert.equal(exact.budget,'bytes');assert.equal(exact.count,200);assert.equal(exact.payloads,0);      // all of it received: not one request more
  await budgeted({maxBytes:full.bytes-1},'bytes');                                    // one byte short, spread over several responses

  for(const bad of [{maxEntries:0},{maxMs:-1},{maxBytes:NaN},{maxRequests:'x'}])await fails(mirror('http://relay.invalid',workDir(t),{...opts,fetch:relay().fetch,...bad}),'budget_option');
});

test('time budget stops local verification without removing trusted files',async t=>{
  const history=chain(identity(),3),relay=fakeRelay(history),dir=workDir(t);
  await mirror('http://relay.invalid',dir,{...opts,fetch:relay.fetch});
  const stored=files(dir,'entries'),checkpoints=files(dir,'checkpoints');let clock=0,verified=0;
  const add=MerkleFrontier.prototype.add;
  t.mock.method(MerkleFrontier.prototype,'add',function(...args){verified++;clock+=100;return add.apply(this,args);});
  const fetchFn=async(...args)=>{const res=await relay.fetch(...args);clock=0;verified=0;return res;};
  await assert.rejects(mirror('http://relay.invalid',dir,{...opts,fetch:fetchFn,now:()=>clock,maxMs:100}),{code:'budget',message:'budget: time'});
  assert.equal(verified,1);assert.deepEqual(files(dir,'entries'),stored);assert.deepEqual(files(dir,'checkpoints'),checkpoints);
});

test('time budget stops entry processing and resumes the retained prefix',async t=>{
  const history=chain(identity(),4),relay=fakeRelay(history),dir=workDir(t);let clock=0;
  const add=MerkleFrontier.prototype.add;
  const mocked=t.mock.method(MerkleFrontier.prototype,'add',function(...args){clock+=50;return add.apply(this,args);});
  const fetchFn=async(...args)=>{const res=await relay.fetch(...args);clock=0;return res;};
  await assert.rejects(mirror('http://relay.invalid',dir,{...opts,fetch:fetchFn,now:()=>clock,maxMs:100}),{code:'budget',message:'budget: time'});
  assert.equal(files(dir,'entries').length,2);assert.equal(files(dir,'checkpoints').length,0);
  mocked.mock.restore();
  const done=await mirror('http://relay.invalid',dir,{...opts,fetch:relay.fetch});
  assert.equal(done.local_before,2);assert.equal(done.fetched,2);assert.equal(done.pending,0);
});

test('time budget is checked before reporting success after the final local write',async t=>{
  const e=entry(identity()),relay=fakeRelay([e]),dir=workDir(t);
  const payloadPath=join(dir,'payloads',`${idOf(e).toString('hex')}.bin`);
  const result=await mirror('http://relay.invalid',dir,{...opts,fetch:relay.fetch,maxMs:100,now:()=>existsSync(payloadPath)?100:0});
  assert.equal(result.budget,'time');assert.equal(result.pending,0);assert.equal(result.payloads,1);
  assert.equal(files(dir,'checkpoints').length,1);
});

for(const phase of ['fetch','body'])test(`run deadline ${phase} abort is time budget with retries zero`,async t=>{
  let clock=0,calls=0;
  const fetchFn=async()=>{
    calls++;
    const abort=()=>{clock=100;throw new DOMException('deadline','TimeoutError');};
    if(phase==='fetch')return abort();
    return {status:200,body:{async *[Symbol.asyncIterator](){abort();}}};
  };
  await assert.rejects(mirror('http://relay.invalid',workDir(t),{...opts,fetch:fetchFn,now:()=>clock,maxMs:100}),{code:'budget',message:'budget: time'});
  assert.equal(calls,1);
});

test('payload body deadline retains the checkpoint and resumes downloads',async t=>{
  const relay=fakeRelay(chain(identity(),2)),dir=workDir(t);let clock=0;
  const fetchFn=async(url,init)=>url.endsWith('/payload')?{status:200,body:{async *[Symbol.asyncIterator](){clock=100;throw new DOMException('deadline','AbortError');}}}:relay.fetch(url,init);
  const result=await mirror('http://relay.invalid',dir,{...opts,fetch:fetchFn,now:()=>clock,maxMs:100});
  assert.equal(result.budget,'time');assert.equal(result.pending,2);assert.equal(files(dir,'checkpoints').length,1);
  const done=await mirror('http://relay.invalid',dir,{...opts,fetch:relay.fetch});
  assert.equal(done.payloads,2);assert.equal(done.pending,0);
});

for(const kind of ['pace','network','rate'])test(`time budget clamps ${kind} waits to the remaining deadline`,async t=>{
  let clock=1000;const waits=[],relay=fakeRelay([]);
  const fetchFn=async(...args)=>{if(kind==='network')throw new TypeError('offline');if(kind==='rate')return json({},503);return relay.fetch(...args);};
  await assert.rejects(mirror('http://relay.invalid',workDir(t),{...opts,fetch:fetchFn,retries:2,pace:kind==='pace'?2000:0,maxMs:100,now:()=>clock,sleep:async ms=>{waits.push(ms);clock+=ms;}}),{code:'budget',message:'budget: time'});
  assert.deepEqual(waits,[100]);
});

for(const phase of ['fetch','body'])test(`command line deadline ${phase} abort exits 3 rather than network failure`,async t=>{
  const code=`let clock=1000;Date.now=()=>clock;globalThis.fetch=async()=>{const abort=()=>{clock=1100;throw new DOMException('deadline','TimeoutError');};${phase==='fetch'?'return abort();':"return {status:200,body:{async *[Symbol.asyncIterator](){abort();}}};"}};process.argv=[process.execPath,'mirror.mjs','http://relay.invalid',${JSON.stringify(workDir(t))}];await import('./mirror.mjs');`;
  const result=await new Promise(resolve=>execFile(process.execPath,['--input-type=module','--eval',code],{timeout:30000,env:{...process.env,OMS_MIRROR_PACE_MS:'0',OMS_MIRROR_MAX_MS:'100'}},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout,stderr})));
  assert.equal(result.code,3);assert.match(result.stderr,/budget: time/);
});

test('when the budget ends during payload downloads, the verified history and its checkpoint are kept and the result says so',async t=>{
  const a=identity(),history=chain(a,3),seed=randomBytes(32),dir=workDir(t);
  const r=await mirror('http://relay.invalid',dir,{...opts,fetch:fakeRelay(history,{seed}).fetch,maxRequests:3});   // checkpoint, one list page, one payload
  assert.equal(r.count,3);assert.equal(r.budget,'requests');assert.equal(r.payloads,1);assert.equal(r.pending,2);
  assert.equal(files(dir,'checkpoints').length,1);
  const done=await mirror('http://relay.invalid',dir,{...opts,fetch:fakeRelay(history,{seed}).fetch});
  assert.equal(done.budget,null);assert.equal(done.payloads,2);assert.equal(done.pending,0);
});

test('the command line reports an exhausted budget with exit status 3 and continues on the next run',async t=>{
  const {base}=await setup(t),peer=await fresh(base);
  await fill(base,[peer],4);
  const dir=workDir(t);
  const run=(env={},target=dir)=>new Promise(resolve=>execFile(process.execPath,['mirror.mjs',base,target],{timeout:30000,env:{...process.env,OMS_MIRROR_PACE_MS:'0',...env}},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout,stderr})));
  const short=await run({OMS_MIRROR_MAX_ENTRIES:'2'});
  assert.equal(short.code,3);assert.match(short.stderr,/budget: entries/);
  assert.equal(files(dir,'entries').length,2);
  const rest=await run();
  assert.equal(rest.code,0);assert.equal(JSON.parse(rest.stdout).count,4);
  const stopped=await run({OMS_MIRROR_MAX_REQUESTS:'1'});                           // checkpoint only: complete history, so nothing to fetch but payloads pending
  assert.equal(stopped.code,0);
  const partial=await run({OMS_MIRROR_MAX_REQUESTS:'3'},workDir(t));                // checkpoint, one list page, one payload: verified, but not finished
  assert.equal(partial.code,3);assert.equal(JSON.parse(partial.stdout).budget,'requests');assert.equal(JSON.parse(partial.stdout).pending,3);
  const bad=await run({OMS_MIRROR_MAX_MS:'0'});
  assert.equal(bad.code,1);assert.match(bad.stderr,/budget_option/);
});
