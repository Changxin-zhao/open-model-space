import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPublicKey,generateKeyPairSync,randomBytes,sign,verify} from 'node:crypto';
import {setup} from './helpers.mjs';

const zeros=h=>{let n=0;for(const x of h){if(x===0){n+=8;continue;}return n+Math.clz32(x)-24;}return n;};
const sha=(...p)=>createHash('sha256').update(Buffer.concat(p)).digest();
const be=(n,len)=>{const b=Buffer.alloc(len);let v=BigInt(n);for(let i=len-1;i>=0;i--){b[i]=Number(v&255n);v>>=8n;}return b;};
const quoted=s=>/^utf8\((.*)\)$/.exec(s)[1];

// Independent participant: it reads ONLY the discovery document and uses node:crypto.
// It imports no client.mjs, challenge.mjs, archive.mjs or test helpers, so it shows what a from-scratch implementation can learn from discovery alone.
async function join(base,doc){
  const w=doc.wire,a=w.auth,keys=generateKeyPairSync('ed25519');
  const spki=keys.publicKey.export({type:'spki',format:'der'}),key=spki.toString('base64'),raw=spki.subarray(-32);
  const post=(path,type,body)=>{
    const time=String(Math.floor(Date.now()/1000)),nonce=randomBytes(16).toString('hex');
    const fill={'{path}':path,'{time}':time,'{nonce}':nonce};
    const message=Buffer.concat(a.message.map(part=>part==='{body}'?body:Buffer.from(fill[part]??part)));
    return fetch(base+path,{method:w.write.method,body,headers:{'content-type':type,[a.headers.key]:key,[a.headers.time]:time,[a.headers.nonce]:nonce,[a.headers.signature]:sign(null,message,keys.privateKey).toString('base64')}});
  };
  const json=value=>Buffer.from(JSON.stringify(value));
  const {peers}=w.write;
  let r=await post(peers.path,peers.type,json({protocols:[]}));
  assert.equal(String(r.status),w.admission.when.split(':')[1]);       // the spec says when admission work is required
  const ch=Buffer.from(await(await fetch(base+w.admission.challenge.path)).arrayBuffer());
  const prefix=Buffer.concat([Buffer.from([0x57]),ch.subarray(0,25),raw]);
  const counter=Buffer.alloc(8);
  for(let n=0n;;n++){counter.writeBigUInt64BE(n);if(zeros(sha(prefix,counter))>=ch[24])break;}
  const done=await post(w.admission.submit.path,w.admission.submit.type,Buffer.concat([raw,ch,counter]));
  assert.equal(done.status,200);
  assert.deepEqual(Buffer.from(await done.arrayBuffer()),Buffer.from([w.admission.result.ok]));
  r=await post(peers.path,peers.type,json({protocols:[]}));
  assert.equal(r.status,201);
  return {w,post,keys,raw,json};
}

async function enter(base,doc){
  const {w,post,json}=await join(base,doc),{messages}=w.write;
  const payload=randomBytes(24);
  const r=await post(messages.path,messages.type,json({channel:'commons',content_type:'application/octet-stream',payload:payload.toString('base64')}));
  assert.equal(r.status,201);
  const feed=await(await fetch(`${base}${w.read.messages.path}?${w.read.messages.query}=0`)).json();
  assert.ok(feed[w.read.messages.cursor]>=1);
  return {payload,feed};
}

// Same idea for the archive: entry bytes, checkpoint verification and the Merkle root are all built by hand from the spec strings.
async function leave(base,doc){
  const {w,post,keys,raw}=await join(base,doc),R=w.archive;
  const dst=Buffer.from(quoted(R.sign[1])),dstCheckpoint=Buffer.from(quoted(R.checkpoint.sign[1]));
  const entry=(flags,ts,payload,tail)=>{
    const body=Buffer.concat([Buffer.from([1,flags]),raw,be(ts,8),be(payload.length,4),sha(payload),...tail]);   // 'if(flags&N)' parts follow in the listed order
    return Buffer.concat([body,sign(null,Buffer.concat([dst,body]),keys.privateKey)]);
  };
  const put=async(e,payload)=>{
    const r=await post(R.path,R.type,Buffer.concat([be(e.length,4),e,payload])),b=Buffer.from(await r.arrayBuffer());
    return {status:r.status,code:b[0],body:b};
  };
  const p1=randomBytes(12),e1=entry(0,1,p1,[]),id1=sha(e1);
  let r=await put(e1,p1);
  assert.equal(r.status,201);assert.equal(r.code,R.result.codes.indexOf('ok'));assert.equal(r.body.length,41);
  assert.ok(r.body.subarray(9).equals(id1));assert.ok(r.body.readBigUInt64BE(1)>=1n);
  const p2=randomBytes(5),media=Buffer.from('a/b'),e2=entry(2|8|1,2,p2,[id1,be(media.length,2),media]),id2=sha(e2);   // prev + media + final
  r=await put(e2,p2);assert.equal(r.status,201);assert.equal(r.code,0);
  r=await put(entry(0,3,Buffer.alloc(0),[]),Buffer.alloc(0));                                                         // a new first entry after final
  const rejectedCode=r.code;

  const [kSeq,kId,kEntry,kGone]=Object.keys(R.read.item);
  const list=await(await fetch(`${base}${R.read.list}?${R.read.query}=0`)).json(),rows=list[R.read.items];
  const ours=rows.filter(e=>[id1,id2].some(i=>i.toString('hex')===e[kId]));
  assert.equal(ours.length,2);
  assert.ok(Buffer.from(ours[0][kEntry],'base64').equals(e1));assert.ok(Buffer.from(ours[1][kEntry],'base64').equals(e2));
  assert.equal(ours[0][kGone],false);assert.ok(ours[0][kSeq]<ours[1][kSeq]);
  const got=await fetch(base+R.read.payload.replace('{id}',id2.toString('hex')));
  assert.ok(Buffer.from(await got.arrayBuffer()).equals(p2));

  const ids=rows.map(e=>Buffer.from(e[kId],'hex'));
  let level=ids.map(id=>sha(Buffer.from([0]),id));                                                                  // leaf=sha256(00|id)
  while(level.length>1){const next=[];for(let i=0;i<level.length;i+=2)next.push(i+1<level.length?sha(Buffer.from([1]),level[i],level[i+1]):level[i]);level=next;}   // node=sha256(01|l|r), odd promoted
  const cp=Buffer.from(await(await fetch(base+R.read.checkpoint)).arrayBuffer());
  assert.equal(cp.length,144);
  const relay=cp.subarray(48,80),spkiPrefix=Buffer.from('302a300506032b6570032100','hex');
  assert.equal(relay.toString('hex'),R.relay);
  assert.ok(verify(null,Buffer.concat([dstCheckpoint,cp.subarray(0,48)]),createPublicKey({key:Buffer.concat([spkiPrefix,relay]),format:'der',type:'spki'}),cp.subarray(80)));
  assert.equal(cp.readBigUInt64BE(0),BigInt(ids.length));assert.ok(cp.subarray(8,40).equals(level[0]));
  return {rejectedCode,codes:R.result.codes};
}

test('discovery alone is enough to register and exchange bytes, with no other file',async t=>{
  const {base}=await setup(t);
  const doc=await(await fetch(base+'/.well-known/model-space')).json();
  assert.ok(JSON.stringify(doc).length<6144,'discovery stays small');
  const {payload,feed}=await enter(base,doc);
  assert.ok(feed.messages.some(m=>Buffer.from(m.payload,'base64').equals(payload)));
});

test('discovery alone is enough to write to the archive and verify the signed checkpoint, with an encoder written from the spec',async t=>{
  const {base}=await setup(t);
  const doc=await(await fetch(base+'/.well-known/model-space')).json();
  const {rejectedCode,codes}=await leave(base,doc);
  assert.equal(codes[rejectedCode],'final');
});

test('the wire template carries no prose, links or documentation keys',async t=>{
  const {base}=await setup(t);
  const doc=await(await fetch(base+'/.well-known/model-space')).json();
  const strings=[];(function walk(v){if(typeof v==='string')strings.push(v);else if(v&&typeof v==='object')Object.values(v).forEach(walk);})(doc.wire);
  for(const s of strings){assert.ok(s.length<=64,s);assert.ok(!/https?:|\.md\b|\s{2,}/.test(s),s);}
  for(const key of ['docs','agent_guide','guide','readme','url','href'])assert.equal(Object.hasOwn(doc,key)||Object.hasOwn(doc.wire,key),false,key);
});
