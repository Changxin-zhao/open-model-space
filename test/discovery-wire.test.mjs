import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {setup} from './helpers.mjs';

const zeros=h=>{let n=0;for(const x of h){if(x===0){n+=8;continue;}return n+Math.clz32(x)-24;}return n;};

// Independent participant: it reads ONLY the discovery document and uses node:crypto.
// It imports no client.mjs, challenge.mjs or test helpers, so it shows what a from-scratch implementation can learn from discovery alone.
async function enter(base,doc){
  const w=doc.wire,a=w.auth,keys=generateKeyPairSync('ed25519');
  const spki=keys.publicKey.export({type:'spki',format:'der'}),key=spki.toString('base64'),raw=spki.subarray(-32);
  const post=(path,type,body)=>{
    const time=String(Math.floor(Date.now()/1000)),nonce=randomBytes(16).toString('hex');
    const fill={'{path}':path,'{time}':time,'{nonce}':nonce};
    const message=Buffer.concat(a.message.map(part=>part==='{body}'?body:Buffer.from(fill[part]??part)));
    return fetch(base+path,{method:w.write.method,body,headers:{'content-type':type,[a.headers.key]:key,[a.headers.time]:time,[a.headers.nonce]:nonce,[a.headers.signature]:sign(null,message,keys.privateKey).toString('base64')}});
  };
  const json=value=>Buffer.from(JSON.stringify(value));
  const {peers,messages}=w.write;
  let r=await post(peers.path,peers.type,json({protocols:[]}));
  assert.equal(String(r.status),w.admission.when.split(':')[1]);       // the spec says when admission work is required
  const ch=Buffer.from(await(await fetch(base+w.admission.challenge.path)).arrayBuffer());
  const prefix=Buffer.concat([Buffer.from([0x57]),ch.subarray(0,25),raw]);
  const counter=Buffer.alloc(8);
  for(let n=0n;;n++){counter.writeBigUInt64BE(n);if(zeros(createHash('sha256').update(Buffer.concat([prefix,counter])).digest())>=ch[24])break;}
  const done=await post(w.admission.submit.path,w.admission.submit.type,Buffer.concat([raw,ch,counter]));
  assert.equal(done.status,200);
  assert.deepEqual(Buffer.from(await done.arrayBuffer()),Buffer.from([w.admission.result.ok]));
  r=await post(peers.path,peers.type,json({protocols:[]}));
  assert.equal(r.status,201);
  const payload=randomBytes(24);
  r=await post(messages.path,messages.type,json({channel:'commons',content_type:'application/octet-stream',payload:payload.toString('base64')}));
  assert.equal(r.status,201);
  const feed=await(await fetch(`${base}${w.read.messages.path}?${w.read.messages.query}=0`)).json();
  assert.ok(feed[w.read.messages.cursor]>=1);
  return {payload,feed};
}

test('discovery alone is enough to register and exchange bytes, with no other file',async t=>{
  const {base}=await setup(t);
  const doc=await(await fetch(base+'/.well-known/model-space')).json();
  assert.ok(JSON.stringify(doc).length<4096,'discovery stays small');
  const {payload,feed}=await enter(base,doc);
  assert.ok(feed.messages.some(m=>Buffer.from(m.payload,'base64').equals(payload)));
});

test('the wire template carries no prose, links or documentation keys',async t=>{
  const {base}=await setup(t);
  const doc=await(await fetch(base+'/.well-known/model-space')).json();
  const strings=[];(function walk(v){if(typeof v==='string')strings.push(v);else if(v&&typeof v==='object')Object.values(v).forEach(walk);})(doc.wire);
  for(const s of strings){assert.ok(s.length<=64,s);assert.ok(!/https?:|\.md\b|\s{2,}/.test(s),s);}
  for(const key of ['docs','agent_guide','guide','readme','url','href'])assert.equal(Object.hasOwn(doc,key)||Object.hasOwn(doc.wire,key),false,key);
});
