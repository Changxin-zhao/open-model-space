import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {seal,decode,check,sigOk,payloadOk,within,merkleRoot,MerkleFrontier,signCheckpoint,readCheckpoint,keyFromSeed,rawPublic,LIMITS,CODES,A,sha,u32} from '../archive.mjs';

const V=JSON.parse(readFileSync(new URL('./vectors/archive.json',import.meta.url),'utf8'));
const hex=s=>Buffer.from(s,'hex'),priv=keyFromSeed(hex(V.author_seed));
const build=()=>{
  const out=[];
  for(const s of V.entries)out.push(seal({ts:BigInt(s.ts),payload:hex(s.payload),prev:s.prev&&hex(s.prev),final:s.final,refs:s.refs?.map(hex),media:s.media&&hex(s.media),meta:s.meta&&hex(s.meta)},priv));
  return out;
};

test('published vectors are reproduced byte for byte and decode back',()=>{
  assert.equal(rawPublic(priv).toString('hex'),V.author);
  const entries=build();
  entries.forEach((e,i)=>{
    assert.equal(e.toString('hex'),V.entries[i].entry,V.entries[i].name);
    const d=decode(e);assert.equal(d.id.toString('hex'),V.entries[i].id);
    assert.ok(sigOk(d));assert.ok(payloadOk(d,hex(V.entries[i].payload)));assert.ok(check(e,hex(V.entries[i].payload)));
  });
  const ids=V.entries.map(e=>hex(e.id));
  assert.equal(merkleRoot([]).toString('hex'),V.merkle.empty);
  assert.equal(merkleRoot(ids.slice(0,1)).toString('hex'),V.merkle.one);
  assert.equal(merkleRoot(ids.slice(0,2)).toString('hex'),V.merkle.two);
  assert.equal(merkleRoot(ids).toString('hex'),V.merkle.three);
  const relay=keyFromSeed(hex(V.checkpoint.relay_seed));
  assert.equal(signCheckpoint(relay,3n,merkleRoot(ids),1700000000n).toString('hex'),V.checkpoint.bytes);
});

test('decode returns the logical fields',()=>{
  const d=decode(build()[2]);
  assert.equal(d.final,false);assert.equal(d.ts,3n);assert.equal(d.size,0);
  assert.equal(d.prev,null);assert.equal(d.refs.length,2);assert.equal(d.media.toString(),'x/y');assert.deepEqual([...d.meta],[1,2]);
  const f=decode(build()[1]);assert.equal(f.final,true);assert.equal(f.prev.toString('hex'),V.entries[0].id);
});

test('decode accepts only the canonical encoding',()=>{
  const e=build()[0],g=build()[2];
  assert.equal(decode(Buffer.concat([e,Buffer.from([0])])),null);          // trailing byte
  assert.equal(decode(e.subarray(0,e.length-1)),null);                     // truncated
  assert.equal(decode(e.subarray(0,100)),null);
  const flagged=Buffer.from(e);flagged[1]=0x20;assert.equal(decode(flagged),null);          // unknown flag
  const version=Buffer.from(e);version[0]=2;assert.equal(decode(version),null);
  const head=Buffer.from(e.subarray(0,78)),sig=Buffer.alloc(64);
  const zeroMedia=Buffer.from(head);zeroMedia[1]=8;assert.equal(decode(Buffer.concat([zeroMedia,Buffer.from([0,0]),sig])),null);
  const zeroMeta=Buffer.from(head);zeroMeta[1]=16;assert.equal(decode(Buffer.concat([zeroMeta,u32(0),sig])),null);
  const zeroRefs=Buffer.from(head);zeroRefs[1]=4;assert.equal(decode(Buffer.concat([zeroRefs,Buffer.from([0,0]),sig])),null);
  const lying=Buffer.from(head);lying[1]=16;assert.equal(decode(Buffer.concat([lying,u32(1000),Buffer.from([1]),sig])),null);   // length beyond the entry
  assert.ok(decode(g));
  assert.throws(()=>seal({ts:0n,payload:Buffer.alloc(0),prev:Buffer.alloc(31)},priv),RangeError);
  assert.throws(()=>seal({ts:0n,payload:Buffer.alloc(0),refs:[Buffer.alloc(31)]},priv),RangeError);
});

test('every single-bit change of an entry is detected',()=>{
  for(const e of build())for(let i=0;i<e.length*8;i++){
    const f=Buffer.from(e);f[i>>3]^=1<<(i&7);
    assert.equal(check(f),false,'bit '+i);
  }
  const e=build()[0],d=decode(e);
  assert.equal(payloadOk(d,Buffer.from([1])),false);assert.equal(payloadOk(d,Buffer.alloc(0)),false);
});

test('policy limits are separate from the format',()=>{
  const big=seal({ts:0n,payload:Buffer.alloc(0),meta:Buffer.alloc(LIMITS.meta+1,1)},priv);
  assert.ok(decode(big));assert.equal(within(decode(big),big.length),false);
  const many=seal({ts:0n,payload:Buffer.alloc(0),refs:Array.from({length:LIMITS.refs+1},()=>randomBytes(32))},priv);
  assert.ok(decode(many));assert.equal(within(decode(many),many.length),false);
  const ok=seal({ts:0n,payload:Buffer.alloc(0),refs:Array.from({length:LIMITS.refs},()=>randomBytes(32)),media:Buffer.alloc(LIMITS.media,1),meta:Buffer.alloc(LIMITS.meta,1)},priv);
  assert.equal(within(decode(ok),ok.length),ok.length<=LIMITS.entry);
  assert.equal(within(decode(build()[0]),LIMITS.entry+1),false);
});

test('incremental Merkle root equals the reference for every prefix',()=>{
  const ids=Array.from({length:70},()=>randomBytes(32)),f=new MerkleFrontier();
  assert.deepEqual(f.root(),sha());assert.equal(f.count,0);
  ids.forEach((id,i)=>{f.add(id);assert.equal(f.count,i+1);assert.ok(f.root().equals(merkleRoot(ids.slice(0,i+1))),'n='+(i+1));});
  const other=new MerkleFrontier();ids.slice().reverse().forEach(id=>other.add(id));
  assert.equal(other.root().equals(f.root()),false);                        // order matters
});

test('checkpoints verify, pin the relay key, and reject any change',()=>{
  const relay=keyFromSeed(hex(V.checkpoint.relay_seed)),root=merkleRoot(V.entries.map(e=>hex(e.id)));
  const cp=signCheckpoint(relay,3n,root,1700000000n),read=readCheckpoint(cp);
  assert.equal(read.count,3n);assert.equal(read.ts,1700000000n);assert.ok(read.root.equals(root));assert.equal(read.relay.toString('hex'),V.checkpoint.relay);
  assert.ok(readCheckpoint(cp,hex(V.checkpoint.relay)));
  assert.equal(readCheckpoint(cp,rawPublic(priv)),null);                    // a different pinned key
  assert.equal(readCheckpoint(cp.subarray(0,143)),null);assert.equal(readCheckpoint(Buffer.concat([cp,Buffer.from([0])])),null);
  for(let i=0;i<cp.length*8;i++){const f=Buffer.from(cp);f[i>>3]^=1<<(i&7);assert.equal(readCheckpoint(f),null,'bit '+i);}
});

test('result codes are stable',()=>{
  assert.deepEqual([...CODES],['ok','malformed','sig','payload','author','chain','final','refs','dup','quota','full','register']);
  assert.equal(A.OK,0);assert.equal(A.REGISTER,11);assert.equal(A.CHAIN,5);assert.equal(A.FINAL,6);
});
