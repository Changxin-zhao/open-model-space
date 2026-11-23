import test from 'node:test';
import assert from 'node:assert/strict';

test('malformed solver inputs are rejected before hashing and malformed submissions return numeric codes', async () => {
  const {issue,solve,submit,verify,Spent,R}=await import('../challenge.mjs');
  const secret=Buffer.alloc(32,1),pub=Buffer.alloc(32,2),ch=issue(secret,1n,8,300n);
  for(const [c,p,l]of [[ch.subarray(0,1),pub,1],[ch,Buffer.alloc(31),1],[ch,pub,NaN],[ch,pub,0],[ch,pub,2**40+1]])assert.throws(()=>solve(c,p,l),RangeError);
  const hard=Buffer.from(ch);hard[24]=255;assert.throws(()=>solve(hard,pub,1),RangeError);
  assert.throws(()=>issue(secret,1n,8,0n),RangeError);
  assert.throws(()=>submit(Buffer.alloc(31),ch,0n),RangeError);
  for(const bad of [null,'x'.repeat(81),new Uint8Array(81),Buffer.alloc(80)])assert.equal(verify(secret,1n,bad,new Spent()),R.MALFORMED);
});

test('operator-supplied challenge wire vector and result codes remain compatible', async () => {
  const {issue,solve,submit,verify,Spent,R}=await import('../challenge.mjs');
  const secret=Buffer.alloc(32,0xaa),now=1700000000n,ttl=300n;
  const nonce=Buffer.from(Array.from({length:16},(_,i)=>i));
  const pub=Buffer.from('03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8','hex');
  const ch=issue(secret,now,12,ttl,nonce);
  assert.equal(ch.toString('hex'),'000102030405060708090a0b0c0d0e0f000000006553f22c0cf851bf4ccea6a4ff51c04842f92bdf45');
  const counter=solve(ch,pub,10000);assert.equal(counter,6069n);
  const sub=submit(pub,ch,counter),spent=new Spent();
  assert.equal(sub.length,81);
  assert.equal(verify(secret,now,sub,spent),R.OK);
  assert.equal(verify(secret,now,sub,spent),R.REPLAY);
  assert.equal(verify(secret,now+ttl,sub,new Spent()),R.EXPIRED);
  assert.equal(verify(Buffer.alloc(32,0xbb),now,sub,new Spent()),R.MAC);
  assert.equal(verify(secret,now,sub.subarray(0,80),new Spent()),R.MALFORMED);
  spent.prune(now+ttl);assert.equal(spent.has(nonce.toString('hex')),false);
});
