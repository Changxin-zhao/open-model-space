import test from 'node:test';
import assert from 'node:assert/strict';
import {setup,identity,signedRequest,proof} from './helpers.mjs';
import {SourceLimiter,sourceKey,createSpace} from '../server.mjs';

const A='203.0.113.1',B='203.0.113.2',C='203.0.113.3',D='203.0.113.4';
const from=ip=>({headers:{'x-real-ip':ip}});
const challenge=(base,ip)=>fetch(base+'/v1/registration/challenge',ip?from(ip):undefined);
const health=(base,ip)=>fetch(base+'/health',ip?from(ip):undefined);
const error=async r=>(await r.json()).error;

test('sourceKey keeps IPv4, groups IPv6 by /64, unwraps mapped IPv4 and rejects everything else',()=>{
  assert.equal(sourceKey('203.0.113.7'),'203.0.113.7');
  assert.equal(sourceKey('2001:db8::1'),sourceKey('2001:0DB8:0:0:ffff::2'));
  assert.notEqual(sourceKey('2001:db8::1'),sourceKey('2001:db8:0:1::1'));
  assert.equal(sourceKey('::ffff:1.2.3.4'),'1.2.3.4');
  assert.equal(sourceKey('::ffff:102:304'),'1.2.3.4');
  assert.notEqual(sourceKey('::1'),'1.2.3.4');
  for(const junk of [undefined,null,'','1.2.3','1.2.3.4, 5.6.7.8','fe80::1%eth0','x'.repeat(100),'999.1.1.1','::g',['1.2.3.4']])assert.equal(sourceKey(junk),null,String(junk));
});

test('SourceLimiter counts per window, resets, and stays bounded',()=>{
  const T=1e6,l=new SourceLimiter(2);
  assert.deepEqual([0,1,2].map(i=>l.hit('a','x',2,T+i)),[false,false,true]);
  assert.equal(l.hit('a','y',1,T+3),false);           // kinds are counted separately
  assert.equal(l.hit('b','x',2,T+4),false);           // table is full: b, c and d share one overflow bucket
  assert.equal(l.hit('c','x',2,T+5),false);
  assert.equal(l.hit('d','x',2,T+6),true);
  assert.equal(l.size,3);
  assert.equal(l.hit('b','x',2,T+70000),false);       // expired entries are pruned and the window restarts
  assert.equal(l.size,1);
});

test('source limit options are validated',()=>{
  for(const bad of [{sourceHeader:'X-Real-IP'},{sourceHeader:'a b'},{sourceRequestLimit:0},{admissionSourceLimit:1.5},{maxSources:0}])
    assert.throws(()=>createSpace({powBits:8,...bad}),RangeError,JSON.stringify(bad));
});

test('a single source cannot exhaust the shared challenge budget',async t=>{
  const {base}=await setup(t,{sourceHeader:'x-real-ip',challengeRequestLimit:3,admissionSourceLimit:2});
  for(let i=0;i<2;i++)assert.equal((await challenge(base,A)).status,200);
  for(let i=0;i<10;i++){const r=await challenge(base,A);assert.equal(r.status,429);assert.equal(await error(r),'source_rate_limit');}
  assert.equal((await challenge(base,B)).status,200);        // A's refused requests did not use the shared budget
  const last=await challenge(base,C);                        // the shared budget (3) is now genuinely spent
  assert.equal(last.status,429);assert.equal(await error(last),'challenge_rate_limit');
});

test('a flooding source is cut off before it can consume the global request budget',async t=>{
  const {base}=await setup(t,{sourceHeader:'x-real-ip',requestLimit:5,sourceRequestLimit:2});
  for(let i=0;i<2;i++)assert.equal((await health(base,A)).status,200);
  for(let i=0;i<10;i++){const r=await health(base,A);assert.equal(r.status,429);assert.equal(await error(r),'source_rate_limit');}
  for(const ip of [B,B,C])assert.equal((await health(base,ip)).status,200);
  const last=await health(base,D);
  assert.equal(last.status,429);assert.equal(await error(last),'global_rate_limit');
});

for(const kind of ['challenge','registration'])test(`refused ${kind} requests leave the global budget available to another source`,async t=>{
  const {base}=await setup(t,{sourceHeader:'x-real-ip',requestLimit:3,sourceRequestLimit:20,admissionSourceLimit:1});
  assert.equal((await challenge(base,A)).status,200);       // exhaust A's admission budget, not its general source budget
  for(let i=0;i<2;i++){
    const refused=kind==='challenge'?await challenge(base,A):await fetch(base+'/v1/registration',{method:'POST',body:Buffer.alloc(81),...from(A)});
    assert.equal(refused.status,429);assert.equal(await error(refused),'source_rate_limit');
    if(kind==='registration')assert.equal(refused.headers.get('connection'),'close');
  }
  assert.equal((await challenge(base,B)).status,200);       // refused admission requests consumed no global budget
  assert.equal((await health(base,B)).status,200);
  const last=await health(base,C);
  assert.equal(last.status,429);assert.equal(await error(last),'global_rate_limit');
});

test('registration submissions share the per-source admission budget and are refused before their body is read',async t=>{
  const {base}=await setup(t,{sourceHeader:'x-real-ip',admissionSourceLimit:3});
  const register=async(peer,ip)=>{
    const ch=Buffer.from(await(await challenge(base,ip)).arrayBuffer()),body=await proof(base,peer,ch);
    return fetch(base+'/v1/registration',signedRequest(peer,'/v1/registration',body,{'x-real-ip':ip}));
  };
  assert.equal((await register(identity(),A)).status,200);   // challenge + submission = 2 of 3
  const refused=await register(identity(),A);                // challenge = 3 of 3, submission = 4th
  assert.equal(refused.status,429);assert.equal(await error(refused),'source_rate_limit');
  assert.equal((await register(identity(),B)).status,200);   // another source is unaffected
  assert.equal((await(await fetch(base+'/v1/peers')).json()).peers.length,2);
});

test('requests without a usable source header are not limited per source, and the header is ignored unless configured',async t=>{
  const configured=await setup(t,{sourceHeader:'x-real-ip',admissionSourceLimit:1});
  for(const ip of [undefined,'not-an-ip','1.2.3.4, 5.6.7.8'])for(let i=0;i<3;i++)assert.equal((await challenge(configured.base,ip)).status,200);
  const plain=await setup(t,{admissionSourceLimit:1});
  for(let i=0;i<5;i++)assert.equal((await challenge(plain.base,`198.51.100.${i+1}`)).status,200);
  for(let i=0;i<5;i++)assert.equal((await challenge(plain.base,A)).status,200);
});
