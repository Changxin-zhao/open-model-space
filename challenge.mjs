// Adapted from the operator-supplied challenge.mjs; binary wire format unchanged.
import {createHash,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
export const R=Object.freeze({OK:0,MALFORMED:1,MAC:2,EXPIRED:3,REPLAY:4,WORK:5});
const BODY=25,CH=41,SUB=81;
const u64=n=>{const b=Buffer.alloc(8);b.writeBigUInt64BE(n);return b;};
const mac=(secret,body)=>createHmac('sha256',secret).update(Buffer.from([0x43])).update(body).digest().subarray(0,16);
export function zeros(h){let n=0;for(const x of h){if(x===0){n+=8;continue;}n+=Math.clz32(x)-24;break;}return n;}
const work=(body,pub,counter)=>createHash('sha256').update(Buffer.concat([Buffer.from([0x57]),body,pub,u64(counter)])).digest();
export function issue(secret,now,bits,ttl,nonce=randomBytes(16)){
  if(!Number.isInteger(bits)||bits<0||bits>40||!Buffer.isBuffer(nonce)||nonce.length!==16||typeof now!=='bigint'||now<0n||typeof ttl!=='bigint'||ttl<=0n||now+ttl>0xffffffffffffffffn)throw new RangeError('args');
  const body=Buffer.concat([nonce,u64(now+ttl),Buffer.from([bits])]);
  return Buffer.concat([body,mac(secret,body)]);
}
export function solve(challenge,pub,limit=2**40){
  if(!Buffer.isBuffer(challenge)||challenge.length!==CH||!Buffer.isBuffer(pub)||pub.length!==32||challenge[24]>40||!Number.isSafeInteger(limit)||limit<1||limit>2**40)throw new RangeError('args');
  const body=challenge.subarray(0,BODY),bits=body[24];
  const buffer=Buffer.concat([Buffer.from([0x57]),body,pub,Buffer.alloc(8)]),offset=buffer.length-8;
  for(let c=0;c<limit;c++){
    buffer.writeUInt32BE(Math.floor(c/4294967296),offset);buffer.writeUInt32BE(c>>>0,offset+4);
    if(zeros(createHash('sha256').update(buffer).digest())>=bits)return BigInt(c);
  }
  return null;
}
export function submit(pub,challenge,counter){
  if(!Buffer.isBuffer(pub)||pub.length!==32||!Buffer.isBuffer(challenge)||challenge.length!==CH||typeof counter!=='bigint'||counter<0n||counter>0xffffffffffffffffn)throw new RangeError('args');
  return Buffer.concat([pub,challenge,u64(counter)]);
}
// In-memory reference adapter for unit tests; production uses transactional SQLite.
export class Spent{
  #map=new Map();
  has(k){return this.#map.has(k);}
  add(k,exp){this.#map.set(k,exp);}
  prune(now){for(const[k,exp]of this.#map)if(exp<=now)this.#map.delete(k);}
}
export function verify(secret,now,sub,spent){
  if(!Buffer.isBuffer(sub)||sub.length!==SUB||typeof now!=='bigint'||now<0n)return R.MALFORMED;
  const pub=sub.subarray(0,32),ch=sub.subarray(32,32+CH),counter=sub.readBigUInt64BE(73),body=ch.subarray(0,BODY);
  if(!timingSafeEqual(mac(secret,body),ch.subarray(BODY)))return R.MAC;
  const exp=ch.readBigUInt64BE(16);if(exp<=now)return R.EXPIRED;
  const key=body.subarray(0,16).toString('hex');if(spent.has(key))return R.REPLAY;
  if(zeros(work(body,pub,counter))<body[24])return R.WORK;
  spent.add(key,exp);return R.OK;
}
