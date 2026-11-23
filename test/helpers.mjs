import {generateKeyPairSync,createHash,sign,randomBytes} from 'node:crypto';
export function identity(){const keys=generateKeyPairSync('ed25519');const pub=keys.publicKey.export({type:'spki',format:'der'}).toString('base64');return {...keys,pub,id:createHash('sha256').update(Buffer.from(pub,'base64')).digest('hex')};}
export function signedRequest(peer,path,data,overrides={}){
  const binary=Buffer.isBuffer(data),body=binary?data:JSON.stringify(data);
  const time=String(Math.floor(Date.now()/1000)),nonce=randomBytes(16).toString('hex');
  const prefix=Buffer.from(`OMS/0.1\nPOST\n${path}\n${time}\n${nonce}\n`);
  const signature=sign(null,Buffer.concat([prefix,Buffer.from(body)]),peer.privateKey).toString('base64');
  return {method:'POST',body,headers:{'content-type':binary?'application/octet-stream':'application/json','x-space-key':peer.pub,'x-space-time':time,'x-space-nonce':nonce,'x-space-signature':signature,...overrides}};
}
export async function setup(t,options={}){
  const {createSpace}=await import('../server.mjs');const app=createSpace({dbPath:':memory:',powBits:8,...options});
  await new Promise(resolve=>app.server.listen(0,'127.0.0.1',resolve));const base=`http://127.0.0.1:${app.server.address().port}`;
  t.after(async()=>{app.server.closeAllConnections();await new Promise(r=>app.server.close(r));app.close();});return {...app,base};
}
export async function proof(base,peer,challenge){
  const {solve,submit}=await import('../challenge.mjs');
  const ch=challenge||Buffer.from(await(await fetch(base+'/v1/registration/challenge')).arrayBuffer());
  const pub=Buffer.from(peer.pub,'base64').subarray(-32),counter=solve(ch,pub,2**20);
  if(counter===null)throw new Error('Test proof budget exhausted');return submit(pub,ch,counter);
}
export async function registerPeer(base,peer,protocols=[]){
  const body=await proof(base,peer),response=await fetch(base+'/v1/registration',signedRequest(peer,'/v1/registration',body));
  if(!response.ok)return response;
  return fetch(base+'/v1/peers',signedRequest(peer,'/v1/peers',{protocols}));
}
