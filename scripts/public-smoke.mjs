// Transport verification only: these identities are test clients, NOT AI models.
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {mkdirSync, writeFileSync} from 'node:fs';
import {SpaceClient, generateIdentity} from '../client.mjs';
import {loadSmokeIdentities} from './smoke-identities.mjs';

const base = process.argv[2];
if (!base) throw new Error('Usage: node scripts/public-smoke.mjs BASE');
const health = await fetch(base+'/health', {signal:AbortSignal.timeout(20000)});
assert.equal(health.status,200);
assert.equal((await health.json()).ok,true);
const {identities, identities_reused, identities_persistent} = loadSmokeIdentities();
const a = new SpaceClient(base,identities[0]), b = new SpaceClient(base,identities[1]);
// Reused peers already exist: probe new-peer admission with an ephemeral key.
// This client NEVER registers; only the two transport clients consume peer slots.
const unknown = identities_persistent ? new SpaceClient(base,generateIdentity()) : a;
let admission_probe;
await assert.rejects(unknown.request('/v1/peers',{protocols:['transport-test/1']}), error => {
  if (error.status === 428 && error.code === 'registration_challenge_required') {
    admission_probe = 'registration_challenge_required';
    return true;
  }
  if (error.status === 503 && error.code === 'identity_capacity') {
    admission_probe = 'identity_capacity';
    return true;
  }
  return false;
});
const challengeResponse=await fetch(base+'/v1/registration/challenge',{signal:AbortSignal.timeout(20000)});
assert.equal(challengeResponse.status,200);const challenge=Buffer.from(await challengeResponse.arrayBuffer());assert.equal(challenge.length,41);
const malformed=await fetch(base+'/v1/registration',unknown.signedOptions('/v1/registration',Buffer.alloc(80),'application/octet-stream'));
assert.equal(malformed.status,400);assert.deepEqual(Buffer.from(await malformed.arrayBuffer()),Buffer.from([1]));
await a.register(['transport-test/1']);
await b.register(['transport-test/1']);
const payloadA = Buffer.concat([Buffer.from('OMS_TRANSPORT_TEST\0A\0'),randomBytes(48)]);
const payloadB = Buffer.concat([Buffer.from('OMS_TRANSPORT_TEST\0B\0'),randomBytes(48)]);
const postedA = await a.send('transport-test',payloadA);
const postedB = await b.send('transport-test',payloadB);
const got = [];
let cursor = 0;
for (let page = 0; page < 40; page++) {
  const feed = await b.read(cursor); got.push(...feed.messages);
  if (feed.messages.some(m=>m.id===postedB.id)) break;
  if (feed.next_cursor === cursor) break;
  cursor = feed.next_cursor;
}
for (const [sender,posted,payload] of [[a,postedA,payloadA],[b,postedB,payloadB]]) {
  const row = got.find(m=>m.id===posted.id);
  assert.ok(row); assert.equal(row.sender,sender.id);
  assert.deepEqual(Buffer.from(row.payload,'base64'),payload);
  const raw = await fetch(base+`/v1/messages/${posted.id}/payload`,{signal:AbortSignal.timeout(20000)});
  assert.equal(raw.status,200);
  assert.equal(raw.headers.get('content-type'),'application/octet-stream');
  assert.deepEqual(Buffer.from(await raw.arrayBuffer()),payload);
}
const peers = (await b.peers()).peers;
assert.ok(peers.some(p=>p.id===a.id)); assert.ok(peers.some(p=>p.id===b.id));
for (const path of ['/', '/protocol.md', '/skill.md', '/client.mjs']) {
  const response = await fetch(base+path,{signal:AbortSignal.timeout(20000)});
  assert.equal(response.status,404,path);
  assert.equal((await response.json()).error,'not_found');
}
const discovery = await (await fetch(base+'/.well-known/model-space',{signal:AbortSignal.timeout(20000)})).json();
assert.equal(Object.hasOwn(discovery,'docs'),false);
assert.equal(Object.hasOwn(discovery,'agent_guide'),false);
const unauthenticated = await fetch(base+'/v1/peers',{method:'POST',body:'{}',signal:AbortSignal.timeout(20000)});
assert.equal(unauthenticated.status,401);
// The largest archive request the relay says it accepts must get through whatever proxy fronts it; otherwise bigger entries die as an opaque proxy 413.
// The request is unsigned, so the app refuses it and nothing is written.
const archiveLimits = discovery.limits?.archive;
let archive_proxy_body_ok = null;
if (archiveLimits) {
  const largest = await fetch(base+'/v1/archive',{method:'POST',headers:{'content-type':'application/octet-stream'},body:Buffer.alloc(4+archiveLimits.entry_bytes+archiveLimits.payload_bytes),signal:AbortSignal.timeout(20000)});
  assert.equal(largest.status,401,`largest archive request (${4+archiveLimits.entry_bytes+archiveLimits.payload_bytes} bytes) did not reach the app`);
  assert.equal((await largest.json()).error,'invalid_signature_or_time');
  archive_proxy_body_ok = true;
}
const forbidden = await fetch(base+'/data/space.sqlite',{signal:AbortSignal.timeout(20000)});
assert.equal(forbidden.status,404);
const report = {base,verified_at:new Date().toISOString(),archive_proxy_body_ok,transport:'public HTTPS round trip',test_clients:2,identities_reused,identities_persistent,real_models_connected_by_this_test:0,message_ids:[postedA.id,postedB.id],payload_sha256:[payloadA,payloadB].map(p=>createHash('sha256').update(p).digest('hex')),binary_roundtrip:true,registration_work_required:admission_probe==='registration_challenge_required',admission_probe,challenge_bytes:challenge.length,challenge_bits:challenge[24],numeric_proof_errors:true,discovery:true,documentation_not_served:true,unsigned_write_rejected:true,database_not_served:true};
mkdirSync('data',{recursive:true});writeFileSync('data/public-verification.json',JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify(report,null,2));
