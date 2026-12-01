import test from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync,existsSync,mkdirSync,mkdtempSync,readFileSync,renameSync,rmSync,statSync,writeFileSync} from 'node:fs';
import {execFile} from 'node:child_process';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {createSpace} from '../server.mjs';
import {keyFromSeed,rawPublic} from '../archive.mjs';

const work=t=>{mkdirSync('.test-data',{recursive:true});const dir=mkdtempSync(join('.test-data','archive-key-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));return dir;};
const pubOf=seed=>rawPublic(keyFromSeed(seed)).toString('hex');
const run=args=>new Promise(resolve=>execFile(process.execPath,['scripts/archive-key.mjs',...args],{timeout:30000},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout:stdout.trim(),stderr:stderr.trim()})));
const open=(dbPath,options={})=>{const app=createSpace({dbPath,powBits:8,...options});app.close();return app.relay;};   // start and stop: only the relay key matters here

test('a database is bound to the relay key it first ran with: a lost or different key stops startup instead of creating a new identity',t=>{
  const dir=work(t),dbPath=join(dir,'space.sqlite'),keyPath=join(dir,'archive-relay.key');
  const relay=open(dbPath);
  assert.equal(statSync(keyPath).mode&0o777,0o600);
  assert.equal(open(dbPath),relay);                                                   // same key, same identity

  renameSync(keyPath,keyPath+'.saved');                                                // restored database, key not restored
  assert.throws(()=>open(dbPath),/archive_key_missing/);
  assert.ok(!existsSync(keyPath));                                                     // and no replacement was made behind the operator's back
  assert.throws(()=>open(dbPath,{archiveKeyPath:keyPath}),/archive_key_missing/);        // so does an explicit path that holds nothing

  const wrong=randomBytes(32);
  writeFileSync(keyPath,wrong,{mode:0o600});                                           // some other key in its place
  assert.throws(()=>open(dbPath),/archive_relay_key_mismatch/);
  assert.throws(()=>open(dbPath,{archiveKey:wrong}),/archive_relay_key_mismatch/);
  const elsewhere=join(dir,'elsewhere.key');writeFileSync(elsewhere,wrong,{mode:0o600});
  assert.throws(()=>open(dbPath,{archiveKeyPath:elsewhere}),/archive_relay_key_mismatch/);

  rmSync(keyPath);renameSync(keyPath+'.saved',keyPath);                                // the right key is back
  assert.equal(open(dbPath),relay);
  assert.equal(open(dbPath,{archiveKeyPath:keyPath}),relay);                           // pointing at the same file explicitly is the same identity
});

test('a key given at a fixed path before the first start becomes the identity, and a database cannot be started under any other key',t=>{
  const dir=work(t),dbPath=join(dir,'data','space.sqlite'),keyPath=join(dir,'keys','relay.key');
  mkdirSync(join(dir,'keys'));
  assert.throws(()=>open(dbPath,{archiveKeyPath:keyPath}),error=>error.code==='ENOENT');   // a fixed path that was never provisioned stops the first start too
  const seed=randomBytes(32);writeFileSync(keyPath,seed,{mode:0o600});
  assert.equal(open(dbPath,{archiveKeyPath:keyPath}),pubOf(seed));
  assert.ok(!existsSync(join(dir,'data','archive-relay.key')));                        // no second key was made next to the database
  assert.equal(open(dbPath,{archiveKeyPath:keyPath}),pubOf(seed));
  assert.throws(()=>open(dbPath),/archive_key_missing/);                               // default location holds nothing: not a reason to invent a key
});

test('scripts/archive-key.mjs creates, checks and, on request, rebinds the relay key',async t=>{
  const dir=work(t),keyPath=join(dir,'sub','relay.key'),dbPath=join(dir,'space.sqlite');

  const created=await run(['create',keyPath]);
  assert.equal(created.code,0);
  const {relay}=JSON.parse(created.stdout);
  assert.equal(relay,pubOf(readFileSync(keyPath)));
  assert.equal(statSync(keyPath).mode&0o777,0o600);
  const again=await run(['create',keyPath]);                                            // never overwrites
  assert.equal(again.code,1);assert.match(again.stderr,/already exists/);
  assert.equal(pubOf(readFileSync(keyPath)),relay);

  assert.deepEqual(JSON.parse((await run(['show',keyPath])).stdout),{relay,private:true});
  assert.equal(open(dbPath,{archiveKeyPath:keyPath}),relay);
  assert.deepEqual(JSON.parse((await run(['show',keyPath,dbPath])).stdout),{relay,private:true,database:relay,bound:true});

  chmodSync(keyPath,0o644);
  assert.equal(JSON.parse((await run(['show',keyPath])).stdout).private,false);       // a restore that loses the permissions is visible
  chmodSync(keyPath,0o600);

  const other=join(dir,'other.key');
  const {relay:otherRelay}=JSON.parse((await run(['create',other])).stdout);
  const mismatch=await run(['show',other,dbPath]);
  assert.equal(mismatch.code,1);
  assert.deepEqual(JSON.parse(mismatch.stdout),{relay:otherRelay,private:true,database:relay,bound:false});

  const never=join(dir,'never.sqlite');new DatabaseSync(never).close();                 // a database that never ran the archive is bound to nothing
  assert.equal(JSON.parse((await run(['show',other,never])).stdout).bound,null);
  assert.equal((await run(['show',join(dir,'missing.key')])).code,1);

  assert.equal((await run(['rebind',dbPath,other])).code,2);                           // refuses without the explicit flag
  assert.throws(()=>open(dbPath,{archiveKeyPath:other}),/archive_relay_key_mismatch/);
  const rebound=await run(['rebind',dbPath,other,'--new-relay-identity']);
  assert.equal(rebound.code,0);assert.deepEqual(JSON.parse(rebound.stdout),{relay:otherRelay,previous:relay});
  assert.equal(open(dbPath,{archiveKeyPath:other}),otherRelay);
  assert.throws(()=>open(dbPath,{archiveKeyPath:keyPath}),/archive_relay_key_mismatch/);
});

test('the server process takes its key path and payload bound from the environment, and refuses to start without the key its database was signed under',async t=>{
  const {spawn}=await import('node:child_process'),{createServer}=await import('node:net');
  const dir=work(t),dbPath=join(dir,'space.sqlite'),keyPath=join(dir,'keys','relay.key');
  const free=await new Promise(resolve=>{const s=createServer();s.listen(0,'127.0.0.1',()=>{const {port}=s.address();s.close(()=>resolve(port));});});
  const start=()=>{
    const child=spawn(process.execPath,['server.mjs'],{env:{...process.env,PORT:String(free),SPACE_DB:dbPath,SPACE_POW_BITS:'8',SPACE_ARCHIVE_KEY_FILE:keyPath,SPACE_ARCHIVE_PAYLOAD_BYTES:'20000'}});
    let out='';child.stdout.on('data',d=>out+=d);child.stderr.on('data',d=>out+=d);
    const exited=new Promise(resolve=>child.on('exit',code=>resolve(code)));
    const listening=new Promise(resolve=>{const timer=setInterval(()=>{if(out.includes('listening')){clearInterval(timer);resolve(true);}},20);exited.then(()=>{clearInterval(timer);resolve(false);});});
    t.after(()=>child.kill());
    return {child,exited,listening,output:()=>out};
  };

  const {relay}=JSON.parse((await run(['create',keyPath])).stdout);
  const first=start();
  assert.equal(await first.listening,true,first.output());
  const discovery=await(await fetch(`http://127.0.0.1:${free}/.well-known/model-space`)).json();
  assert.equal(discovery.limits.archive.payload_bytes,20000);
  assert.equal(discovery.wire.archive.relay,relay);
  first.child.kill();await first.exited;

  rmSync(keyPath);                                                                      // the database is restored but the key is not
  const second=start();
  assert.equal(await second.listening,false);
  assert.notEqual(await second.exited,0);
  assert.match(second.output(),/archive_key_missing/);
});
