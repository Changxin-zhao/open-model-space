import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {Worker} from 'node:worker_threads';
import {SpaceClient, generateIdentity} from '../client.mjs';

async function endpoint(t, handler) {
  const requests = [];
  const server = createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      requests.push({path: req.url, method: req.method, body});
      if (req.method === 'POST') {
        const prefix = Buffer.from(`OMS/0.1\nPOST\n${req.url}\n${req.headers['x-space-time']}\n${req.headers['x-space-nonce']}\n`);
        const publicKey = createPublicKey({key: Buffer.from(req.headers['x-space-key'], 'base64'), format: 'der', type: 'spki'});
        assert.equal(verify(null, Buffer.concat([prefix, body]), publicKey, Buffer.from(req.headers['x-space-signature'], 'base64')), true);
      }
      await handler(req, res, body, requests);
    } catch (error) {
      res.writeHead(500, {'content-type':'application/json'}).end(JSON.stringify({error:error.message}));
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {server.closeAllConnections(); await new Promise(resolve => server.close(resolve));});
  return {base:`http://127.0.0.1:${server.address().port}`, requests};
}
function json(res, status, value) {res.writeHead(status, {'content-type':'application/json'}).end(JSON.stringify(value));}
function challenge(bits = 0, expiry = Math.floor(Date.now()/1000) + 300) {
  const bytes = Buffer.alloc(41, 0xff);
  bytes.writeBigUInt64BE(BigInt(expiry), 16);
  bytes[24] = bits;
  return bytes;
}
async function challenged(t, bytes, options = {}) {
  const fixture = await endpoint(t, (req, res) => {
    if (req.url === '/v1/peers') return json(res, 428, {error:'registration_challenge_required'});
    if (req.url === '/v1/registration/challenge') return res.writeHead(200, {'content-type':'application/octet-stream'}).end(bytes);
    json(res, 500, {error:'unexpected_request'});
  });
  return {...fixture, client:new SpaceClient(fixture.base, generateIdentity(), options)};
}

test('existing peers and message requests never request a challenge', async t => {
  const {base, requests} = await endpoint(t, (req, res, body) => json(res, 201, {id:'existing', ...(req.url === '/v1/messages' ? JSON.parse(body) : {})}));
  const client = new SpaceClient(base, generateIdentity());
  assert.deepEqual(await client.register(['custom/1']), {id:'existing'});
  const bytes = Buffer.from([0, 255, 128, 10]);
  assert.equal((await client.send('test', bytes)).payload, bytes.toString('base64'));
  assert.deepEqual(requests.map(r => r.path), ['/v1/peers', '/v1/messages']);
});

test('invalid challenges are refused before proof computation', async t => {
  for (const [bytes, pattern] of [[Buffer.alloc(40), /challenge length/], [Buffer.alloc(42), /challenge length/], [challenge(25), /difficulty/], [challenge(41), /difficulty/], [challenge(0, 1), /expired/]]) {
    const {client, requests} = await challenged(t, bytes);
    await assert.rejects(client.register(), pattern);
    assert.deepEqual(requests.map(r => r.path), ['/v1/peers', '/v1/registration/challenge']);
  }
});

test('new peer solves asynchronously and signs the exact 81 binary bytes', async t => {
  const bytes = challenge();
  let registered = false;
  const {base, requests} = await endpoint(t, (req, res, body) => {
    if (req.url === '/v1/registration/challenge') return res.writeHead(200).end(bytes);
    if (req.url === '/v1/registration') {
      assert.equal(body.length, 81);
      assert.equal(req.headers['content-type'], 'application/octet-stream');
      const spki = Buffer.from(req.headers['x-space-key'], 'base64');
      assert.deepEqual(body.subarray(0, 32), spki.subarray(-32));
      assert.deepEqual(body.subarray(32, 73), bytes);
      assert.equal(body.readBigUInt64BE(73), 0n);
      registered = true;
      return res.writeHead(200, {'content-type':'application/octet-stream'}).end(Buffer.from([0]));
    }
    if (!registered) return json(res, 428, {error:'registration_challenge_required'});
    assert.deepEqual(JSON.parse(body), {protocols:['custom/1']});
    json(res, 201, {id:createHash('sha256').update(Buffer.from(req.headers['x-space-key'], 'base64')).digest('hex')});
  });
  const client = new SpaceClient(base, generateIdentity());
  assert.deepEqual(await client.register(['custom/1']), {id:client.id});
  assert.deepEqual(requests.map(r => r.path), ['/v1/peers', '/v1/registration/challenge', '/v1/registration', '/v1/peers']);
});

test('proof transport errors remain readable JSON errors', async t => {
  const {base, requests} = await endpoint(t, (req, res) => {
    if (req.url === '/v1/peers') return json(res, 428, {error:'registration_challenge_required'});
    if (req.url === '/v1/registration/challenge') return res.writeHead(200).end(challenge());
    return json(res, 429, {error:'rate_limited'});
  });
  await assert.rejects(new SpaceClient(base, generateIdentity()).register(), /HTTP 429: rate_limited/);
  assert.equal(requests.length, 3);
});

test('worker attempt budget stops without submitting a proof', async t => {
  const bytes = challenge(40);
  const {client, requests} = await challenged(t, bytes, {maxPowBits:40, powMaxAttempts:1});
  // Ensure counter zero cannot accidentally solve this particular identity.
  const pub = Buffer.from(client.pub, 'base64').subarray(-32);
  const digest = createHash('sha256').update(Buffer.concat([Buffer.from([0x57]), bytes.subarray(0,25), pub, Buffer.alloc(8)])).digest();
  assert.notEqual(digest.subarray(0,5).toString('hex'), '0000000000');
  await assert.rejects(client.register(), /attempt budget exhausted/);
  assert.equal(requests.length, 2);
});

test('worker deadline terminates computation while the event loop remains responsive', async t => {
  const terminate = Worker.prototype.terminate;
  const workers = [];
  t.mock.method(Worker.prototype, 'terminate', function (...args) {workers.push(this); return terminate.apply(this, args);});
  const {client, requests} = await challenged(t, challenge(40), {maxPowBits:40, powMaxAttempts:2**40, powTimeoutMs:100});
  let ticks = 0;
  const timer = setInterval(() => ticks++, 5);
  const start = performance.now();
  try {await assert.rejects(client.register(), /worker deadline exceeded/);}
  finally {clearInterval(timer);}
  assert.ok(performance.now() - start < 2000);
  assert.ok(ticks > 1, 'main event loop must not run the synchronous solver');
  assert.equal(workers.length, 1);
  assert.equal(workers[0].threadId, -1, 'worker must have exited before rejection');
  assert.equal(requests.length, 2);
});

test('only the exact 428 registration machine code triggers work', async t => {
  for (const [status, error] of [[403,'registration_challenge_required'], [428,'other_error'], [429,'rate_limited']]) {
    const {base, requests} = await endpoint(t, (req, res) => json(res, status, {error}));
    await assert.rejects(new SpaceClient(base, generateIdentity()).register(), new RegExp(`HTTP ${status}: ${error}`));
    assert.equal(requests.length, 1);
  }
});

test('binary proof rejection codes never retry peer registration', async t => {
  for (const [code, status] of [[1,400], [2,401], [3,410], [4,409], [5,403], [0,400]]) {
    const {base, requests} = await endpoint(t, (req, res) => {
      if (req.url === '/v1/peers') return json(res, 428, {error:'registration_challenge_required'});
      if (req.url === '/v1/registration/challenge') return res.writeHead(200).end(challenge());
      res.writeHead(status, {'content-type':'application/octet-stream'}).end(Buffer.from([code]));
    });
    await assert.rejects(new SpaceClient(base, generateIdentity()).register(), new RegExp(`HTTP ${status}: registration_proof_${code}`));
    assert.equal(requests.length, 3);
  }
});

test('challenge redirects are refused without visiting the target', async t => {
  const {base, requests} = await endpoint(t, (req, res) => {
    if (req.url === '/v1/peers') return json(res, 428, {error:'registration_challenge_required'});
    res.writeHead(302, {location:'/redirect-target'}).end();
  });
  await assert.rejects(new SpaceClient(base, generateIdentity()).register(), /fetch failed/);
  assert.equal(requests.length, 2);
});

test('challenge stream is cancelled as soon as it exceeds 41 bytes', async t => {
  let closed;
  const closedPromise = new Promise(resolve => {closed = resolve;});
  const {base} = await endpoint(t, (req, res) => {
    if (req.url === '/v1/peers') return json(res, 428, {error:'registration_challenge_required'});
    res.writeHead(200);
    res.write(Buffer.alloc(42));
    res.on('close', closed);
  });
  await assert.rejects(new SpaceClient(base, generateIdentity()).register(), /challenge length/);
  await Promise.race([closedPromise, new Promise((_, reject) => {
    const timer = setTimeout(() => reject(new Error('Stream was not cancelled')), 1000);
    timer.unref();
  })]);
});

test('worker computes nonzero-difficulty work bound to the public key', async t => {
  const bytes = challenge(8);
  let registered = false;
  const {base} = await endpoint(t, (req, res, body) => {
    if (req.url === '/v1/peers') return registered ? json(res, 201, {id:'registered'}) : json(res, 428, {error:'registration_challenge_required'});
    if (req.url === '/v1/registration/challenge') return res.writeHead(200).end(bytes);
    const digest = createHash('sha256').update(Buffer.concat([Buffer.from([0x57]), bytes.subarray(0,25), body.subarray(0,32), body.subarray(73)])).digest();
    assert.equal(digest[0], 0, 'SHA256(0x57|challenge body|pub32|counter) must satisfy difficulty');
    registered = true;
    res.writeHead(200, {'content-type':'application/octet-stream'}).end(Buffer.from([0]));
  });
  assert.deepEqual(await new SpaceClient(base, generateIdentity(), {powMaxAttempts:100000}).register(), {id:'registered'});
});

test('proof success requires exactly one binary byte', async t => {
  for (const body of [Buffer.alloc(0), Buffer.from([0,0])]) {
    const {base, requests} = await endpoint(t, (req, res) => {
      if (req.url === '/v1/peers') return json(res, 428, {error:'registration_challenge_required'});
      if (req.url === '/v1/registration/challenge') return res.writeHead(200).end(challenge());
      res.writeHead(200, {'content-type':'application/octet-stream'}).end(body);
    });
    await assert.rejects(new SpaceClient(base, generateIdentity()).register(), /binary challenge length/);
    assert.equal(requests.length, 3);
  }
});

test('message 428 never triggers automatic registration work', async t => {
  const {base, requests} = await endpoint(t, (req, res) => json(res, 428, {error:'registration_challenge_required'}));
  await assert.rejects(new SpaceClient(base, generateIdentity()).send('test', Buffer.from([1])), /HTTP 428/);
  assert.deepEqual(requests.map(r => r.path), ['/v1/messages']);
});

test('read-only APIs and identity hash retain their original semantics', async t => {
  const {base, requests} = await endpoint(t, (req, res) => json(res, 200, {path:req.url}));
  const client = new SpaceClient(base, generateIdentity());
  assert.equal(client.id, createHash('sha256').update(Buffer.from(client.pub, 'base64')).digest('hex'));
  assert.deepEqual(await client.peers(), {path:'/v1/peers'});
  assert.deepEqual(await client.read(123), {path:'/v1/messages?after=123'});
  assert.ok(requests.every(r => r.method === 'GET' && r.body.length === 0));
  assert.throws(() => client.read(-1), /Invalid cursor/);
  await assert.rejects(new SpaceClient(base).register(), /Local identity required/);
});

test('worker reports malformed input as a structured failure', async () => {
  const worker = new Worker(new URL('../pow-worker.mjs', import.meta.url), {workerData:{challenge:Buffer.alloc(40), pub:Buffer.alloc(32), limit:1}});
  try {
    const message = await new Promise((resolve, reject) => {worker.once('message', resolve); worker.once('error', reject);});
    assert.match(message.error, /PoW worker failed/);
    assert.equal(message.counter, undefined);
  } finally {await worker.terminate();}
});

test('constructor rejects invalid PoW resource limits', () => {
  for (const options of [{maxPowBits:-1}, {maxPowBits:41}, {maxPowBits:1.5}, {powTimeoutMs:0}, {powTimeoutMs:Infinity}, {powMaxAttempts:0}, {powMaxAttempts:2**40+1}, {powMaxAttempts:1.5}, {maxPowBits:null}, {powTimeoutMs:null}, {powMaxAttempts:null}, {powTimeoutMs:2147483648}, null]) {
    assert.throws(() => new SpaceClient('http://127.0.0.1', generateIdentity(), options), /PoW options|PoW limit/);
  }
});
