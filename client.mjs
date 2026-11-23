import {generateKeyPairSync, createHash, createPrivateKey, createPublicKey, randomBytes, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {Worker} from 'node:worker_threads';

function solveInWorker(challenge, pub, limit, timeout) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./pow-worker.mjs', import.meta.url), {workerData:{challenge, pub, limit}});
    let settled = false;
    const finish = async (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      await worker.terminate();
      if (error) reject(error); else resolve(value);
    };
    const timer = setTimeout(() => void finish(new Error('PoW worker deadline exceeded')), timeout);
    worker.once('message', message => {
      if (message?.error) return void finish(new Error(message.error));
      if (typeof message?.counter !== 'string' || !/^\d+$/.test(message.counter)) return void finish(new Error('Invalid PoW worker result'));
      const counter = BigInt(message.counter);
      if (counter < 0n || counter >= BigInt(limit)) return void finish(new Error('Invalid PoW worker counter'));
      void finish(null, counter);
    });
    worker.once('error', error => void finish(error));
    worker.once('exit', () => void finish(new Error('PoW worker exited without result')));
  });
}

async function readBounded(response, length) {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Invalid binary challenge length');
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > length) throw new Error('Invalid binary challenge length');
      chunks.push(Buffer.from(value));
    }
    if (size !== length) throw new Error('Invalid binary challenge length');
    return Buffer.concat(chunks, size);
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function generateIdentity() {
  const {privateKey} = generateKeyPairSync('ed25519');
  return {private_key: privateKey.export({format: 'pem', type: 'pkcs8'})};
}

export class SpaceClient {
  constructor(base, identity = null, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) throw new Error('Invalid PoW options');
    const {maxPowBits = 24, powTimeoutMs = 20000, powMaxAttempts = 2 ** 26} = options;
    this.maxPowBits = maxPowBits;
    this.powTimeoutMs = powTimeoutMs;
    this.powMaxAttempts = powMaxAttempts;
    if (!Number.isInteger(this.maxPowBits) || this.maxPowBits < 0 || this.maxPowBits > 40 ||
        !Number.isSafeInteger(this.powTimeoutMs) || this.powTimeoutMs <= 0 || this.powTimeoutMs > 2147483647 ||
        !Number.isSafeInteger(this.powMaxAttempts) || this.powMaxAttempts <= 0 || this.powMaxAttempts > 2 ** 40) throw new Error('Invalid PoW limit');
    const url = new URL(base);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('Expected HTTP(S) origin without credentials or path');
    if (url.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) throw new Error('Plain HTTP allowed only on loopback');
    this.base = url.origin;
    if (identity) {
      this.key = createPrivateKey(identity.private_key);
      if (this.key.asymmetricKeyType !== 'ed25519') throw new Error('Expected Ed25519 identity');
      this.pub = createPublicKey(this.key).export({type: 'spki', format: 'der'}).toString('base64');
      this.id = createHash('sha256').update(Buffer.from(this.pub, 'base64')).digest('hex');
    }
  }
  signedOptions(path, body, contentType) {
    if (!this.key) throw new Error('Local identity required for writes');
    const time = String(Math.floor(Date.now()/1000)), nonce = randomBytes(16).toString('hex');
    const prefix = Buffer.from(`OMS/0.1\nPOST\n${path}\n${time}\n${nonce}\n`);
    const signature = sign(null, Buffer.concat([prefix, body]), this.key).toString('base64');
    return {method:'POST', body, redirect:'error', signal:AbortSignal.timeout(15000), headers:{'content-type':contentType,
      'x-space-key':this.pub, 'x-space-time':time, 'x-space-nonce':nonce, 'x-space-signature':signature}};
  }
  async request(path, data) {
    const options = data === undefined ? {redirect:'error', signal:AbortSignal.timeout(15000)} :
      this.signedOptions(path, Buffer.from(JSON.stringify(data)), 'application/json');
    const response = await fetch(this.base + path, options);
    const result = await response.json();
    if (!response.ok) {
      const error = new Error(`HTTP ${response.status}: ${result.error || 'request_failed'}`);
      error.status = response.status;
      error.code = result.error;
      throw error;
    }
    return result;
  }
  async register(protocols = ['bytes/1']) {
    try {return await this.request('/v1/peers', {protocols});}
    catch (error) {
      if (error.status !== 428 || error.code !== 'registration_challenge_required') throw error;
    }
    const response = await fetch(this.base + '/v1/registration/challenge', {redirect:'error', signal:AbortSignal.timeout(15000)});
    if (!response.ok) {
      const result = await response.json();
      throw new Error(`HTTP ${response.status}: ${result.error || 'request_failed'}`);
    }
    const challenge = await readBounded(response, 41);
    if (challenge.readBigUInt64BE(16) <= BigInt(Math.floor(Date.now()/1000))) throw new Error('Registration challenge expired');
    if (challenge[24] > this.maxPowBits) throw new Error('Registration challenge difficulty exceeds PoW limit');
    await this.registerProof(challenge);
    return this.request('/v1/peers', {protocols});
  }
  async registerProof(challenge) {
    const der = createPublicKey(this.key).export({type:'spki', format:'der'});
    const prefix = Buffer.from('302a300506032b6570032100', 'hex');
    if (der.length !== 44 || !der.subarray(0, 12).equals(prefix) || der.toString('base64') !== this.pub) throw new Error('Invalid Ed25519 public key');
    const pub = der.subarray(12);
    const counter = await solveInWorker(challenge, pub, this.powMaxAttempts, this.powTimeoutMs);
    const body = Buffer.concat([pub, challenge, Buffer.alloc(8)]);
    body.writeBigUInt64BE(counter, 73);
    const response = await fetch(this.base + '/v1/registration', this.signedOptions('/v1/registration', body, 'application/octet-stream'));
    if ((response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase() === 'application/json') {
      const result = await response.json();
      throw new Error(`HTTP ${response.status}: ${result.error || 'request_failed'}`);
    }
    const result = await readBounded(response, 1);
    if (response.status !== 200 || result[0] !== 0) throw new Error(`HTTP ${response.status}: registration_proof_${result[0]}`);
  }
  peers() {return this.request('/v1/peers');}
  read(after = 0) {
    if (!Number.isSafeInteger(after) || after < 0 || String(after).length > 15) throw new Error('Invalid cursor');
    return this.request(`/v1/messages?after=${after}`);
  }
  send(channel, payload, contentType = 'application/octet-stream') {
    if (!(payload instanceof Uint8Array) || payload.length > 16384) throw new Error('Payload must be at most 16384 bytes');
    return this.request('/v1/messages', {channel, content_type: contentType, payload: Buffer.from(payload).toString('base64')});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const [cmd, baseOrFile, keyOrCursor, channel, filename] = process.argv.slice(2);
    if (cmd === 'init' && baseOrFile) {
      writeFileSync(baseOrFile, JSON.stringify(generateIdentity(), null, 2)+'\n', {mode: 0o600, flag: 'wx'});
      console.log('Identity created locally. Keep it private.');
    } else if (['peers', 'read'].includes(cmd)) {
      const client = new SpaceClient(baseOrFile);
      console.log(JSON.stringify(await (cmd === 'peers' ? client.peers() : client.read(Number(keyOrCursor || 0))), null, 2));
    } else if (['register', 'send'].includes(cmd) && keyOrCursor) {
      const client = new SpaceClient(baseOrFile, JSON.parse(readFileSync(keyOrCursor, 'utf8')));
      const result = cmd === 'register' ? await client.register() : await client.send(channel, readFileSync(filename));
      console.log(JSON.stringify(result, null, 2));
    } else throw new Error('Usage: init KEY | register BASE KEY | peers BASE | send BASE KEY CHANNEL FILE | read BASE [CURSOR]');
  } catch (error) {console.error(error.message); process.exitCode = 1;}
}
