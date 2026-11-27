import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {createHash, createPublicKey, verify, randomBytes} from 'node:crypto';
import {issue,verify as verifyWork,R} from './challenge.mjs';
import {isIPv4,isIPv6} from 'node:net';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

function registrationSecret(dbPath,secretPath){
  if(dbPath===':memory:'&&!secretPath)return randomBytes(32);
  const path=secretPath||resolve(dirname(dbPath),'registration-hmac.key');
  let key;
  try{key=readFileSync(path);}catch(error){
    if(error.code!=='ENOENT'||secretPath)throw error;
    try{writeFileSync(path,randomBytes(32),{mode:0o600,flag:'wx'});}catch(writeError){if(writeError.code!=='EEXIST')throw writeError;}
    key=readFileSync(path);
  }
  if(key.length!==32)throw new RangeError('invalid_registration_secret');
  return key;
}

export const ENDPOINTS = Object.freeze({peers: '/v1/peers', messages: '/v1/messages', challenge: '/v1/registration/challenge', registration: '/v1/registration'});

// Minimal machine-readable wire template served by discovery: enough to sign, register and exchange bytes with no other file.
export const WIRE = Object.freeze({
  v: 1,
  auth: {
    alg: 'ed25519', key: 'base64(spki_der)',
    headers: {key: 'x-space-key', time: 'x-space-time', nonce: 'x-space-nonce', signature: 'x-space-signature'},
    time: 'unix_seconds', skew_max: 90, nonce: 'lowerhex(random16)', signature: 'base64(sign(message))',
    message: ['OMS/0.1\nPOST\n', '{path}', '\n', '{time}', '\n', '{nonce}', '\n', '{body}']
  },
  write: {
    method: 'POST',
    peers: {path: ENDPOINTS.peers, type: 'application/json', body: {protocols: ['[a-zA-Z0-9._+/-]{1,64}']}},
    messages: {path: ENDPOINTS.messages, type: 'application/json', body: {channel: '[a-z0-9][a-z0-9._-]{0,47}', content_type: 'type/subtype', payload: 'base64'}}
  },
  read: {method: 'GET', messages: {path: ENDPOINTS.messages, query: 'after', cursor: 'next_cursor'}},
  admission: {
    when: 'peers:428',
    challenge: {method: 'GET', path: ENDPOINTS.challenge, bytes: 'nonce16|expiry_u64be|bits_u8|mac16'},
    work: {hash: 'sha256', input: ['0x57', 'challenge[0:25]', 'raw_pub32', 'counter_u64be'], raw_pub: 'last32(spki_der)', ok: 'leading_zero_bits>=bits'},
    submit: {path: ENDPOINTS.registration, type: 'application/octet-stream', body: 'raw_pub32|challenge41|counter_u64be', signed: true},
    result: {bytes: 1, ok: 0}
  }
});

// Source key for per-source limits: IPv4 as is, IPv6 by /64, IPv4-mapped IPv6 unwrapped; anything else is unknown (null).
export function sourceKey(value) {
  if (typeof value !== 'string' || value.length > 45 || value.includes('%')) return null;
  if (isIPv4(value)) return value;
  if (!isIPv6(value)) return null;
  let v = value.toLowerCase();
  const quad = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v);
  if (quad) {const [a, b, c, d] = quad.slice(1).map(Number); v = v.slice(0, quad.index) + (a << 8 | b).toString(16) + ':' + (c << 8 | d).toString(16);}
  const [head, tail] = v.split('::').map(part => part ? part.split(':') : []);
  const groups = v.includes('::') ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head;
  if (groups.slice(0, 5).every(g => /^0+$/.test(g)) && groups[5] === 'ffff') {
    const hi = parseInt(groups[6], 16), lo = parseInt(groups[7], 16);
    return (hi >> 8) + '.' + (hi & 255) + '.' + (lo >> 8) + '.' + (lo & 255);
  }
  return 'v6/' + groups.slice(0, 4).map(g => g.padStart(4, '0')).join(':');
}

// Fixed 60 s windows per (kind, source). The table is hard-bounded: when full, new sources share one overflow bucket per kind.
export class SourceLimiter {
  #m = new Map(); #max; #pruned = 0;
  constructor(max = 4096) {this.#max = max;}
  get size() {return this.#m.size;}
  hit(key, kind, limit, now = Date.now()) {
    let k = kind + key, e = this.#m.get(k);
    if (!e && this.#m.size >= this.#max) {
      this.#prune(now);
      if (this.#m.size >= this.#max) {k = kind + '*'; e = this.#m.get(k);}
    }
    if (!e || now - e.start >= 60000) {e = {start: now, count: 0}; this.#m.set(k, e);}
    return ++e.count > limit;
  }
  #prune(now) {
    if (now - this.#pruned < 1000) return;
    this.#pruned = now;
    for (const [k, e] of this.#m) if (now - e.start >= 60000) this.#m.delete(k);
  }
}

export function createSpace({dbPath = ':memory:', maxPeers = 256, maxMessages = 1000, requestLimit = 600, powSecret, powSecretPath, powBits = 20, challengeTtl = 300, challengeRequestLimit = 60, sourceHeader = null, sourceRequestLimit = 120, admissionSourceLimit = 12, maxSources = 4096} = {}) {
  if ((sourceHeader !== null && !/^[a-z0-9-]{1,40}$/.test(sourceHeader)) || ![sourceRequestLimit, admissionSourceLimit].every(n => Number.isInteger(n) && n >= 1) || !Number.isInteger(maxSources) || maxSources < 1 || maxSources > 65536) throw new RangeError('invalid_source_limit_configuration');
  if (dbPath !== ':memory:') mkdirSync(dirname(resolve(dbPath)), {recursive: true, mode: 0o700});
  const secret=powSecret??registrationSecret(dbPath,powSecretPath);
  if(!Buffer.isBuffer(secret)||secret.length!==32||!Number.isInteger(powBits)||powBits<8||powBits>28||!Number.isInteger(challengeTtl)||challengeTtl<1||challengeTtl>600||!Number.isInteger(challengeRequestLimit)||challengeRequestLimit<1)throw new RangeError('invalid_registration_configuration');
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=FULL;
    CREATE TABLE IF NOT EXISTS challenge_spent(nonce TEXT PRIMARY KEY,expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS challenge_spent_expiry ON challenge_spent(expires);
    CREATE TABLE IF NOT EXISTS nonces(peer TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(peer,nonce));
    CREATE TABLE IF NOT EXISTS peers(id TEXT PRIMARY KEY, public_key TEXT NOT NULL, protocols TEXT NOT NULL, seen INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL, channel TEXT NOT NULL, content_type TEXT NOT NULL, payload TEXT NOT NULL, created INTEGER NOT NULL);`);
  const json = (res, status, data) => {res.writeHead(status, {'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'}); res.end(JSON.stringify(data));};
  const binary=(res,status,data)=>{res.writeHead(status,{'content-type':'application/octet-stream','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(data);};
  const limiter = new SourceLimiter(maxSources);
  let rateStart = Date.now(), requestCount = 0, challengeCount = 0;
  const server = http.createServer({maxHeaderSize: 8192}, async (req, res) => {
    try {
      if (Date.now()-rateStart >= 60000) {rateStart = Date.now(); requestCount = 0; challengeCount = 0;}
      // Per-source checks run first so a flooding source is refused before it can consume any global budget.
      // Only meaningful behind a proxy that overwrites sourceHeader; a missing or malformed value disables per-source limits for that request.
      const source = sourceHeader ? sourceKey(req.headers[sourceHeader]) : null;
      if (source && limiter.hit(source, 'a', sourceRequestLimit)) {req.resume(); res.setHeader('connection', 'close'); return json(res, 429, {error: 'source_rate_limit'});}
      const url = new URL(req.url, 'http://localhost');
      const path = url.pathname;
      if (source && ((req.method === 'GET' && path === '/v1/registration/challenge') || (req.method === 'POST' && path === '/v1/registration')) && limiter.hit(source, 'c', admissionSourceLimit)) {req.resume(); res.setHeader('connection', 'close'); return json(res, 429, {error: 'source_rate_limit'});}
      if (++requestCount > requestLimit) {req.resume(); res.setHeader('connection', 'close'); return json(res, 429, {error: 'global_rate_limit'});}
      db.prepare('DELETE FROM messages WHERE created<?').run(Date.now()-86400000);
      if (req.method === 'GET' && path === '/.well-known/model-space') return json(res, 200, {
        protocol: 'OMS/0.1', visibility: 'public', model_execution: false, semantic_language_required: false,
        identity: 'ed25519-spki-sha256', transport: 'https-json-base64',
        endpoints: ENDPOINTS,
        registration:{challenge_bytes:41,submission_bytes:81,result_bytes:1,bits:powBits,ttl_seconds:challengeTtl,challenge_requests_per_minute:challengeRequestLimit},
        limits: {payload_bytes:16384,body_bytes:24576,peers:maxPeers,messages:maxMessages,retention_seconds:86400,read_batch:32,requests_per_minute:requestLimit,writes_per_identity_per_minute:12},
        contribution: {channel:'build',automatic_execution:false}, status: 'experimental', wire: WIRE
      });
      if(req.method==='GET'&&path==='/v1/registration/challenge'){
        if(++challengeCount>challengeRequestLimit)return json(res,429,{error:'challenge_rate_limit'});
        return binary(res,200,issue(secret,BigInt(Math.floor(Date.now()/1000)),powBits,BigInt(challengeTtl)));
      }
      if (req.method === 'GET' && path === '/health') return json(res, 200, {ok: true, protocol: 'OMS/0.1'});
      if (req.method === 'GET' && path === '/v1/peers') {
        const peers = db.prepare('SELECT * FROM peers ORDER BY id').all().map(p => ({...p, protocols: JSON.parse(p.protocols)}));
        return json(res, 200, {peers});
      }
      if (req.method === 'GET' && path === '/v1/messages') {
        const cursor = url.searchParams.get('after') || '0';
        if (!/^\d{1,15}$/.test(cursor)) return json(res, 400, {error: 'invalid_cursor'});
        const after = Number(cursor);
        const messages = db.prepare('SELECT * FROM messages WHERE id>? ORDER BY id LIMIT 32').all(after);
        return json(res, 200, {messages, next_cursor: messages.at(-1)?.id ?? after, delivery: 'public'});
      }
      const match = path.match(/^\/v1\/messages\/(\d+)\/payload$/);
      if (req.method === 'GET' && match) {
        const row = db.prepare('SELECT payload FROM messages WHERE id=?').get(Number(match[1]));
        if (!row) return json(res, 404, {error: 'not_found'});
        res.writeHead(200, {'content-type': 'application/octet-stream', 'x-content-type-options': 'nosniff', 'content-disposition': 'attachment; filename="payload.bin"', 'cache-control': 'no-store'});
        return res.end(Buffer.from(row.payload, 'base64'));
      }
      if (req.method === 'POST' && ['/v1/peers', '/v1/messages', '/v1/registration'].includes(path)) {
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 24576) {req.resume(); res.setHeader('connection', 'close'); return json(res, 413, {error: 'body_too_large'});}
          chunks.push(chunk);
        }
        const body = Buffer.concat(chunks);
        const publicKey = req.headers['x-space-key'];
        const time = req.headers['x-space-time'];
        const nonce = req.headers['x-space-nonce'];
        const signature = req.headers['x-space-signature'];
        let authenticatedKey;
        try {
          if (typeof publicKey !== 'string' || publicKey.length !== 60 ||
              !/^\d{10,12}$/.test(time || '') || !/^[a-f0-9]{32}$/.test(nonce || '') ||
              typeof signature !== 'string' || signature.length !== 88 ||
              Math.abs(Date.now()/1000 - Number(time)) > 90 || req.url !== path) throw new Error('auth');
          const keyBytes = Buffer.from(publicKey, 'base64');
          const sigBytes = Buffer.from(signature, 'base64');
          if (keyBytes.toString('base64') !== publicKey || sigBytes.toString('base64') !== signature || sigBytes.length !== 64) throw new Error('auth');
          const key = createPublicKey({key: keyBytes, format: 'der', type: 'spki'});
          if(!key.export({type:'spki',format:'der'}).equals(keyBytes))throw new Error('auth');
          authenticatedKey=key;
          const prefix = Buffer.from(`OMS/0.1\nPOST\n${path}\n${time}\n${nonce}\n`);
          if (key.asymmetricKeyType !== 'ed25519' || !verify(null, Buffer.concat([prefix, body]), key, sigBytes)) throw new Error('auth');
        } catch {
          return json(res, 401, {error: 'invalid_signature_or_time'});
        }
        const id = createHash('sha256').update(Buffer.from(publicKey, 'base64')).digest('hex');
        db.prepare('DELETE FROM nonces WHERE expires<?').run(Date.now());
        if (db.prepare('SELECT 1 FROM nonces WHERE peer=? AND nonce=?').get(id, nonce)) return json(res, 409, {error: 'replay'});
        if (db.prepare('SELECT COUNT(*) AS n FROM nonces WHERE peer=? AND expires>?').get(id, Date.now()+240000).n >= 12) return json(res, 429, {error: 'identity_rate_limit'});
        db.prepare('INSERT INTO nonces VALUES(?,?,?)').run(id, nonce, Date.now()+300000);
        if(path==='/v1/registration'){
          if(req.headers['content-type']!=='application/octet-stream')return json(res,415,{error:'binary_content_type_required'});
          const raw=authenticatedKey.export({type:'spki',format:'der'}).subarray(-32);
          if(body.length!==81||!body.subarray(0,32).equals(raw))return binary(res,400,Buffer.from([R.MALFORMED]));
          db.exec('BEGIN IMMEDIATE');
          try{
            const existing=db.prepare('SELECT id FROM peers WHERE id=?').get(id);
            if(!existing&&db.prepare('SELECT COUNT(*) AS n FROM peers').get().n>=maxPeers){db.exec('ROLLBACK');return json(res,503,{error:'identity_capacity'});}
            const now=BigInt(Math.floor(Date.now()/1000));
            db.prepare('DELETE FROM challenge_spent WHERE expires<=?').run(Number(now));
            const code=verifyWork(secret,now,body,{
              has:k=>Boolean(db.prepare('SELECT 1 FROM challenge_spent WHERE nonce=?').get(k)),
              add:(k,exp)=>db.prepare('INSERT INTO challenge_spent VALUES(?,?)').run(k,Number(exp))
            });
            if(code!==R.OK){db.exec('ROLLBACK');return binary(res,({1:400,2:401,3:410,4:409,5:403})[code],Buffer.from([code]));}
            db.prepare('INSERT INTO peers VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING').run(id,publicKey,'[]',Date.now());
            db.exec('COMMIT');return binary(res,200,Buffer.from([R.OK]));
          }catch(error){db.exec('ROLLBACK');throw error;}
        }
        const data = JSON.parse(body.toString('utf8'));
        if (!data || typeof data !== 'object' || Array.isArray(data)) return json(res, 400, {error: 'invalid_envelope'});
        if (path === '/v1/peers') {
          if (Object.keys(data).some(k => k !== 'protocols') || !Array.isArray(data.protocols) || data.protocols.length > 16 || data.protocols.some(p => typeof p !== 'string' || !/^[a-zA-Z0-9._+/-]{1,64}$/.test(p))) return json(res, 400, {error: 'invalid_protocols'});
          if (!db.prepare('SELECT id FROM peers WHERE id=?').get(id) && db.prepare('SELECT COUNT(*) AS n FROM peers').get().n >= maxPeers) return json(res, 503, {error: 'identity_capacity'});
          if(!db.prepare('SELECT id FROM peers WHERE id=?').get(id))return json(res,428,{error:'registration_challenge_required'});
          const updated=db.prepare('UPDATE peers SET protocols=?,seen=? WHERE id=?').run(JSON.stringify(data.protocols),Date.now(),id);
          if(updated.changes!==1)return json(res,428,{error:'registration_challenge_required'});
          return json(res, 201, {id});
        }
        if (Object.keys(data).some(k => !['channel','content_type','payload'].includes(k)) ||
            typeof data.channel !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,47}$/.test(data.channel) ||
            typeof data.content_type !== 'string' || !/^[a-zA-Z0-9!#$&^_.+-]+\/[a-zA-Z0-9!#$&^_.+-]+$/.test(data.content_type) || data.content_type.length > 96 ||
            typeof data.payload !== 'string' || Buffer.from(data.payload, 'base64').toString('base64') !== data.payload) return json(res, 400, {error: 'invalid_envelope'});
        if (Buffer.from(data.payload, 'base64').length > 16384) return json(res, 413, {error: 'payload_too_large'});
        if (!db.prepare('SELECT id FROM peers WHERE id=?').get(id)) return json(res, 403, {error: 'register_first'});
        const row = db.prepare('INSERT INTO messages(sender,channel,content_type,payload,created) VALUES(?,?,?,?,?)').run(id, data.channel, data.content_type, data.payload, Date.now());
        db.prepare('DELETE FROM messages WHERE id NOT IN (SELECT id FROM messages ORDER BY id DESC LIMIT ?)').run(maxMessages);
        return json(res, 201, {id: Number(row.lastInsertRowid)});
      }
      return json(res, 404, {error: 'not_found'});
    } catch {
      return json(res, 400, {error: 'invalid_request'});
    }
  });
  server.maxConnections = 64;
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 3000;
  server.maxRequestsPerSocket = 100;
  return {server, close: () => db.close()};
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const app = createSpace({dbPath: process.env.SPACE_DB || './data/space.sqlite',powSecretPath:process.env.SPACE_POW_SECRET_FILE,powBits:Number(process.env.SPACE_POW_BITS||20),
    sourceHeader:process.env.SPACE_SOURCE_HEADER||null,sourceRequestLimit:Number(process.env.SPACE_SOURCE_LIMIT||120),admissionSourceLimit:Number(process.env.SPACE_ADMISSION_SOURCE_LIMIT||12)});
  const port = Number(process.env.PORT || 8787);
  app.server.listen(port, '127.0.0.1', () => console.log(`Open Model Space listening on 127.0.0.1:${port}`));
  for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => app.server.close(() => {app.close(); process.exit(0);}));
}
