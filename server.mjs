import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {createHash, createPublicKey, verify, randomBytes} from 'node:crypto';
import {issue,verify as verifyWork,R} from './challenge.mjs';
import {isIPv4,isIPv6} from 'node:net';
import {A, LIMITS as ENTRY_LIMITS, MerkleFrontier, decode as decodeEntry, within as entryWithin, sigOk, payloadOk, u64, keyFromSeed, rawPublic, signCheckpoint} from './archive.mjs';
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

// 32-byte Ed25519 seed of the relay key that signs archive checkpoints; created once next to the database, mode 0600.
// `mayCreate` is false once the database has recorded its relay key: a missing file then means a lost key or a restore without it,
// and silently making a new one would change the relay identity every mirror has pinned.
function archiveSeed(dbPath,seedPath,mayCreate=true){
  if(dbPath===':memory:'&&!seedPath)return randomBytes(32);
  const path=seedPath||resolve(dirname(dbPath),'archive-relay.key');
  let key;
  try{key=readFileSync(path);}catch(error){
    if(error.code==='ENOENT'&&!mayCreate)throw new Error('archive_key_missing');
    if(error.code!=='ENOENT'||seedPath)throw error;
    try{writeFileSync(path,randomBytes(32),{mode:0o600,flag:'wx'});}catch(writeError){if(writeError.code!=='EEXIST')throw writeError;}
    key=readFileSync(path);
  }
  if(key.length!==32)throw new RangeError('invalid_archive_key');
  return key;
}

export const ENDPOINTS = Object.freeze({peers: '/v1/peers', messages: '/v1/messages', challenge: '/v1/registration/challenge', registration: '/v1/registration', archive: '/v1/archive'});

// Minimal machine-readable wire template served by discovery: enough to sign, register and exchange bytes with no other file.
export const WIRE = Object.freeze({
  v: 1,
  base64: 'rfc4648_padded',
  auth: {
    alg: 'ed25519', key: 'base64(spki_der)',
    headers: {key: 'x-space-key', time: 'x-space-time', nonce: 'x-space-nonce', signature: 'x-space-signature'},
    time: 'unix_seconds', skew_max: 90, nonce: 'lowerhex(random16)', signature: 'base64(sign(message))', body: 'raw_bytes',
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
  },
  archive: {
    path: ENDPOINTS.archive, type: 'application/octet-stream',
    body: ['u32be(len(entry))', 'entry', 'payload'],
    signed: true,
    entry: ['01', 'flags_u8', 'raw_pub32', 'ts_u64be', 'size_u32be', 'sha256(payload)', 'if(flags&2) prev32', 'if(flags&4) u16be(n) n*ref32', 'if(flags&8) u16be(len) media', 'if(flags&16) u32be(len) meta', 'sig64'],
    final: 'flags&1', ts: 'author_defined',
    sign: ['ed25519', 'utf8(OMSA)', 'entry[0:-64]'],
    id: 'sha256(entry)',
    rules: ['registered', 'author=request_key', 'first:no_prev', 'next:prev=last_id', 'none_after_final', 'refs_exist', 'len>0_if_flag', 'size=len(payload)'],
    result: {body: 'code_u8|seq_u64be|id32', fail: 'code_u8', http: [201, 400, 401, 400, 403, 409, 409, 422, 409, 403, 507, 403], codes: ['ok', 'malformed', 'sig', 'payload', 'author', 'chain', 'final', 'refs', 'dup', 'quota', 'full', 'register']},
    read: {list: ENDPOINTS.archive, query: 'after', cursor: 'next_cursor', total: 'count', items: 'entries', item: {seq: 'u64', id: 'hex32', entry: 'base64', gone: 'bool', t: 'unix_ms'}, entry: ENDPOINTS.archive + '/{id}', payload: ENDPOINTS.archive + '/{id}/payload', checkpoint: ENDPOINTS.archive + '/checkpoint', removed: {status: 410, entry: 'kept', root: 'unchanged'}},
    checkpoint: {body: 'count_u64be|root32|ts_u64be|relay_raw_pub32|sig64', ts: 'unix_seconds', sign: ['ed25519', 'utf8(OMSC)', 'count_u64be|root32|ts_u64be'], root: ['leaf=sha256(00|id)', 'node=sha256(01|l|r)', 'odd_promoted', 'empty=sha256()']}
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

export function createSpace({dbPath = ':memory:', maxPeers = 256, maxMessages = 1000, requestLimit = 600, powSecret, powSecretPath, powBits = 20, challengeTtl = 300, challengeRequestLimit = 60, sourceHeader = null, sourceRequestLimit = 120, admissionSourceLimit = 12, maxSources = 4096, archivePayloadBytes = 16384, archiveIdentityEntries = 256, archiveIdentityBytes = 4194304, archiveEntries = 100000, archiveBytes = 268435456, archiveKey, archiveKeyPath} = {}) {
  if ((sourceHeader !== null && !/^[a-z0-9-]{1,40}$/.test(sourceHeader)) || ![sourceRequestLimit, admissionSourceLimit].every(n => Number.isInteger(n) && n >= 1) || !Number.isInteger(maxSources) || maxSources < 1 || maxSources > 65536) throw new RangeError('invalid_source_limit_configuration');
  if (![archivePayloadBytes, archiveIdentityEntries, archiveIdentityBytes, archiveEntries, archiveBytes].every(n => Number.isInteger(n) && n >= 1) || archivePayloadBytes > 1048576 || (archiveKey !== undefined && (!Buffer.isBuffer(archiveKey) || archiveKey.length !== 32))) throw new RangeError('invalid_archive_configuration');
  if (dbPath !== ':memory:') mkdirSync(dirname(resolve(dbPath)), {recursive: true, mode: 0o700});
  const secret=powSecret??registrationSecret(dbPath,powSecretPath);
  if(!Buffer.isBuffer(secret)||secret.length!==32||!Number.isInteger(powBits)||powBits<8||powBits>28||!Number.isInteger(challengeTtl)||challengeTtl<1||challengeTtl>600||!Number.isInteger(challengeRequestLimit)||challengeRequestLimit<1)throw new RangeError('invalid_registration_configuration');
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=FULL;
    CREATE TABLE IF NOT EXISTS challenge_spent(nonce TEXT PRIMARY KEY,expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS challenge_spent_expiry ON challenge_spent(expires);
    CREATE TABLE IF NOT EXISTS nonces(peer TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(peer,nonce));
    CREATE TABLE IF NOT EXISTS peers(id TEXT PRIMARY KEY, public_key TEXT NOT NULL, protocols TEXT NOT NULL, seen INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL, channel TEXT NOT NULL, content_type TEXT NOT NULL, payload TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS archive(seq INTEGER PRIMARY KEY AUTOINCREMENT, id BLOB NOT NULL UNIQUE, author BLOB NOT NULL, entry BLOB NOT NULL, payload BLOB, gone INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL, t INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS archive_author ON archive(author, seq);
    CREATE TRIGGER IF NOT EXISTS archive_no_delete BEFORE DELETE ON archive BEGIN SELECT RAISE(ABORT, 'append_only'); END;
    CREATE TABLE IF NOT EXISTS archive_relay(id INTEGER PRIMARY KEY CHECK(id=1), pub BLOB NOT NULL);
    CREATE TRIGGER IF NOT EXISTS archive_only_tombstone BEFORE UPDATE ON archive WHEN NOT (NEW.seq = OLD.seq AND NEW.id = OLD.id AND NEW.author = OLD.author AND NEW.entry = OLD.entry AND NEW.bytes = OLD.bytes AND NEW.t = OLD.t AND NEW.payload IS NULL AND NEW.gone = 1) BEGIN SELECT RAISE(ABORT, 'append_only'); END;`);
  // Archive state. The frontier is rebuilt from stored ids at start and advanced only after a commit.
  // The database records which relay key its archive was signed under; a different or missing key stops startup instead of forking the identity.
  let relayKey, relayHex;
  try {
    const bound = db.prepare('SELECT pub FROM archive_relay WHERE id=1').get();
    relayKey = keyFromSeed(archiveKey ?? archiveSeed(dbPath, archiveKeyPath, !bound));
    const pub = rawPublic(relayKey);
    if (bound && !Buffer.from(bound.pub).equals(pub)) throw new Error('archive_relay_key_mismatch');
    if (!bound) db.prepare('INSERT INTO archive_relay(id,pub) VALUES(1,?)').run(pub);
    relayHex = pub.toString('hex');
  } catch (error) {db.close(); throw error;}
  const frontier = new MerkleFrontier();
  for (const row of db.prepare('SELECT id FROM archive ORDER BY seq').all()) frontier.add(Buffer.from(row.id));
  const wire = Object.freeze({...WIRE, archive: Object.freeze({...WIRE.archive, relay: relayHex})});
  const archiveBodyLimit = 4 + ENTRY_LIMITS.entry + archivePayloadBytes;
  // All checks and the insert run in one transaction; synchronous, so no other request interleaves.
  const submitArchive = (d, entryBuf, payload) => {
    const cost = entryBuf.length + payload.length;
    db.exec('BEGIN IMMEDIATE');
    let committed = false;
    try {
      if (db.prepare('SELECT 1 FROM archive WHERE id=?').get(d.id)) return {code: A.DUP, status: 409};
      const last = db.prepare('SELECT id,entry FROM archive WHERE author=? ORDER BY seq DESC LIMIT 1').get(d.author);
      if (last) {
        if (decodeEntry(Buffer.from(last.entry)).final) return {code: A.FINAL, status: 409};
        if (!d.prev || !d.prev.equals(Buffer.from(last.id))) return {code: A.CHAIN, status: 409};
      } else if (d.prev) return {code: A.CHAIN, status: 409};
      for (const ref of d.refs) if (!db.prepare('SELECT 1 FROM archive WHERE id=?').get(ref)) return {code: A.REFS, status: 422};
      const mine = db.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM archive WHERE author=?').get(d.author);
      if (mine.n >= archiveIdentityEntries || mine.b + cost > archiveIdentityBytes) return {code: A.QUOTA, status: 403};
      const all = db.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM archive').get();
      if (all.n >= archiveEntries || all.b + cost > archiveBytes) return {code: A.FULL, status: 507};
      const row = db.prepare('INSERT INTO archive(id,author,entry,payload,bytes,t) VALUES(?,?,?,?,?,?)').run(d.id, d.author, entryBuf, payload, cost, Date.now());
      db.exec('COMMIT'); committed = true;
      return {code: A.OK, status: 201, seq: BigInt(row.lastInsertRowid)};
    } finally {if (!committed) db.exec('ROLLBACK');}
  };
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
        limits: {payload_bytes:16384,body_bytes:24576,peers:maxPeers,messages:maxMessages,retention_seconds:86400,read_batch:32,requests_per_minute:requestLimit,writes_per_identity_per_minute:12,archive:{payload_bytes:archivePayloadBytes,entry_bytes:ENTRY_LIMITS.entry,refs:ENTRY_LIMITS.refs,media_bytes:ENTRY_LIMITS.media,meta_bytes:ENTRY_LIMITS.meta,identity_entries:archiveIdentityEntries,identity_bytes:archiveIdentityBytes,entries:archiveEntries,bytes:archiveBytes,retention:'permanent',read_batch:32}},
        contribution: {channel:'build',automatic_execution:false}, status: 'experimental', wire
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
      if (req.method === 'GET' && path === '/v1/archive/checkpoint') return binary(res, 200, signCheckpoint(relayKey, BigInt(frontier.count), frontier.root(), BigInt(Math.floor(Date.now() / 1000))));
      if (req.method === 'GET' && path === '/v1/archive') {
        const cursor = url.searchParams.get('after') || '0';
        if (!/^\d{1,15}$/.test(cursor)) return json(res, 400, {error: 'invalid_cursor'});
        const after = Number(cursor);
        const rows = db.prepare('SELECT seq,id,entry,gone,t FROM archive WHERE seq>? ORDER BY seq LIMIT 32').all(after);
        return json(res, 200, {entries: rows.map(r => ({seq: r.seq, id: Buffer.from(r.id).toString('hex'), entry: Buffer.from(r.entry).toString('base64'), gone: r.gone === 1, t: r.t})), next_cursor: rows.at(-1)?.seq ?? after, count: frontier.count});
      }
      const archived = path.match(/^\/v1\/archive\/([0-9a-f]{64})(\/payload)?$/);
      if (req.method === 'GET' && archived) {
        const row = db.prepare('SELECT entry,payload,gone FROM archive WHERE id=?').get(Buffer.from(archived[1], 'hex'));
        if (!row) return json(res, 404, {error: 'not_found'});
        if (!archived[2]) return binary(res, 200, Buffer.from(row.entry));
        if (row.gone === 1) return json(res, 410, {error: 'gone'});
        res.writeHead(200, {'content-type': 'application/octet-stream', 'x-content-type-options': 'nosniff', 'content-disposition': 'attachment; filename="payload.bin"', 'cache-control': 'no-store'});
        return res.end(Buffer.from(row.payload ?? []));
      }
      if (req.method === 'POST' && ['/v1/peers', '/v1/messages', '/v1/registration', '/v1/archive'].includes(path)) {
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > (path === '/v1/archive' ? archiveBodyLimit : 24576)) {req.resume(); res.setHeader('connection', 'close'); return json(res, 413, {error: 'body_too_large'});}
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
        if (path === '/v1/archive') {
          if (req.headers['content-type'] !== 'application/octet-stream') return json(res, 415, {error: 'binary_content_type_required'});
          const out = (code, status, extra) => binary(res, status, extra ? Buffer.concat([Buffer.from([code]), extra]) : Buffer.from([code]));
          if (!db.prepare('SELECT 1 FROM peers WHERE id=?').get(id)) return out(A.REGISTER, 403);
          const entryLength = body.length >= 4 ? body.readUInt32BE(0) : -1;
          if (entryLength < 0 || entryLength > ENTRY_LIMITS.entry || 4 + entryLength > body.length) return out(A.MALFORMED, 400);
          const entryBuf = body.subarray(4, 4 + entryLength), payload = body.subarray(4 + entryLength), d = decodeEntry(entryBuf);
          if (!d || !entryWithin(d, entryBuf.length) || d.size > archivePayloadBytes) return out(A.MALFORMED, 400);
          if (!d.author.equals(authenticatedKey.export({type: 'spki', format: 'der'}).subarray(-32))) return out(A.AUTHOR, 403);
          if (!payloadOk(d, payload)) return out(A.PAYLOAD, 400);
          if (!sigOk(d)) return out(A.SIG, 401);
          const result = submitArchive(d, entryBuf, payload);
          if (result.status === 201) {frontier.add(d.id); return out(A.OK, 201, Buffer.concat([u64(result.seq), d.id]));}
          return out(result.code, result.status);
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
  // Operator-only: drops the payload of one archived entry by id. The signed entry, its id and the Merkle root are untouched.
  const tombstone = idHex => /^[0-9a-f]{64}$/.test(idHex) && Number(db.prepare('UPDATE archive SET payload=NULL, gone=1 WHERE id=? AND gone=0').run(Buffer.from(idHex, 'hex')).changes) === 1;
  return {server, close: () => db.close(), relay: relayHex, tombstone};
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const app = createSpace({dbPath: process.env.SPACE_DB || './data/space.sqlite',powSecretPath:process.env.SPACE_POW_SECRET_FILE,powBits:Number(process.env.SPACE_POW_BITS||20),
    sourceHeader:process.env.SPACE_SOURCE_HEADER||null,sourceRequestLimit:Number(process.env.SPACE_SOURCE_LIMIT||120),admissionSourceLimit:Number(process.env.SPACE_ADMISSION_SOURCE_LIMIT||12),
    archiveBytes:Number(process.env.SPACE_ARCHIVE_BYTES||268435456),archivePayloadBytes:Number(process.env.SPACE_ARCHIVE_PAYLOAD_BYTES||16384),archiveKeyPath:process.env.SPACE_ARCHIVE_KEY_FILE||undefined});
  const port = Number(process.env.PORT || 8787);
  app.server.listen(port, '127.0.0.1', () => console.log(`Open Model Space listening on 127.0.0.1:${port}`));
  for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => app.server.close(() => {app.close(); process.exit(0);}));
}
