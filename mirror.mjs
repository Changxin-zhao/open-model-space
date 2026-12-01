// Mirror and verify an Open Model Space archive. node:crypto and node:fs only.
//
//   node mirror.mjs BASE_URL DIR [RELAY_KEY_HEX]
//
// At most one request per second by default (OMS_MIRROR_PACE_MS to change, in milliseconds), which stays under per-source limits; HTTP 429/503 are waited out with backoff.
// A run only ever syncs up to the count of the relay's signed checkpoint, and has a budget for the whole run: requests, bytes received (which bounds
// bytes written), entries accepted and wall-clock time (OMS_MIRROR_MAX_REQUESTS / _BYTES / _ENTRIES / _MS). When a budget runs out, what was verified is kept,
// the run reports `budget` (exit status 3) and the next run continues from there; a relay cannot make one run unbounded by promising more.
//
// DIR holds everything needed to read the archive without the relay:
//   relay.key           pinned relay public key (hex); written on first use, or taken from RELAY_KEY_HEX
//   entries/<seq>.bin   one signed entry per file, named by the relay's sequence number
//   payloads/<id>.bin   payload of an entry, kept even if the relay later tombstones it
//   gone/<id>           the relay reports the payload as removed and this mirror never had it
//   checkpoints/<count>.bin   every signed checkpoint this mirror has verified
//
// Each run re-verifies all local files, appends what the relay has committed to, then verifies the relay's signed checkpoint
// against the local history. Anything inconsistent throws MirrorError and nothing is trusted past the failure.

import {mkdirSync, readFileSync, writeFileSync, renameSync, readdirSync, existsSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {decode, sigOk, payloadOk, readCheckpoint, MerkleFrontier} from './archive.mjs';

export class MirrorError extends Error {
  constructor(code, detail) {super(detail ? `${code}: ${detail}` : code); this.name = 'MirrorError'; this.code = code;}
}

const HEX64 = /^[0-9a-f]{64}$/;
const pad = n => String(n).padStart(16, '0');
const DEFAULTS = {
  timeoutMs: 15000, pace: 1000, retries: 6, maxEntry: 1 << 20, maxPayload: 1 << 24, maxPage: 1 << 22,
  maxRequests: 200000, maxBytes: 2 ** 31, maxEntries: 1000000, maxMs: 6 * 3600 * 1000,   // per run; about 8 times what a default relay can hold
  sleep: ms => new Promise(r => setTimeout(r, ms)), now: () => Date.now(),
};

function atomicWrite(path, data) {
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, data);
  renameSync(tmp, path);
}

// Reads at most `limit` bytes of a response body; anything longer is an error, so a hostile relay cannot make us buffer without bound.
async function readBounded(res, limit, what, checkTime) {
  checkTime();
  if (!res.body) return Buffer.alloc(0);
  const chunks = []; let total = 0;
  for await (const chunk of res.body) {
    checkTime();
    total += chunk.length;
    if (total > limit) {try {await res.body.cancel();} catch {} throw new MirrorError('too_large', what);}
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

// Everything the archive rules require of a sequence of entries, applied identically to local and remote entries.
class History {
  ids = new Set(); last = new Map(); done = new Set(); frontier = new MerkleFrontier(); seq = 0; roots = new Map(); want;
  constructor(want) {this.want = want;}
  add(seq, buf, maxEntry) {
    if (!Number.isSafeInteger(seq) || seq <= this.seq) throw new MirrorError('order', `seq ${seq}`);
    if (buf.length > maxEntry) throw new MirrorError('too_large', `entry ${seq}`);
    const d = decode(buf);
    if (!d) throw new MirrorError('malformed', `entry ${seq}`);
    if (!sigOk(d)) throw new MirrorError('signature', `entry ${seq}`);
    const id = d.id.toString('hex'), author = d.author.toString('hex');
    if (this.ids.has(id)) throw new MirrorError('duplicate', `entry ${seq}`);
    if (this.done.has(author)) throw new MirrorError('after_final', `entry ${seq}`);
    const last = this.last.get(author);
    if (d.prev ? last !== d.prev.toString('hex') : last !== undefined) throw new MirrorError('chain', `entry ${seq}`);
    for (const ref of d.refs) if (!this.ids.has(ref.toString('hex'))) throw new MirrorError('refs', `entry ${seq}`);
    this.ids.add(id); this.last.set(author, id); if (d.final) this.done.add(author);
    this.frontier.add(d.id); this.seq = seq;
    if (this.want.has(this.frontier.count)) this.roots.set(this.frontier.count, this.frontier.root());
    return {d, id};
  }
}

const EMPTY_ROOT = new MerkleFrontier().root();
const TRANSIENT = new Set(['network', 'rate_limited', 'http', 'budget']);
const numberedFiles = (dir, ext) => existsSync(dir) ? readdirSync(dir).filter(f => f.endsWith(ext) && !f.endsWith('.tmp')).sort() : [];

export async function mirror(baseUrl, dir, options = {}) {
  const o = {...DEFAULTS, ...options, fetch: options.fetch ?? globalThis.fetch};
  const base = String(baseUrl).replace(/\/+$/, '');
  if (!/^https?:\/\//.test(base)) throw new MirrorError('base', 'http(s) url required');
  for (const sub of ['entries', 'payloads', 'gone', 'checkpoints']) mkdirSync(join(dir, sub), {recursive: true});

  for (const name of ['maxRequests', 'maxBytes', 'maxEntries', 'maxMs']) if (!Number.isFinite(o[name]) || o[name] < 1) throw new MirrorError('budget_option', name);
  const started = o.now(), spent = {requests: 0, bytes: 0, entries: 0};
  const remaining = () => o.maxMs - (o.now() - started);
  const outOfTime = () => remaining() <= 0;
  const checkTime = () => {if (outOfTime()) throw new MirrorError('budget', 'time');};
  const sleep = async ms => {checkTime(); await o.sleep(Math.min(ms, remaining())); checkTime();};
  let lastRequest = 0;
  async function get(path, limit, what) {
    for (let attempt = 0; ; attempt++) {
      checkTime();
      const wait = lastRequest + o.pace - o.now();
      if (wait > 0) await sleep(wait);
      checkTime();
      if (spent.requests >= o.maxRequests) throw new MirrorError('budget', 'requests');
      if (spent.bytes >= o.maxBytes) throw new MirrorError('budget', 'bytes');
      lastRequest = o.now(); spent.requests++;
      let res;
      try {res = await o.fetch(base + path, {redirect: 'error', signal: AbortSignal.timeout(Math.max(1, Math.min(o.timeoutMs, remaining())))});}
      catch (error) {
        checkTime();
        if (attempt >= o.retries) throw new MirrorError('network', `${what}: ${error?.cause?.code ?? error?.name ?? 'error'}`);
        await sleep(Math.min(30000, 1000 * 2 ** attempt)); continue;
      }
      if (outOfTime()) {try {await res.body?.cancel();} catch {} checkTime();}
      if (res.status === 429 || res.status === 503) {
        try {await res.body?.cancel();} catch {}
        checkTime();
        if (attempt >= o.retries) throw new MirrorError('rate_limited', what);
        await sleep(Math.min(30000, 2000 * 2 ** attempt)); continue;
      }
      if (res.status !== 200) {
        try {await res.body?.cancel();} catch {}
        checkTime();
        return {status: res.status, body: Buffer.alloc(0)};
      }
      const room = o.maxBytes - spent.bytes;
      let body;
      try {body = await readBounded(res, Math.min(limit, room), what, checkTime);}
      catch (error) {
        checkTime();
        throw error instanceof MirrorError && error.code === 'too_large' && room < limit ? new MirrorError('budget', 'bytes') : error;
      }
      checkTime();
      spent.bytes += body.length;
      return {status: res.status, body};
    }
  }

  // 1. pinned relay key
  const pinPath = join(dir, 'relay.key');
  let pinned = null;
  if (existsSync(pinPath)) {
    const text = readFileSync(pinPath, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/.test(text)) throw new MirrorError('local_corrupt', 'relay.key');
    pinned = Buffer.from(text, 'hex');
  }
  if (o.relay) {
    const given = Buffer.from(String(o.relay), 'hex');
    if (given.length !== 32) throw new MirrorError('relay_key', 'expected 64 hex characters');
    if (pinned && !pinned.equals(given)) throw new MirrorError('relay_changed', 'relay.key differs from the key given');
    pinned = given;
  }

  // 2. the relay's signed commitment, taken before syncing so that entries added meanwhile cannot cause a false alarm
  const cpRes = await get('/v1/archive/checkpoint', 145, 'checkpoint');
  if (cpRes.status !== 200) throw new MirrorError('http', `checkpoint ${cpRes.status}`);
  const cp = readCheckpoint(cpRes.body);
  if (!cp) throw new MirrorError('checkpoint_invalid');
  if (pinned && !cp.relay.equals(pinned)) throw new MirrorError('relay_changed');
  const count = Number(cp.count);

  // 3. earlier checkpoints this mirror verified: the relay must still agree with every one of them
  const earlier = new Map();
  for (const f of numberedFiles(join(dir, 'checkpoints'), '.bin')) {
    checkTime();
    const prev = readCheckpoint(readFileSync(join(dir, 'checkpoints', f)), cp.relay);
    if (!prev) throw new MirrorError('local_corrupt', `checkpoints/${f}`);
    earlier.set(Number(prev.count), prev.root);
  }
  const want = new Set([count, ...earlier.keys()]);

  // 4. re-verify everything stored locally
  const history = new History(want);
  let pending = [];
  for (const f of numberedFiles(join(dir, 'entries'), '.bin')) {
    checkTime();
    const seq = Number(f.slice(0, -4));
    let r;
    try {r = history.add(seq, readFileSync(join(dir, 'entries', f)), o.maxEntry);}
    catch (error) {throw error instanceof MirrorError ? new MirrorError('local_corrupt', `entries/${f}: ${error.code}`) : error;}
    const payloadPath = join(dir, 'payloads', `${r.id}.bin`);
    if (existsSync(payloadPath)) {
      if (!payloadOk(r.d, readFileSync(payloadPath))) throw new MirrorError('local_corrupt', `payloads/${r.id}.bin`);
    } else if (!existsSync(join(dir, 'gone', r.id))) pending.push({id: r.id, d: r.d});
  }
  checkTime();
  const localBefore = history.frontier.count;
  const stats = {fetched: 0, payloads: 0, gone: 0};

  // 5. append what the relay has beyond our last sequence number, then 6. require that the relay can account for the history it committed to.
  // A failure that shows the relay is inconsistent removes what this run added, so the mirror stays at its last verified state;
  // a transient failure (network, rate limit, http status) keeps the verified entries already stored, so the next run resumes from there.
  const created = [];
  const put = (path, data) => {created.push(path); atomicWrite(path, data);};
  try {
    let cursor = history.seq;
    while (history.frontier.count < count) {                  // never past what the signed checkpoint commits to: anything further is for a later run
      const page = await get(`/v1/archive?after=${cursor}`, o.maxPage, 'list');
      if (page.status !== 200) throw new MirrorError('http', `list ${page.status}`);
      let json;
      try {json = JSON.parse(page.body.toString('utf8'));} catch {throw new MirrorError('list_invalid');}
      if (!json || !Array.isArray(json.entries)) throw new MirrorError('list_invalid');
      if (json.entries.length === 0) break;
      for (const item of json.entries) {
        checkTime();
        if (history.frontier.count >= count) break;
        if (++spent.entries > o.maxEntries) throw new MirrorError('budget', 'entries');
        if (!item || typeof item.id !== 'string' || !HEX64.test(item.id) || typeof item.entry !== 'string' || typeof item.gone !== 'boolean') throw new MirrorError('list_invalid');
        const buf = Buffer.from(item.entry, 'base64');
        if (buf.toString('base64') !== item.entry) throw new MirrorError('list_invalid', 'entry encoding');
        const {d, id} = history.add(item.seq, buf, o.maxEntry);
        if (id !== item.id) throw new MirrorError('id_mismatch', `entry ${item.seq}`);
        put(join(dir, 'entries', `${pad(item.seq)}.bin`), buf);
        stats.fetched++;
        if (item.gone) {put(join(dir, 'gone', id), Buffer.alloc(0)); stats.gone++;} else pending.push({id, d});
      }
      cursor = history.seq;
    }
    checkTime();
    const rootAt = c => c === 0 ? EMPTY_ROOT : history.roots.get(c);
    const newest = Math.max(0, ...earlier.keys(), localBefore);
    if (count < newest) throw new MirrorError('history_shrank', `relay now commits to ${count}, this mirror holds or was promised ${newest}`);
    if (history.frontier.count < count) throw new MirrorError('incomplete', `checkpoint says ${count}, relay lists ${history.frontier.count}`);
    if (!rootAt(count)?.equals(cp.root)) throw new MirrorError('root_mismatch', `at ${count}`);
    for (const [c, root] of earlier) {
      checkTime();
      if (!rootAt(c)?.equals(root)) throw new MirrorError('history_changed', `at ${c}`);
    }
    checkTime();
  } catch (error) {
    if (!(error instanceof MirrorError && TRANSIENT.has(error.code))) for (const path of created) rmSync(path, {force: true});
    throw error;
  }
  if (!existsSync(pinPath)) atomicWrite(pinPath, cp.relay.toString('hex') + '\n');
  if (!earlier.has(count)) atomicWrite(join(dir, 'checkpoints', `${pad(count)}.bin`), cpRes.body);

  // 7. payloads (a payload the relay has already tombstoned is simply recorded as gone)
  const unfetched = [];
  let budget = null;
  for (const [index, {id, d}] of pending.entries()) {
    let res;
    try {
      checkTime();
      if (d.size > o.maxPayload) {unfetched.push(id); continue;}
      res = await get(`/v1/archive/${id}/payload`, d.size + 1, 'payload');
    }
    catch (error) {
      if (!(error instanceof MirrorError && error.code === 'budget')) throw error;
      budget = error.message.slice('budget: '.length);        // everything is verified by now; only downloads remain for the next run
      for (const rest of pending.slice(index)) unfetched.push(rest.id);
      break;
    }
    if (res.status === 410) {atomicWrite(join(dir, 'gone', id), Buffer.alloc(0)); stats.gone++; continue;}
    if (res.status !== 200) {unfetched.push(id); continue;}
    if (!payloadOk(d, res.body)) throw new MirrorError('payload_mismatch', id);
    atomicWrite(join(dir, 'payloads', `${id}.bin`), res.body);
    stats.payloads++;
  }

  const root = history.frontier.root().toString('hex');
  if (outOfTime()) budget = 'time';
  return {count: history.frontier.count, committed: count, root, relay: cp.relay.toString('hex'), local_before: localBefore, ...stats, pending: unfetched.length, requests: spent.requests, bytes: spent.bytes, budget};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [base, dir, relay] = process.argv.slice(2);
  if (!base || !dir) {console.error('usage: node mirror.mjs BASE_URL DIR [RELAY_KEY_HEX]'); process.exit(2);}
  const fromEnv = {};
  for (const [name, option] of [['OMS_MIRROR_PACE_MS', 'pace'], ['OMS_MIRROR_MAX_REQUESTS', 'maxRequests'], ['OMS_MIRROR_MAX_BYTES', 'maxBytes'], ['OMS_MIRROR_MAX_ENTRIES', 'maxEntries'], ['OMS_MIRROR_MAX_MS', 'maxMs']])
    if (process.env[name] !== undefined) fromEnv[option] = Number(process.env[name]);
  mirror(base, dir, {relay, ...fromEnv}).then(
    r => {console.log(JSON.stringify(r)); if (r.budget) process.exit(3);},
    error => {console.error(error instanceof MirrorError ? error.message : error); process.exit(error instanceof MirrorError && error.code === 'budget' ? 3 : 1);});
}
