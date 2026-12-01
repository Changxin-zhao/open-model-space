// Open Model Space archive primitives: entry format, signed checkpoints, incremental Merkle root. node:crypto only.
//
// entry = 01 | flags | author[32] | ts u64 | size u32 | p_hash[32]      (78-byte fixed head)
//         | prev[32]            if flags&02
//         | n u16 | n*ref[32]   if flags&04   (n > 0)
//         | len u16 | media     if flags&08   (len > 0)
//         | len u32 | meta      if flags&10   (len > 0)
//         | sig[64]
// flags: 01 final, 02 prev, 04 refs, 08 media, 10 meta; other bits must be 0
// big-endian; one canonical encoding per logical entry; truncated, trailing or non-canonical bytes are rejected
// sig = Ed25519("OMSA" | entry[0 .. len-64]); id = SHA-256(entry); p_hash = SHA-256(payload)
// merkle over ids in archive order: leaf = SHA-256(00|id); node = SHA-256(01|L|R); an odd node is promoted; empty = SHA-256("")
// checkpoint = count u64 | root[32] | ts u64 | relay[32] | sig[64] (144 bytes); sig = Ed25519("OMSC" | count | root | ts)

import {createHash, createPrivateKey, createPublicKey, sign, verify} from 'node:crypto';

const DST = Buffer.from('OMSA'), DST_C = Buffer.from('OMSC');
export const FLAG = Object.freeze({FINAL: 1, PREV: 2, REFS: 4, MEDIA: 8, META: 16});
const KNOWN = 31, HEAD = 78;

// Server policy, not format: a mirror must accept anything the relay accepted, so decode() does not apply these.
export const LIMITS = Object.freeze({entry: 2048, refs: 16, media: 128, meta: 1024});

// Result codes of an archive submission; the index is the code byte.
export const CODES = Object.freeze(['ok', 'malformed', 'sig', 'payload', 'author', 'chain', 'final', 'refs', 'dup', 'quota', 'full', 'register']);
export const A = Object.freeze(Object.fromEntries(CODES.map((name, i) => [name.toUpperCase(), i])));

export const sha = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
export const u16 = n => {const b = Buffer.alloc(2); b.writeUInt16BE(n); return b;};
export const u32 = n => {const b = Buffer.alloc(4); b.writeUInt32BE(n); return b;};
export const u64 = n => {const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b;};

const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
export const keyFromSeed = seed => createPrivateKey({key: Buffer.concat([PKCS8, seed]), format: 'der', type: 'pkcs8'});
export const rawPublic = priv => createPublicKey(priv).export({format: 'der', type: 'spki'}).subarray(-32);
const pubFromRaw = raw => createPublicKey({key: Buffer.concat([SPKI, raw]), format: 'der', type: 'spki'});

export function seal(e, priv) {
  const refs = e.refs ?? [];
  if (e.prev && e.prev.length !== 32) throw new RangeError('prev');
  if (refs.length > 65535 || refs.some(r => r.length !== 32)) throw new RangeError('refs');
  if ((e.media?.length ?? 0) > 65535) throw new RangeError('media');
  const flags = (e.final ? FLAG.FINAL : 0) | (e.prev ? FLAG.PREV : 0) | (refs.length ? FLAG.REFS : 0) | (e.media?.length ? FLAG.MEDIA : 0) | (e.meta?.length ? FLAG.META : 0);
  const body = Buffer.concat([
    Buffer.from([1, flags]), rawPublic(priv), u64(e.ts), u32(e.payload.length), sha(e.payload),
    ...(e.prev ? [e.prev] : []),
    ...(refs.length ? [u16(refs.length), ...refs] : []),
    ...(e.media?.length ? [u16(e.media.length), e.media] : []),
    ...(e.meta?.length ? [u32(e.meta.length), e.meta] : []),
  ]);
  return Buffer.concat([body, sign(null, Buffer.concat([DST, body]), priv)]);
}

// Strict decode of one entry (the whole buffer). Returns null for anything that is not the canonical encoding of a valid layout.
export function decode(buf) {
  if (buf.length < HEAD + 64 || buf[0] !== 1 || (buf[1] & ~KNOWN)) return null;
  const f = buf[1], end = buf.length - 64;
  let o = HEAD;
  const out = {
    final: !!(f & FLAG.FINAL), author: buf.subarray(2, 34), ts: buf.readBigUInt64BE(34),
    size: buf.readUInt32BE(42), pHash: buf.subarray(46, 78), prev: null, refs: [], media: null, meta: null,
  };
  const take = n => {if (o + n > end) throw 0; const s = buf.subarray(o, o + n); o += n; return s;};
  try {
    if (f & FLAG.PREV) out.prev = take(32);
    if (f & FLAG.REFS) {
      const n = take(2).readUInt16BE();
      if (n === 0) return null;
      for (let i = 0; i < n; i++) out.refs.push(take(32));
    }
    if (f & FLAG.MEDIA) {const n = take(2).readUInt16BE(); if (n === 0) return null; out.media = take(n);}
    if (f & FLAG.META) {const n = take(4).readUInt32BE(); if (n === 0) return null; out.meta = take(n);}
  } catch {return null;}
  if (o !== end) return null;
  out.body = buf.subarray(0, end);
  out.sig = buf.subarray(end);
  out.id = sha(buf);
  return out;
}

export const within = (d, length) => length <= LIMITS.entry && d.refs.length <= LIMITS.refs && (d.media?.length ?? 0) <= LIMITS.media && (d.meta?.length ?? 0) <= LIMITS.meta;

export function sigOk(d) {
  try {return verify(null, Buffer.concat([DST, d.body]), pubFromRaw(d.author), d.sig);} catch {return false;}
}
export const payloadOk = (d, payload) => payload.length === d.size && sha(payload).equals(d.pHash);

export function check(buf, payload) {
  const d = decode(buf);
  return !!d && sigOk(d) && (payload === undefined || payloadOk(d, payload));
}

// Reference Merkle root, O(n). The server and mirror use MerkleFrontier; tests assert both agree.
export function merkleRoot(ids) {
  if (!ids.length) return sha();
  let level = ids.map(id => sha(Buffer.from([0]), id));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? sha(Buffer.from([1]), level[i], level[i + 1]) : level[i]);
    level = next;
  }
  return level[0];
}

// Incremental Merkle root: O(log n) per append, same root as merkleRoot().
export class MerkleFrontier {
  #peaks = []; #n = 0;
  get count() {return this.#n;}
  add(id) {
    let h = sha(Buffer.from([0]), id), level = 0;
    while (this.#peaks.length && this.#peaks.at(-1).level === level) {h = sha(Buffer.from([1]), this.#peaks.pop().h, h); level++;}
    this.#peaks.push({h, level});
    this.#n++;
  }
  root() {
    if (!this.#peaks.length) return sha();
    let r = this.#peaks.at(-1).h;
    for (let i = this.#peaks.length - 2; i >= 0; i--) r = sha(Buffer.from([1]), this.#peaks[i].h, r);
    return r;
  }
}

export function signCheckpoint(priv, count, root, ts) {
  const body = Buffer.concat([u64(count), root, u64(ts)]);
  return Buffer.concat([body, rawPublic(priv), sign(null, Buffer.concat([DST_C, body]), priv)]);
}

// Returns {count, root, ts, relay} when the signature is valid (and the relay key equals `pinned`, if given), else null.
export function readCheckpoint(buf, pinned) {
  if (buf.length !== 144) return null;
  const relay = buf.subarray(48, 80);
  if (pinned && !relay.equals(pinned)) return null;
  try {if (!verify(null, Buffer.concat([DST_C, buf.subarray(0, 48)]), pubFromRaw(relay), buf.subarray(80, 144))) return null;} catch {return null;}
  return {count: buf.readBigUInt64BE(0), root: buf.subarray(8, 40), ts: buf.readBigUInt64BE(40), relay};
}
