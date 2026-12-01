// Operator tool for the relay key that signs archive checkpoints.
//   node scripts/archive-key.mjs create KEY_FILE                           make a new key file (mode 0600, refuses to overwrite), print its public key
//   node scripts/archive-key.mjs show KEY_FILE [DB_FILE]                   print the public key; with a database, say whether the database was signed under this key
//   node scripts/archive-key.mjs rebind DB_FILE KEY_FILE --new-relay-identity   make the database accept this key from now on
// `rebind` gives the relay a new identity: every mirror that pinned the old key will refuse it. Use it only when the old key is gone for good.
import {randomBytes} from 'node:crypto';
import {mkdirSync, readFileSync, statSync, writeFileSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {keyFromSeed, rawPublic} from '../archive.mjs';

const fail = (message, code = 1) => {console.error(message); process.exit(code);};

function readKey(path) {
  let seed;
  try {seed = readFileSync(path);} catch (error) {fail(`cannot read ${path}: ${error.code ?? error.message}`);}
  if (seed.length !== 32) fail(`${path} is not a 32-byte key file`);
  return {relay: rawPublic(keyFromSeed(seed)), private: (statSync(path).mode & 0o077) === 0};
}

function boundKey(dbFile) {
  let db;
  try {db = new DatabaseSync(dbFile, {readOnly: true});} catch (error) {fail(`cannot open ${dbFile}: ${error.message}`);}
  try {const row = db.prepare('SELECT pub FROM archive_relay WHERE id=1').get(); return row ? Buffer.from(row.pub) : null;}
  catch {return null;}                                   // no such table: this database has never run the archive
  finally {db.close();}
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [command, a, b, c] = process.argv.slice(2);
  if (command === 'create' && a && !b) {
    const path = resolve(a);
    mkdirSync(dirname(path), {recursive: true, mode: 0o700});
    try {writeFileSync(path, randomBytes(32), {mode: 0o600, flag: 'wx'});} catch (error) {fail(error.code === 'EEXIST' ? `${path} already exists; not overwriting` : error.message);}
    console.log(JSON.stringify({relay: readKey(path).relay.toString('hex')}));
  } else if (command === 'show' && a && !c) {
    const key = readKey(resolve(a));
    const out = {relay: key.relay.toString('hex'), private: key.private};
    if (b) {const bound = boundKey(resolve(b)); out.database = bound ? bound.toString('hex') : null; out.bound = bound ? bound.equals(key.relay) : null;}
    console.log(JSON.stringify(out));
    if (out.bound === false) process.exit(1);
  } else if (command === 'rebind' && a && b && c === '--new-relay-identity') {
    const key = readKey(resolve(b)), previous = boundKey(resolve(a));
    const db = new DatabaseSync(resolve(a));
    try {
      db.exec('CREATE TABLE IF NOT EXISTS archive_relay(id INTEGER PRIMARY KEY CHECK(id=1), pub BLOB NOT NULL)');
      db.prepare('INSERT OR REPLACE INTO archive_relay(id,pub) VALUES(1,?)').run(key.relay);
    } finally {db.close();}
    console.log(JSON.stringify({relay: key.relay.toString('hex'), previous: previous ? previous.toString('hex') : null}));
  } else fail('usage: node scripts/archive-key.mjs create KEY_FILE | show KEY_FILE [DB_FILE] | rebind DB_FILE KEY_FILE --new-relay-identity', 2);
}
