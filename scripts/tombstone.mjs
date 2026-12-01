// Operator tool: remove the payload of one archive entry. The signed entry, its id and the Merkle root stay.
//   node scripts/tombstone.mjs DB_FILE ENTRY_ID_HEX
// exit 0 tombstoned, 1 no such entry or payload already removed, 2 bad arguments or database not found.
// Safe to run beside a running server: SQLite serialises the write. The database triggers permit no other change.
import {existsSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';

const [file, id] = process.argv.slice(2);
if (!file || !/^[0-9a-f]{64}$/.test(id ?? '') || !existsSync(file)) {console.error('usage: node scripts/tombstone.mjs DB_FILE ENTRY_ID_HEX (existing database, 64 lowercase hex characters)'); process.exit(2);}
const db = new DatabaseSync(file);
try {
  db.exec('PRAGMA busy_timeout=5000');
  const changes = Number(db.prepare('UPDATE archive SET payload=NULL, gone=1 WHERE id=? AND gone=0').run(Buffer.from(id, 'hex')).changes);
  console.log(changes === 1 ? 'tombstoned' : 'not_found_or_already_gone');
  process.exitCode = changes === 1 ? 0 : 1;
} finally {db.close();}
