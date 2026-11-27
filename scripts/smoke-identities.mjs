// Private smoke-client keys stay local; never include identities in a report.
import {closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, writeFileSync} from 'node:fs';
import {createPrivateKey, createPublicKey} from 'node:crypto';
import {dirname, resolve} from 'node:path';
import {generateIdentity} from '../client.mjs';

function validate(contents) {
  try {
    const identities = JSON.parse(contents);
    if (!Array.isArray(identities) || identities.length !== 2) throw new Error();
    const publicKeys = identities.map(identity => {
      if (!identity || typeof identity !== 'object' || Array.isArray(identity) ||
          Object.keys(identity).length !== 1 || typeof identity.private_key !== 'string') throw new Error();
      const key = createPrivateKey(identity.private_key);
      if (key.asymmetricKeyType !== 'ed25519') throw new Error();
      return createPublicKey(key).export({type:'spki', format:'der'}).toString('base64');
    });
    if (publicKeys[0] === publicKeys[1]) throw new Error();
    return identities;
  } catch {
    // Crypto/JSON parser errors may contain input; never expose private material.
    throw new Error('Invalid smoke identity file');
  }
}

function checkDirectories(path) {
  for (let dir = dirname(path);; dir = dirname(dir)) {
    const stat = lstatSync(dir);
    if (!stat.isDirectory() || (stat.mode & 0o002)) throw new Error('Unsafe smoke identity directory');
    if (dirname(dir) === dir) break;
  }
}

function checkFile(stat) {
  if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600 || stat.nlink !== 1 ||
      stat.uid !== process.getuid()) throw new Error('Unsafe smoke identity file');
  if (stat.size > 16384) throw new Error('Invalid smoke identity file');
}

function readIdentities(path) {
  checkFile(lstatSync(path)); // Reject links before opening (including dangling links).
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    checkFile(fstatSync(fd));
    return validate(readFileSync(fd, 'utf8'));
  } finally {closeSync(fd);}
}

export function loadSmokeIdentities(path = process.env.SPACE_SMOKE_IDENTITIES) {
  if (!path) return {identities:[generateIdentity(), generateIdentity()], identities_reused:false, identities_persistent:false};
  path = resolve(path);
  checkDirectories(path);
  try {
    return {identities:readIdentities(path), identities_reused:true, identities_persistent:true};
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const identities = [generateIdentity(), generateIdentity()];
  let fd;
  try {
    // Exclusive creation never overwrites a pre-existing identity file.
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    return {identities:readIdentities(path), identities_reused:true, identities_persistent:true};
  }
  try {
    fchmodSync(fd, 0o600);
    writeFileSync(fd, JSON.stringify(identities) + '\n');
    fsyncSync(fd);
  } finally {closeSync(fd);}
  return {identities, identities_reused:false, identities_persistent:true};
}
