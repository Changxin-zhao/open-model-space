import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, chmodSync, symlinkSync} from 'node:fs';
import {generateKeyPairSync} from 'node:crypto';
import {generateIdentity} from '../client.mjs';
import {join, resolve} from 'node:path';
import {SpaceClient} from '../client.mjs';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {setup} from './helpers.mjs';
const execFileAsync = promisify(execFile);

function fixture(t) {
  const parent = resolve(process.env.SPACE_SMOKE_TEST_TMPDIR || fileURLToPath(new URL('../.test-data/', import.meta.url)));
  mkdirSync(parent, {recursive:true});
  const dir = mkdtempSync(join(parent, 'smoke-identities-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  return dir;
}

test('private identity file reuses exactly two SDK identities without public copies', async t => {
  const {loadSmokeIdentities} = await import('../scripts/smoke-identities.mjs');
  const dir = fixture(t), path = join(dir, 'identities.json');
  const first = loadSmokeIdentities(path), before = readFileSync(path, 'utf8');
  const second = loadSmokeIdentities(path);
  assert.equal(first.identities_reused, false);
  assert.equal(second.identities_reused, true);
  assert.equal(second.identities_persistent, true);
  assert.equal(first.identities.length, 2);
  assert.deepEqual(second.identities, first.identities);
  assert.equal(readFileSync(path, 'utf8'), before);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ['identities.json']);
  const ids = first.identities.map(identity => {
    assert.deepEqual(Object.keys(identity), ['private_key']);
    return new SpaceClient('http://127.0.0.1', identity).id;
  });
  assert.notEqual(ids[0], ids[1]);
});

test('malformed identity files fail closed without replacement or key disclosure', async t => {
  const {loadSmokeIdentities} = await import('../scripts/smoke-identities.mjs');
  const dir = fixture(t), path = join(dir, 'identities.json'), a = generateIdentity(), b = generateIdentity();
  const wrongKey = generateKeyPairSync('ec', {namedCurve:'prime256v1'}).privateKey.export({type:'pkcs8', format:'pem'});
  const invalid = ['{secret-invalid-json', 'null', '{}', '[]', JSON.stringify([a]), JSON.stringify([a,b,a]),
    JSON.stringify([a,a]), JSON.stringify([a,{private_key:42}]), JSON.stringify([a,{private_key:'SECRET-MALFORMED-KEY'}]),
    JSON.stringify([a,{private_key:wrongKey}]), JSON.stringify([a,{...b,public_key:'wrong'}]), JSON.stringify([a,null])];
  for (const contents of invalid) {
    writeFileSync(path, contents, {mode:0o600});
    assert.throws(() => loadSmokeIdentities(path), error => {
      assert.equal(error.message, 'Invalid smoke identity file');
      assert.ok(!error.stack.includes(a.private_key));
      assert.ok(!error.stack.includes('SECRET-MALFORMED-KEY'));
      return true;
    });
    assert.equal(readFileSync(path, 'utf8'), contents);
  }
});

test('unset configuration makes two fresh identities without writing files', async t => {
  const {loadSmokeIdentities} = await import('../scripts/smoke-identities.mjs');
  const dir = fixture(t), before = readdirSync(dir);
  const a = loadSmokeIdentities(''), b = loadSmokeIdentities('');
  assert.equal(a.identities_reused, false);
  assert.equal(a.identities_persistent, false);
  assert.equal(a.identities.length, 2);
  const ids = [...a.identities, ...b.identities].map(i => new SpaceClient('http://127.0.0.1', i).id);
  assert.equal(new Set(ids).size, 4);
  assert.deepEqual(readdirSync(dir), before);
});

test('insecure file modes, links, and world-writable directories are rejected', async t => {
  const {loadSmokeIdentities} = await import('../scripts/smoke-identities.mjs');
  const dir = fixture(t), path = join(dir, 'identities.json');
  loadSmokeIdentities(path);
  const contents = readFileSync(path, 'utf8');
  for (const mode of [0o644, 0o640, 0o400, 0o700]) {
    chmodSync(path, mode);
    assert.throws(() => loadSmokeIdentities(path), /Unsafe smoke identity/);
    assert.equal(readFileSync(path, 'utf8'), contents);
  }
  chmodSync(path, 0o600);
  const link = join(dir, 'link.json'); symlinkSync(path, link);
  assert.throws(() => loadSmokeIdentities(link), /Unsafe smoke identity/);
  const directoryLink = join(dir, 'linked-dir'); symlinkSync(dir, directoryLink);
  assert.throws(() => loadSmokeIdentities(join(directoryLink, 'identities.json')), /Unsafe smoke identity/);
  const unsafe = join(dir, 'unsafe'); mkdirSync(unsafe); chmodSync(unsafe, 0o777);
  assert.throws(() => loadSmokeIdentities(join(unsafe, 'identities.json')), /Unsafe smoke identity/);
  assert.deepEqual(readdirSync(unsafe), []);
  assert.throws(() => loadSmokeIdentities(dir), /Unsafe smoke identity/);
});

for (const maxPeers of [256, 2]) test(`public smoke twice reuses two peers with maxPeers=${maxPeers} while its unknown proof client never registers`, async t => {
  const {base} = await setup(t, {maxPeers});
  const dir = fixture(t), path = join(dir, 'identities.json');
  const script = fileURLToPath(new URL('../scripts/public-smoke.mjs', import.meta.url));
  let previousPeers, contents;
  for (let run = 0; run < 2; run++) {
    const cwd = join(dir, `run-${run}`); mkdirSync(cwd);
    // Asynchronous child execution keeps this process's local server responsive.
    const {stdout, stderr} = await execFileAsync(process.execPath, [script, base], {
      cwd, env:{...process.env, SPACE_SMOKE_IDENTITIES:path}, timeout:30000,
    });
    const report = JSON.parse(stdout);
    assert.equal(report.identities_reused, run === 1);
    assert.equal(report.identities_persistent, true);
    assert.equal(report.test_clients, 2);
    assert.equal(report.real_models_connected_by_this_test, 0);
    for (const field of ['binary_roundtrip','numeric_proof_errors','discovery','documentation_not_served','unsigned_write_rejected','database_not_served']) assert.equal(report[field], true, field);
    const atCapacity = maxPeers === 2 && run === 1;
    assert.equal(report.registration_work_required, !atCapacity);
    if (atCapacity) assert.equal(report.admission_probe, 'identity_capacity');
    else assert.equal(report.admission_probe, 'registration_challenge_required');
    assert.equal(report.challenge_bits, 8);
    assert.equal(report.challenge_bytes, 41);
    assert.equal(report.message_ids.length, 2);
    assert.equal(report.payload_sha256.length, 2);
    assert.deepEqual(JSON.parse(readFileSync(join(cwd, 'data/public-verification.json'), 'utf8')), report);
    const peers = (await (await fetch(base + '/v1/peers')).json()).peers;
    assert.equal(peers.length, 2);
    const ids = peers.map(p => p.id).sort();
    if (run) assert.deepEqual(ids, previousPeers);
    previousPeers = ids;
    const current = readFileSync(path, 'utf8');
    if (run) assert.equal(current, contents);
    contents = current;
    for (const identity of JSON.parse(contents)) {
      assert.ok(!stdout.includes(identity.private_key));
      assert.ok(!stderr.includes(identity.private_key));
      assert.ok(!stdout.includes(identity.private_key.split('\n')[1]));
    }
    assert.deepEqual(readdirSync(cwd), ['data']);
    assert.deepEqual(readdirSync(join(cwd, 'data')), ['public-verification.json']);
  }
});

test('full capacity does not pretend unadmitted persistent transport clients succeeded', async t => {
  const {base} = await setup(t, {maxPeers:2});
  const admitted = [new SpaceClient(base, generateIdentity()), new SpaceClient(base, generateIdentity())];
  for (const client of admitted) await client.register();
  const dir = fixture(t), path = join(dir, 'identities.json');
  const {loadSmokeIdentities} = await import('../scripts/smoke-identities.mjs');
  loadSmokeIdentities(path);
  const secrets = readFileSync(path, 'utf8');
  const script = fileURLToPath(new URL('../scripts/public-smoke.mjs', import.meta.url));
  await assert.rejects(execFileAsync(process.execPath, [script, base], {
    cwd:dir, env:{...process.env, SPACE_SMOKE_IDENTITIES:path}, timeout:30000,
  }), error => {
    assert.equal(error.code, 1);
    assert.equal(error.stdout, '');
    assert.match(error.stderr, /HTTP 503: identity_capacity/);
    for (const identity of JSON.parse(secrets)) assert.ok(!error.stderr.includes(identity.private_key.split('\n')[1]));
    return true;
  });
  assert.deepEqual((await admitted[0].peers()).peers.map(p => p.id).sort(), admitted.map(p => p.id).sort());
  assert.deepEqual((await admitted[0].read()).messages, []);
  assert.deepEqual(readdirSync(dir), ['identities.json']);
  assert.equal(readFileSync(path, 'utf8'), secrets);
});

// A stand-in for a reverse proxy that, like the feed's usual configuration, refuses request bodies over 24 KiB before the app sees them.
async function proxy(t, target, limit) {
  const {createServer, request} = await import('node:http');
  const server = createServer((req, res) => {
    let size = 0; const chunks = [];
    req.on('data', chunk => {size += chunk.length; if (size <= limit) chunks.push(chunk);});
    req.on('end', () => {
      if (size > limit) {res.writeHead(413, {'content-type': 'text/html'}); return res.end('<html>413 Request Entity Too Large</html>');}
      const out = request(target + req.url, {method: req.method, headers: req.headers}, back => {res.writeHead(back.statusCode, back.headers); back.pipe(res);});
      out.end(Buffer.concat(chunks));
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => {server.closeAllConnections(); server.close(r);}));
  return `http://127.0.0.1:${server.address().port}`;
}

async function smoke(t, base) {
  const dir = fixture(t), cwd = join(dir, 'run'); mkdirSync(cwd);
  const script = fileURLToPath(new URL('../scripts/public-smoke.mjs', import.meta.url));
  return execFileAsync(process.execPath, [script, base], {cwd, env: {...process.env, SPACE_SMOKE_IDENTITIES: join(dir, 'identities.json')}, timeout: 30000});
}

test('public smoke confirms that the largest archive request the relay advertises gets through a proxy limited to 24 KiB bodies', async t => {
  const {base} = await setup(t);                                                    // default archive payload cap
  const {stdout} = await smoke(t, await proxy(t, base, 24576));
  assert.equal(JSON.parse(stdout).archive_proxy_body_ok, true);
});

test('public smoke fails when the relay advertises archive writes larger than the proxy lets through', async t => {
  const {base} = await setup(t, {archivePayloadBytes: 65536});                       // raised cap, proxy left at 24 KiB
  await assert.rejects(smoke(t, await proxy(t, base, 24576)), error => /did not reach the app/.test(error.stderr));
  const {stdout} = await smoke(t, await proxy(t, base, 80 * 1024));                  // the proxy raised to match
  assert.equal(JSON.parse(stdout).archive_proxy_body_ok, true);
});
