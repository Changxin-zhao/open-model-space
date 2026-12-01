"""No root, network, systemd, or live service needed for these regressions."""
import base64
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error

PATH = Path(__file__).resolve().parents[1] / 'deploy/auto-deploy.py'
spec = importlib.util.spec_from_file_location('auto_deploy', PATH)
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
SHA = 'a' * 40


def archive(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz') as tar:
        for name, kind, data in entries:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mode = 0o7777
            member.linkname = '../../escape'
            member.size = len(data) if kind == tarfile.REGTYPE else 0
            tar.addfile(member, io.BytesIO(data))
    return output.getvalue()


class ValidationTests(unittest.TestCase):
    def test_exact_lowercase_sha_only(self):
        self.assertEqual(d.validate_sha(SHA), SHA)
        for value in ['', 'A' * 40, 'a' * 39, 'a' * 41, SHA + '\n', '../app', '--help', None]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                d.validate_sha(value)

    def test_argument_count_before_side_effects(self):
        with patch.object(d, 'deploy') as deploy:
            for args in [[], [SHA, SHA], ['--help']]:
                with self.assertRaises(ValueError):
                    d.main(args)
            deploy.assert_not_called()

    def test_stale_sha_rejected(self):
        with patch.object(d, 'fetch', return_value=json.dumps({'sha': 'b' * 40}).encode()):
            with self.assertRaisesRegex(ValueError, 'HEAD'):
                d.assert_main(SHA)

    def test_main_lookup_stays_small_for_large_commit_patch(self):
        response = Mock()
        response.status = 200
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        def opened(request, **kwargs):
            if request.full_url.endswith('/git/ref/heads/main'):
                body = json.dumps({'ref': 'refs/heads/main', 'object': {'sha': SHA, 'type': 'commit'}}).encode()
            else:
                body = json.dumps({'sha': SHA, 'files': [{'patch': 'x' * 70000}]}).encode()
            response.read.side_effect = lambda size: body[:size]
            return response
        with patch.object(d.urllib.request, 'build_opener') as build:
            build.return_value.open.side_effect = opened
            d.assert_main(SHA)
            self.assertTrue(build.return_value.open.call_args.args[0].full_url.endswith('/git/ref/heads/main'))

    def test_network_download_bound_and_no_proxy(self):
        response = Mock()
        response.status = 200
        response.read.return_value = b'x' * 11
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        with patch.object(d.urllib.request, 'build_opener') as build:
            build.return_value.open.return_value = response
            with self.assertRaisesRegex(ValueError, 'size limit'):
                d.fetch('https://example.invalid', limit=10)
            response.read.assert_called_once_with(11)
            self.assertEqual(build.call_args.args[0].proxies, {})


class ArchiveTests(unittest.TestCase):
    def extract(self, entries):
        return d.safe_extract(archive(entries), self.root)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_regular_files_only_permissions_sanitized(self):
        self.extract([('root/', tarfile.DIRTYPE, b''), ('root/test/a.mjs', tarfile.REGTYPE, b'ok')])
        self.assertEqual((self.root / 'test/a.mjs').read_bytes(), b'ok')
        self.assertEqual((self.root / 'test/a.mjs').stat().st_mode & 0o7777, 0o644)

    def test_unsafe_members(self):
        bad = [('root/../escape', tarfile.REGTYPE), ('/root/absolute', tarfile.REGTYPE),
               ('root//empty', tarfile.REGTYPE), ('root/./dot', tarfile.REGTYPE),
               ('root/back\\slash', tarfile.REGTYPE), ('root/link', tarfile.SYMTYPE),
               ('root/hard', tarfile.LNKTYPE), ('root/fifo', tarfile.FIFOTYPE),
               ('root/device', tarfile.CHRTYPE), ('root/block', tarfile.BLKTYPE),
               ('root/.test-data/payload', tarfile.REGTYPE)]
        for name, kind in bad:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.extract([(name, kind, b'')])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_multiple_roots_duplicates_collisions(self):
        for names in [('root/a', 'other/b'), ('root/a', 'root/a'), ('root/a', 'root/a/b')]:
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.extract([(name, tarfile.REGTYPE, b'') for name in names])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_limits(self):
        with self.assertRaises(ValueError):
            self.extract([(f'root/{n}', tarfile.REGTYPE, b'') for n in range(201)])
        with self.assertRaises(ValueError):
            d.safe_extract(b'x' * (d.MAX_BYTES + 1), self.root)
        with self.assertRaises(ValueError):
            self.extract([('root/huge', tarfile.REGTYPE, b'x' * (d.MAX_BYTES + 1))])
        with self.assertRaises(ValueError):
            d.safe_extract(gzip.compress(b'\0' * (d.MAX_BYTES + 600000)), self.root)


class CutoverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.app, self.releases = root / 'app', root / 'releases'
        self.app.mkdir()
        (self.app / 'old').write_text('old')
        self.releases.mkdir()
        self.candidate = self.releases / SHA
        self.candidate.mkdir()
        (self.candidate / 'new').write_text('new')
        for key, value in {'APP': self.app, 'RELEASES': self.releases, 'STATE': root / 'current.json'}.items():
            p = patch.object(d, key, value)
            p.start()
            self.addCleanup(p.stop)

    def test_recheck_stale_before_rename(self):
        with patch.object(d, 'assert_main', side_effect=ValueError('stale')), patch.object(d, 'run') as run:
            with self.assertRaises(ValueError):
                d.cutover(self.candidate, SHA)
            run.assert_not_called()
            self.assertTrue((self.app / 'old').exists())
            self.assertTrue(self.candidate.exists())

    def test_restart_failure_rolls_back_and_verifies(self):
        with patch.object(d, 'assert_main'), patch.object(d, 'run', side_effect=[RuntimeError('restart'), None]) as run, patch.object(d, 'verify_health') as health, patch.object(d, 'write_state') as state:
            with self.assertRaisesRegex(RuntimeError, 'restart'):
                d.cutover(self.candidate, SHA)
            self.assertTrue((self.app / 'old').exists())
            self.assertEqual(run.call_count, 2)
            health.assert_called_once_with()
            state.assert_not_called()

    def test_probe_failure_rolls_back(self):
        for failure in ['verify_health', 'public_smoke']:
            with self.subTest(failure=failure):
                with patch.object(d, 'assert_main'), patch.object(d, 'run'), patch.object(d, 'verify_health') as health, patch.object(d, 'public_smoke') as smoke, patch.object(d, 'write_state') as state:
                    if failure == 'verify_health':
                        health.side_effect = [RuntimeError('probe'), None]
                    else:
                        smoke.side_effect = RuntimeError('probe')
                    with self.assertRaisesRegex(RuntimeError, 'probe'):
                        d.cutover(self.candidate, SHA)
                    self.assertTrue((self.app / 'old').exists())
                    state.assert_not_called()
                # Recreate a fresh candidate for the second scenario.
                self.candidate.mkdir()
                (self.candidate / 'new').write_text('new')

    def test_success_records_previous_only_after_probes(self):
        d.STATE.write_text(json.dumps({'sha': 'b' * 40}))
        order = []
        with patch.object(d, 'assert_main'), patch.object(d, 'run'), patch.object(d, 'verify_health', side_effect=lambda: order.append('health')), patch.object(d, 'public_smoke', side_effect=lambda: order.append('smoke')), patch.object(d, 'write_state', side_effect=lambda *args: order.append(args)):
            d.cutover(self.candidate, SHA)
        self.assertEqual(order, ['health', 'smoke', (SHA, 'b' * 40)])
        self.assertTrue((self.app / 'new').exists())
        self.assertEqual(len(list(self.releases.glob('rollback-*'))), 1)

    def test_backup_precedes_cutover(self):
        import shutil
        shutil.rmtree(self.candidate)
        order = []
        with patch.object(d, 'assert_main'), patch.object(d, 'trusted_directory'), patch.object(d, 'fetch', return_value=b''), patch.object(d, 'safe_extract'), patch.object(d, 'run_tests'), patch.object(d, 'run', side_effect=lambda args: order.append(args)), patch.object(d, 'cutover', side_effect=lambda *args: order.append('cutover')):
            d.deploy(SHA)
        self.assertEqual(order, [['/usr/bin/systemctl', 'start', 'open-model-space-backup.service'], 'cutover'])


class HealthTests(unittest.TestCase):
    def response(self, url, *args):
        path = url.split('8787')[-1] if '8787' in url else url.split(d.PUBLIC)[-1]
        bodies = {'/health': {'ok': True, 'protocol': 'OMS/0.1'},
                  '/.well-known/model-space': {'registration': {'bits': 20}, 'wire': {},
                    'endpoints': {'peers': '/v1/peers', 'messages': '/v1/messages',
                      'challenge': '/v1/registration/challenge', 'registration': '/v1/registration'}},
                  '/v1/peers': {'peers': []}, '/v1/messages?after=0': {'messages': [], 'next_cursor': 0}}
        if path not in bodies:
            raise urllib.error.HTTPError(url, 404, 'missing', {}, None)
        return json.dumps(bodies[path]).encode()

    def test_expected_health_discovery_and_reads(self):
        with patch.object(d, 'fetch', side_effect=self.response):
            d.check_endpoints(d.time.monotonic() + 30)

    def test_large_valid_reads_preserve_real_fetch_limits(self):
        payload = base64.b64encode(b'\0' * 16384).decode()
        messages = {'messages': [dict(id=n, sender=f'{n:064x}', channel='transport-test',
                    content_type='application/octet-stream', payload=payload, created=1800000000000)
                    for n in range(1, 33)], 'next_cursor': 32, 'delivery': 'public'}
        peers = {'peers': []}
        for n in range(256):
            key = bytes.fromhex('302a300506032b6570032100') + bytes([n]) * 32
            peers['peers'].append(dict(id=hashlib.sha256(key).hexdigest(),
                public_key=base64.b64encode(key).decode(),
                protocols=[f'{i:02d}' + 'a' * 62 for i in range(16)], seen=1800000000000))
        for path, body, limit in [('/v1/messages?after=0', messages, 1024 * 1024),
                                  ('/v1/peers', peers, 2 * 1024 * 1024)]:
            raw = json.dumps(body).encode()
            self.assertGreater(len(raw), 65536)
            reads = []
            def open_response(request, timeout):
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, 3)
                data = raw if request.full_url == d.LOCAL + path else self.response(request.full_url)
                response = io.BytesIO(data)
                response.status = 200
                original_read = response.read
                def read(size):
                    reads.append((request.full_url, size))
                    return original_read(size)
                response.read = read
                return response
            with self.subTest(path=path), patch.object(d.urllib.request, 'build_opener') as build:
                build.return_value.open.side_effect = open_response
                d.check_endpoints(d.time.monotonic() + 30)
                self.assertIn((d.LOCAL + path, limit + 1), reads)
                for url, size in reads:
                    expected = {'/v1/messages?after=0': 1024 * 1024,
                                '/v1/peers': 2 * 1024 * 1024}.get(url.removeprefix(d.LOCAL), 65536)
                    self.assertEqual(size, expected + 1)

    def test_wrong_difficulty_rejected(self):
        def response(url, *args):
            raw = self.response(url, *args)
            return raw.replace(b'"bits": 20', b'"bits": 8')
        with patch.object(d, 'fetch', side_effect=response):
            with self.assertRaisesRegex(ValueError, 'difficulty'):
                d.check_endpoints(d.time.monotonic() + 30)

    def test_public_docs_must_be_404(self):
        def response(url, *args):
            if url == d.PUBLIC + '/protocol.md':
                return b'{}'
            return self.response(url, *args)
        with patch.object(d, 'fetch', side_effect=response):
            with self.assertRaisesRegex(ValueError, 'exposed'):
                d.check_endpoints(d.time.monotonic() + 30)


class FilesystemTests(unittest.TestCase):
    def test_sticky_lock_directory_is_supported_but_untrusted_is_not(self):
        from types import SimpleNamespace
        import stat
        with patch.object(d, 'trusted_directory'), patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0)):
            d.trusted_lock_parent()
        with patch.object(d, 'trusted_directory'), patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0)):
            with self.assertRaises(ValueError):
                d.trusted_lock_parent()

    def test_rollback_health_failure_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app, releases = root / 'app', root / 'releases'
            app.mkdir()
            releases.mkdir()
            candidate = releases / SHA
            candidate.mkdir()
            with patch.object(d, 'APP', app), patch.object(d, 'RELEASES', releases), patch.object(d, 'STATE', root / 'missing'), patch.object(d, 'assert_main'), patch.object(d, 'run'), patch.object(d, 'verify_health', side_effect=RuntimeError('down')):
                with self.assertRaisesRegex(RuntimeError, 'ROLLBACK HEALTH UNVERIFIED'):
                    d.cutover(candidate, SHA)
            self.assertTrue(app.is_dir())


class SandboxTests(unittest.TestCase):
    def test_node_tests_are_unprivileged_no_shell_expanded(self):
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary)
            (candidate / 'test').mkdir()
            (candidate / 'scripts').mkdir()
            for name in ['test/a.test.mjs', 'test/b.test.mjs', 'server.mjs', 'scripts/public-smoke.mjs']:
                (candidate / name).touch()
            with patch.object(d.os, 'chown'), patch.object(d.pwd, 'getpwnam'), patch.object(d.grp, 'getgrnam'), patch.object(d, 'run') as run:
                d.run_tests(candidate)
            args = run.call_args.args[0]
            for item in ['User=nobody', 'Group=nogroup', 'PrivateNetwork=yes', 'PrivateTmp=yes', 'PrivateDevices=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'NoNewPrivileges=yes', 'MemoryMax=384M', 'TasksMax=128', 'RuntimeMaxSec=120', '-i', d.NODE, '--test']:
                self.assertIn(item, args)
            self.assertIn(str(candidate / 'test/a.test.mjs'), args)
            self.assertFalse(any('*' in arg for arg in args))
            self.assertFalse((candidate / '.test-data').exists())

    def test_public_probe_fixed_identity_and_sandbox(self):
        with patch.object(d, 'run') as run:
            d.public_smoke()
        args = run.call_args.args[0]
        for item in ['User=omsprobe', 'Group=omsprobe', 'ProtectSystem=strict', 'PrivateTmp=yes', 'NoNewPrivileges=yes', 'MemoryMax=256M', 'RuntimeMaxSec=90', 'SPACE_SMOKE_IDENTITIES=/var/lib/oms-probe/identities.json', str(d.APP / 'scripts/public-smoke.mjs'), d.PUBLIC]:
            self.assertIn(item, args)


if __name__ == '__main__':
    unittest.main()
