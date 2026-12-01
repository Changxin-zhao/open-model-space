#!/usr/bin/python3 -I
"""Root-installed, fixed-policy deploy entry point; never execute repository deploy code."""
import contextlib
import datetime
import fcntl
import gzip
import io
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import grp
import re
import signal
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid

APP = Path('/opt/open-model-space/app')
RELEASES = Path('/opt/open-model-space/releases')
STATE = Path('/var/lib/open-model-space-deploy/current.json')
LOCK = Path('/run/lock/oms-auto-deploy.lock')
NODE = '/usr/local/bin/node'
PUBLIC = 'https://space.beckbaking.com'
LOCAL = 'http://127.0.0.1:8787'
API = 'https://api.github.com/repos/Changxin-zhao/open-model-space/git/ref/heads/main'
MAX_BYTES = 5 * 1024 * 1024
MAX_FILES = 200
ENV = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/', 'LANG': 'C.UTF-8'}


def validate_sha(value):
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{40}', value) is None:
        raise ValueError('expected exactly one lowercase 40-hex commit SHA')
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('redirect refused')


def fetch(url, limit=MAX_BYTES, timeout=10):
    # Do not inherit proxy settings or credentials from the sudo caller.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={'User-Agent': 'oms-auto-deploy', 'Accept': 'application/vnd.github+json'})
    with opener.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise ValueError('unexpected HTTP status')
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError('response exceeds size limit')
        return data


def assert_main(sha):
    # A commit API response includes diffs and can exceed the bounded read.
    # The exact branch-ref endpoint is small regardless of commit size.
    pointer = json.loads(fetch(API, 65536))
    obj = pointer.get('object', {})
    if pointer.get('ref') != 'refs/heads/main' or obj.get('type') != 'commit' or obj.get('sha') != sha:
        raise ValueError('requested commit is not current public main HEAD')


def safe_extract(blob, destination):
    """Validate the entire bounded archive before writing any files."""
    if len(blob) > MAX_BYTES:
        raise ValueError('compressed archive too large')
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as zipped:
        raw = zipped.read(MAX_BYTES + 512 * 1024 + 1)
    if len(raw) > MAX_BYTES + 512 * 1024:
        raise ValueError('expanded archive too large')
    entries, names, root, total = [], set(), None, 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        for member in archive:
            name = member.name.rstrip('/') if member.isdir() else member.name
            parts = name.split('/')
            if (not name or name.startswith('/') or '\\' in name or
                    any(p in ('', '.', '..') for p in parts) or
                    not (member.isdir() or member.isreg()) or member.issparse() or
                    any('sparse' in k.lower() for k in member.pax_headers)):
                raise ValueError('unsafe archive member')
            if root is None:
                root = parts[0]
            if parts[0] != root or name in names:
                raise ValueError('multiple roots or duplicate archive member')
            names.add(name)
            if len(names) > MAX_FILES or member.size < 0:
                raise ValueError('archive member limit exceeded')
            total += member.size
            if total > MAX_BYTES or (member.isdir() and member.size):
                raise ValueError('archive expanded size limit exceeded')
            if len(parts) == 1:
                if not member.isdir():
                    raise ValueError('archive root must be directory')
                continue
            relative = PurePosixPath(*parts[1:])
            if relative.parts[0] == '.test-data':
                raise ValueError('reserved test data path')
            entries.append((relative, member))
        if not entries:
            raise ValueError('empty archive')
        kinds = {p: m.isdir() for p, m in entries}
        for path, _ in entries:
            if any(parent in kinds and not kinds[parent] for parent in path.parents):
                raise ValueError('file/directory collision')
        destination = Path(destination)
        for path, member in entries:
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            if member.isdir():
                target.mkdir(exist_ok=True, mode=0o755)
            else:
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError('regular archive member has no contents')
                with source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
                target.chmod(0o644)
    return destination


def run(args, timeout=150):
    return subprocess.run(args, check=True, env=ENV, stdin=subprocess.DEVNULL, timeout=timeout)


def systemd_command(properties, command):
    args = ['/usr/bin/systemd-run', '--wait', '--pipe', '--collect']
    for key, value in properties.items():
        args += ['--property', f'{key}={value}']
    return args + ['--'] + command


def run_tests(candidate):
    tests = sorted(str(path) for path in (candidate / 'test').glob('*.test.mjs'))
    if not tests or not (candidate / 'server.mjs').is_file() or not (candidate / 'scripts/public-smoke.mjs').is_file():
        raise ValueError('candidate lacks server, smoke script, or tests')
    writable = candidate / '.test-data'
    writable.mkdir(mode=0o700)
    os.chown(writable, pwd.getpwnam('nobody').pw_uid, grp.getgrnam('nogroup').gr_gid)
    properties = dict(User='nobody', Group='nogroup', PrivateNetwork='yes',
                      PrivateTmp='yes', PrivateDevices='yes',
                      ProtectSystem='strict', ProtectHome='yes', NoNewPrivileges='yes',
                      MemoryMax='384M', TasksMax='128', RuntimeMaxSec='120',
                      WorkingDirectory=str(candidate), ReadWritePaths=str(writable))
    run(systemd_command(properties, ['/usr/bin/env', '-i', 'PATH=' + ENV['PATH'],
        'HOME=' + str(writable), 'TMPDIR=' + str(writable), NODE, '--test', *tests]))
    # Unprivileged tests cannot alter root-owned code. Do not ship their writable data.
    shutil.rmtree(writable)


def public_smoke():
    properties = dict(User='omsprobe', Group='omsprobe', ProtectSystem='strict',
                      ProtectHome='yes', ReadWritePaths='/var/lib/oms-probe',
                      WorkingDirectory='/var/lib/oms-probe', PrivateTmp='yes',
                      NoNewPrivileges='yes', MemoryMax='256M', TasksMax='128', RuntimeMaxSec='90')
    run(systemd_command(properties, ['/usr/bin/env', '-i', 'PATH=' + ENV['PATH'],
        'HOME=/var/lib/oms-probe', 'TMPDIR=/tmp',
        'SPACE_SMOKE_IDENTITIES=/var/lib/oms-probe/identities.json', NODE,
        str(APP / 'scripts/public-smoke.mjs'), PUBLIC]), timeout=110)


def check_endpoints(deadline):
    def get(base, path):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('health deadline exceeded')
        limit = {'/v1/messages?after=0': 1024 * 1024,
                 '/v1/peers': 2 * 1024 * 1024}.get(path, 65536)
        return json.loads(fetch(base + path, limit, min(3, remaining)))
    for base in (LOCAL, PUBLIC):
        health = get(base, '/health')
        if health.get('ok') is not True or health.get('protocol') != 'OMS/0.1':
            raise ValueError('invalid health')
    doc = get(LOCAL, '/.well-known/model-space')
    if doc.get('registration', {}).get('bits') != 20:
        raise ValueError('registration difficulty is not 20')
    endpoints = doc.get('endpoints', {})
    if not isinstance(endpoints, dict):
        raise ValueError('invalid discovery shape')
    for key, path in {'peers': '/v1/peers', 'messages': '/v1/messages',
                      'challenge': '/v1/registration/challenge', 'registration': '/v1/registration'}.items():
        if endpoints.get(key) != path:
            raise ValueError('invalid discovery endpoints')
    peers, messages = get(LOCAL, '/v1/peers'), get(LOCAL, '/v1/messages?after=0')
    if not isinstance(peers.get('peers'), list) or not isinstance(messages.get('messages'), list) or type(messages.get('next_cursor')) is not int:
        raise ValueError('invalid read endpoint shape')
    for path in ('/', '/protocol.md', '/skill.md', '/client.mjs', '/data/space.sqlite'):
        try:
            get(PUBLIC, path)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        else:
            raise ValueError('public documentation/data exposed')


@contextlib.contextmanager
def health_deadline():
    # Socket timeouts alone do not bound slow/trickling HTTP responses.
    def expired(signum, frame):
        raise TimeoutError('health verification exceeded 30 seconds')
    previous = signal.signal(signal.SIGALRM, expired)
    timer = signal.setitimer(signal.ITIMER_REAL, 30)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if timer[0]:
            signal.setitimer(signal.ITIMER_REAL, *timer)


def verify_health():
    with health_deadline():
        deadline = time.monotonic() + 30
        last = None
        while time.monotonic() < deadline:
            try:
                check_endpoints(deadline)
                return
            except (OSError, ValueError, KeyError, TypeError) as error:
                last = error
                time.sleep(min(1, max(0, deadline - time.monotonic())))
        raise RuntimeError('health verification failed') from last


def trusted_directory(path, create=False):
    if create:
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
    for component in (path, *path.parents):
        info = component.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f'untrusted directory: {component}')


def write_state(sha, previous):
    trusted_directory(STATE.parent, create=True)
    fd, name = tempfile.mkstemp(prefix='.current-', dir=STATE.parent)
    try:
        with os.fdopen(fd, 'w') as output:
            json.dump({'sha': sha, 'previous': previous,
                       'verified_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}, output)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, STATE)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def cutover(candidate, sha):
    previous = None
    if STATE.exists():
        previous = json.loads(STATE.read_text()).get('sha')
    rollback = RELEASES / ('rollback-' + uuid.uuid4().hex)
    failed = RELEASES / ('failed-' + sha + '-' + uuid.uuid4().hex)
    # Last network operation before touching the running code.
    assert_main(sha)
    APP.rename(rollback)
    try:
        candidate.rename(APP)
        run(['/usr/bin/systemctl', 'restart', 'open-model-space.service'])
        verify_health()
        public_smoke()
        write_state(sha, previous)
    except BaseException:
        try:
            if APP.exists():
                APP.rename(failed)
            rollback.rename(APP)
            run(['/usr/bin/systemctl', 'restart', 'open-model-space.service'])
            verify_health()
        except BaseException as recovery_error:
            raise RuntimeError('DEPLOY FAILED; ROLLBACK HEALTH UNVERIFIED') from recovery_error
        raise


def deploy(sha):
    validate_sha(sha)
    assert_main(sha)
    trusted_directory(APP)
    trusted_directory(RELEASES, create=True)
    candidate = RELEASES / sha
    if candidate.exists() or candidate.is_symlink():
        raise ValueError('release SHA path already exists')
    staging = Path(tempfile.mkdtemp(prefix='.staging-', dir=RELEASES))
    staging.chmod(0o755)
    try:
        blob = fetch(f'https://codeload.github.com/Changxin-zhao/open-model-space/tar.gz/{sha}')
        safe_extract(blob, staging)
        run_tests(staging)
        staging.rename(candidate)
        run(['/usr/bin/systemctl', 'start', 'open-model-space-backup.service'])
        cutover(candidate, sha)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def trusted_lock_parent():
    # /run/lock is commonly root-owned 01777. O_NOFOLLOW plus fstat below
    # protects our lock even there; a pre-created hostile lock fails closed.
    trusted_directory(LOCK.parent.parent)
    info = LOCK.parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
            (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
        raise ValueError('untrusted lock directory')


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise ValueError('expected exactly one commit SHA')
    sha = validate_sha(args[0])
    if os.geteuid() != 0:
        raise PermissionError('controller requires root')
    os.umask(0o022)
    trusted_lock_parent()
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('untrusted deployment lock')
        fcntl.flock(lock, fcntl.LOCK_EX)
        deploy(sha)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print(f'Deployment failed: {error}', file=sys.stderr)
        sys.exit(1)
