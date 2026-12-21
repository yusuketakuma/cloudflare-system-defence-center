"""Run real MCS/central wire interoperability in two offline pinned containers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess
import tempfile
import time
from urllib.parse import quote
import uuid

from run_sandbox import IMAGE as NODE_IMAGE, source_files

PYTHON_IMAGE = 'python@sha256:882260454858956659f2dda9203ede3fae97ab6c9f7a0db7765863f351d91bae'
MCS_FILES = tuple('adapters/sdc/' + name + '.py' for name in (
    '__init__', 'connector', 'storage', 'transport', 'protocol', 'keychain', 'keychain_owner',
    'credential_mutation', 'contract_primitives', 'inventory', 'inventory_sender',
    'telemetry', 'telemetry_outbox', 'telemetry_sender', 'provision', 'provision_contract',
    'support_contract', 'restart_control', 'restart_contract', 'diagnostic_contract',
    'release_registration_contract', 'release_apply_contract', 'release_contract',
    'release_auto_transport')) + (
    'adapters/__init__.py', 'mcs/_mcs_path.py', 'mcs/core/error_codes.py', 'mcs/core/mcs_util.py', 'mcs/core/safe_io.py')
NODE_CONTROL = """
import fs from 'node:fs';
import os from 'node:os';
import assert from 'node:assert/strict';
assert.equal(process.version,'v22.16.0');
assert.equal(fs.readFileSync('/sys/fs/cgroup/memory.max','utf8').trim(),'268435456');
assert.equal(fs.readFileSync('/sys/fs/cgroup/pids.max','utf8').trim(),'32');
assert.ok(Object.keys(process.env).every(k=>['HOME','LANG','PATH','TMPDIR','TZ'].includes(k)));
assert.ok(Object.keys(os.networkInterfaces()).every(name=>name==='lo'));
assert.equal(fs.existsSync('/Users'),false);
assert.throws(()=>fs.writeFileSync('/source/forbidden','x'),e=>['EROFS','EACCES'].includes(e.code));
"""


def source_bytes(checkout, name):
    """Open every path component without following links and bound the same FD read."""
    checkout = checkout.resolve()
    relative = Path(name)
    if relative.is_absolute() or '..' in relative.parts or not relative.parts:
        raise RuntimeError('SOURCE_NOT_REGULAR_OR_TOO_LARGE')
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    file = None
    try:
        for part in (*checkout.parts[1:], *relative.parts[:-1]):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
        file = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        before = os.fstat(file)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 1 << 20:
            raise RuntimeError('SOURCE_NOT_REGULAR_OR_TOO_LARGE')
        raw = bytearray()
        while len(raw) <= 1 << 20:
            chunk = os.read(file, min(65536, (1 << 20) + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        after = os.fstat(file)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                                  value.st_ctime_ns, value.st_mode, value.st_nlink)
        if identity(before) != identity(after) or len(raw) != before.st_size:
            raise RuntimeError('SOURCE_CHANGED_DURING_READ')
        return bytes(raw)
    except OSError:
        raise RuntimeError('SOURCE_NOT_REGULAR_OR_TOO_LARGE') from None
    finally:
        if file is not None:
            os.close(file)
        os.close(directory)


def snapshot(checkout, names, destination):
    """Copy only selected regular files; never discover config, logs or data."""
    hashes = {}
    for name in names:
        raw = source_bytes(checkout, name)
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o444)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    return hashes


class Lines:
    def __init__(self, stream, deadline):
        self.stream, self.deadline, self.buffer = stream, deadline, bytearray()

    def read(self):
        while True:
            end = self.buffer.find(b'\n')
            if end >= 0:
                if end > 65536:
                    raise RuntimeError('PEER_LINE_TOO_LARGE')
                raw = bytes(self.buffer[:end])
                del self.buffer[:end + 1]
                value = json.loads(raw)
                if type(value) is not dict:
                    raise RuntimeError('PEER_LINE_INVALID')
                return value
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.stream], [], [], remaining)[0]:
                raise RuntimeError('INTEROP_TIMEOUT')
            raw = os.read(self.stream.fileno(), 65537)
            if not raw:
                raise RuntimeError('PEER_ENDED_WITHOUT_RESULT')
            self.buffer.extend(raw)
            if len(self.buffer) > 65536 and b'\n' not in self.buffer:
                raise RuntimeError('PEER_LINE_TOO_LARGE')


def send(stream, value, deadline):
    raw = json.dumps(value, separators=(',', ':'), allow_nan=False).encode() + b'\n'
    if len(raw) > 65537:
        raise RuntimeError('PEER_LINE_TOO_LARGE')
    descriptor = stream.fileno()
    os.set_blocking(descriptor, False)
    sent = 0
    while sent < len(raw):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [descriptor], [], remaining)[1]:
            raise RuntimeError('INTEROP_TIMEOUT')
        try:
            written = os.write(descriptor, raw[sent:])
        except BlockingIOError:
            continue
        if written <= 0:
            raise RuntimeError('PEER_WRITE_FAILED')
        sent += written


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mcs-checkout', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    checkout = args.mcs_checkout.resolve()
    outdir = root / 'test-results' / 'mcs-interop'
    outdir.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + 90

    def output(command):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('INTEROP_TIMEOUT')
        return subprocess.check_output(command, text=True, timeout=remaining)

    context = output(['docker', 'context', 'show']).strip()
    endpoint = json.loads(output(['docker', 'context', 'inspect', context,
                                 '--format', '{{json .Endpoints.docker.Host}}']))
    if not endpoint.startswith('unix://'):
        raise SystemExit('Only a local Unix-socket Docker context is permitted')
    docker = ['docker', '--context', context]
    for image in (NODE_IMAGE, PYTHON_IMAGE):
        output(docker + ['image', 'inspect', image])
    result = {'pass': False, 'node_image': NODE_IMAGE, 'python_image': PYTHON_IMAGE,
              'network': 'none', 'real_credentials': False, 'real_services': False,
              'scope': 'synthetic self enrollment, heartbeat, telemetry, errors and stop; no CLI/Mac/Keychain acceptance'}
    created, running, files = [], [], []
    temporary = Path(tempfile.mkdtemp(prefix='isolated-mcs-interop-', dir=outdir)).resolve()
    central, product, client = (temporary / part for part in ('central', 'product', 'client'))
    for directory in (central, product, client):
        directory.mkdir(mode=0o755)
    central_names = [str(path.relative_to(root)) for path in source_files(root)] + ['package.json', 'test/interop/central-peer.mjs']
    central_hashes = snapshot(root, central_names, central)
    product_hashes = snapshot(checkout, MCS_FILES, product)
    client_hashes = snapshot(root, ['test/interop/mcs_client.py'], client)
    runner_hash = hashlib.sha256(source_bytes(root, 'test/run_mcs_interop.py')).hexdigest()
    result.update(central_sources=central_hashes, mcs_sources=product_hashes, client_sources=client_hashes, runner_hash=runner_hash)

    def start(label, image, mounts, command, environment):
        name = 'csdc-interop-' + label + '-' + uuid.uuid4().hex
        options = ['create', '--pull=never', '--interactive', '--name', name, '--network=none',
                   '--read-only', '--memory=256m', '--memory-swap=256m', '--cpus=1', '--pids-limit=32',
                   '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=65534:65534',
                   '--ulimit', 'nofile=128:128', '--ulimit', 'cpu=45:45', '--ulimit', 'fsize=8388608:8388608',
                   '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m,mode=1777']
        for source, target in mounts:
            options += ['--mount', f'type=bind,src={source},dst={target},readonly']
        options += ['--workdir', '/source', '--entrypoint', '/usr/bin/env', image, '-i',
                    'PATH=/usr/local/bin:/usr/bin:/bin', 'HOME=/tmp', 'TMPDIR=/tmp', 'LANG=C.UTF-8', 'TZ=UTC',
                    *environment, *command]
        try:
            container = output(docker + options).strip()
        except Exception:
            result['create_unconfirmed'] = name
            raise
        if not re.fullmatch('[0-9a-f]{64}', container):
            raise RuntimeError('CONTAINER_ID_INVALID')
        created.append(container)
        stderr = (outdir / (label + '-stderr.txt')).open('wb')
        files.append(stderr)
        process = subprocess.Popen(docker + ['start', '--attach', '--interactive', container], bufsize=0,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr)
        running.append(process)
        return process

    try:
        node = start('central', NODE_IMAGE, [(central, '/source')],
                     ['/usr/local/bin/node', '--max-old-space-size=128', '--import',
                      'data:text/javascript,' + quote(NODE_CONTROL, safe=''), '/source/test/interop/central-peer.mjs'], [])
        python = start('client', PYTHON_IMAGE, [(client, '/source'), (product, '/mcs')],
                       ['/usr/local/bin/python3', '-B', '/source/test/interop/mcs_client.py'],
                       ['MCS_ROOT=/tmp/synthetic-product', 'PYTHONDONTWRITEBYTECODE=1'])
        node_lines, python_lines = Lines(node.stdout, deadline), Lines(python.stdout, deadline)
        while True:
            command = python_lines.read()
            if command.get('op') == 'finished':
                result['client'] = command['result']
                break
            send(node.stdin, command, deadline)
            send(python.stdin, node_lines.read(), deadline)
        python.stdin.close()
        client_exit = python.wait(timeout=max(1, deadline - time.monotonic()))
        node.stdin.close()
        central_exit = node.wait(timeout=max(1, deadline - time.monotonic()))
        states = [json.loads(output(docker + ['inspect', '--format', '{{json .State}}', container])) for container in created]
        result['containers_exited'] = all(not value['Running'] and value['ExitCode'] == 0 for value in states)
        result['sources_unchanged'] = all(hashlib.sha256(source_bytes(checkout, name)).hexdigest() == value for name, value in product_hashes.items()) and all(hashlib.sha256(source_bytes(root, name)).hexdigest() == value for name, value in {**central_hashes, **client_hashes}.items()) and hashlib.sha256(source_bytes(root, 'test/run_mcs_interop.py')).hexdigest() == runner_hash
        result['pass'] = (client_exit == central_exit == 0 and result['containers_exited']
                          and result['sources_unchanged'] and result['client']['pass'] is True)
    except Exception as error:
        result['error'] = type(error).__name__
    finally:
        result['cleanup'] = 'create_unconfirmed' not in result
        for container in reversed(created):
            try:
                removed = subprocess.run(docker + ['rm', '--force', container], stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, timeout=20)
                result['cleanup'] = result['cleanup'] and removed.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                result['cleanup'] = False
        for process in running:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            for stream in (process.stdin, process.stdout):
                if stream and not stream.closed:
                    stream.close()
        for stream in files:
            stream.close()
    if result['cleanup']:
        shutil.rmtree(temporary)
    else:
        result['retained_source_directory'] = str(temporary.relative_to(root))
    result['pass'] = result['pass'] and result['cleanup']
    (outdir / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: result.get(key) for key in ('pass', 'client', 'error', 'sources_unchanged', 'containers_exited', 'cleanup')}))
    return 0 if result['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
