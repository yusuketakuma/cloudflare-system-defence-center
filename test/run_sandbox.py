"""Run synthetic tests in a local, pinned, offline Docker sandbox."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import quote
import uuid

IMAGE = "node:22.16.0-bookworm-slim@sha256:048ed02c5fd52e86fda6fbd2f6a76cf0d4492fd6c6fee9e2c463ed5108da0e34"


def source_files(root):
    for directory in ('src', 'migrations', 'fleet', 'test', 'contracts'):
        for path in (root / directory).rglob('*'):
            if {'.wrangler', 'test-results', 'node_modules'} & set(path.relative_to(root / directory).parts):
                continue
            if path.is_symlink():
                raise RuntimeError('SOURCE_SYMLINK')
            if path.is_file() and path.suffix in ('.js', '.sql', '.json', '.md'):
                yield path
    # Route-contract and release-gate tests read only these exact, non-secret documents.
    exact = [root / '.gitignore']
    exact += [root / 'docs/api' / name for name in ('restart-openapi.yaml', 'restart-registration-openapi.yaml', 'provision-openapi.yaml', 'diagnostics-openapi.yaml', 'transfer-openapi.yaml', 'configuration-openapi.yaml')]
    exact += [root / 'docs/release' / name for name in ('production-gates.public.json', 'production-gates.md', 'implementation-matrix.json', 'mcs-autoupdate-v3-acceptance-ledger.json', 'telemetry-console-20261221-deployment.json')]
    for path in exact:
        if path.is_symlink():
            raise RuntimeError('SOURCE_SYMLINK')
        if path.is_file():
            yield path

CONTROL = """
import fs from 'node:fs';
import os from 'node:os';
import assert from 'node:assert/strict';
assert.equal(process.version,'v22.16.0');
assert.equal(fs.readFileSync('/sys/fs/cgroup/memory.max','utf8').trim(),'268435456');
assert.equal(fs.readFileSync('/sys/fs/cgroup/pids.max','utf8').trim(),'32');
assert.ok(Object.keys(process.env).every(k=>['HOME','LANG','PATH','TMPDIR','TZ','NODE_TEST_CONTEXT'].includes(k)));
assert.ok(Object.keys(os.networkInterfaces()).every(name=>name==='lo'));
assert.equal(fs.existsSync('/Users'),false);
assert.throws(()=>fs.writeFileSync('/source/forbidden','x'),e=>['EROFS','EACCES'].includes(e.code));
console.log('SANDBOX_CONTROLS_PASS');
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--name', help='Only selected failed test names')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    if not shutil.which('docker'):
        raise SystemExit('Docker is required; no unsandboxed fallback')
    context = subprocess.check_output(['docker','context','show'],text=True).strip()
    endpoint = json.loads(subprocess.check_output(['docker','context','inspect',context,'--format','{{json .Endpoints.docker.Host}}'],text=True))
    if not endpoint.startswith('unix://'):
        raise SystemExit('Only a local Unix-socket Docker context is permitted')
    docker = ['docker','--context',context]
    subprocess.run(docker+['image','inspect',IMAGE], check=True, stdout=subprocess.DEVNULL)
    outdir = root / 'test-results'
    outdir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='csdc-synthetic-', dir=outdir) as temp:
        source = Path(temp).resolve() / 'source'
        source.mkdir(mode=0o755)
        for path in source_files(root):
            if path.stat().st_size > 1 << 20:
                raise RuntimeError('SOURCE_TOO_LARGE')
            dest = source / path.relative_to(root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path,dest)
            dest.chmod(0o444)
        shutil.copyfile(root / 'package.json',source / 'package.json')
        name = 'csdc-synthetic-' + uuid.uuid4().hex
        command = docker+['create','--pull=never','--name',name,
                   '--network=none','--read-only','--memory=256m','--memory-swap=256m',
                   '--cpus=1','--pids-limit=32','--cap-drop=ALL',
                   '--security-opt=no-new-privileges','--user=65534:65534',
                   '--ulimit','nofile=128:128','--ulimit','cpu=45:45',
                   '--ulimit','fsize=8388608:8388608',
                   '--tmpfs','/tmp:rw,noexec,nosuid,size=32m,mode=1777',
                   '--mount',f'type=bind,src={source},dst=/source,readonly',
                   '--workdir','/source','--entrypoint','/usr/bin/env',IMAGE,
                   '-i','PATH=/usr/local/bin:/usr/bin:/bin','HOME=/tmp','TMPDIR=/tmp',
                   'LANG=C','TZ=UTC','/usr/local/bin/node','--max-old-space-size=128',
                   '--import','data:text/javascript,'+quote(CONTROL,safe=''),
                   '--test','--test-concurrency=1']
        if args.name:
            command += ['--test-name-pattern',args.name]
        command += ['/source/'+str(p.relative_to(source)) for p in sorted((source/'test').glob('*.test.js'))]
        container = subprocess.check_output(command,text=True).strip()
        try:
            result = subprocess.run(docker+['start','--attach',container],capture_output=True,text=True,timeout=600)
            output = result.stdout + result.stderr
            target_exit = subprocess.check_output(docker+['inspect','--format','{{.State.ExitCode}}',container],text=True).strip()
            outdir = root/'test-results'
            outdir.mkdir(exist_ok=True)
            (outdir/'r0-latest.tap').write_text(output)
            (outdir/'r0-latest-runtime.json').write_text(json.dumps({
                'image':IMAGE,'runtime':'Node v22.16.0','network':'none',
                'memory_bytes':256<<20,'tmpfs_bytes':32<<20,'pids':32,'cpus':1,
                'filesystem':'read-only source and root; /tmp tmpfs only',
                'environment':['HOME','LANG','PATH','TMPDIR','TZ'],
                'wall_limit_seconds':600,'exit_code':int(target_exit),
                'command':['python3','test/run_sandbox.py']+(['--name',args.name] if args.name else []),
            },indent=2)+'\n')
            print(output,end='')
            if 'SANDBOX_CONTROLS_PASS' not in output:
                raise SystemExit('Isolation self-check failed; results are not accepted')
            raise SystemExit(int(target_exit) or result.returncode)
        finally:
            subprocess.run(docker+['rm','--force',container],check=True,stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    main()
