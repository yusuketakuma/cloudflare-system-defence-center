"""Bounded, read-only PR-06 observation; never reads credentials or runs a tick."""
import argparse
import csv
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time

FIELDS = ('jst', 'sequence', 'last_result', 'clock', 'dropped', 'state_bytes',
          'launchd_loaded', 'tick_procs', 'read_code')
JST = timezone(timedelta(hours=9))


def state_summary(root):
    """Project fixed non-secret fields, refusing unsafe files and arbitrary text."""
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(directory)
        if meta.st_uid != os.getuid() or stat.S_IMODE(meta.st_mode) != 0o700:
            raise ValueError('unsafe root')
        fd = os.open('state.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            meta = os.fstat(stream.fileno())
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                    or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_nlink != 1
                    or meta.st_size > 8 * 1024 * 1024):
                raise ValueError('unsafe state')
            data = stream.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise ValueError('oversize state')
        state = json.loads(data)
        sequence, dropped = state.get('sequence'), state.get('dropped_events')
        result, clock = state.get('last_result'), state.get('clock_status')
        if (type(sequence) is not int or not 0 <= sequence <= 2**53 - 1
                or type(dropped) is not int or dropped < 0
                or not isinstance(result, str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', result)
                or clock not in ('ok', 'unknown', 'skewed')):
            raise ValueError('invalid state')
        return dict(sequence=sequence, last_result=result, clock=clock,
                    dropped=dropped, state_bytes=len(data), read_code='OK')
    finally:
        os.close(directory)


def snapshot(root, tick_script):
    row = dict.fromkeys(FIELDS, '')
    row['jst'] = datetime.now(JST).strftime('%Y-%m-%d %H:%M:%S')
    try:
        row.update(state_summary(root))
    except (OSError, ValueError, TypeError, AttributeError):
        row['read_code'] = 'STATE_UNAVAILABLE'
    try:
        job = subprocess.run(['/bin/launchctl', 'print', f'gui/{os.getuid()}/local.mcs-sdc'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        row['launchd_loaded'] = job.returncode == 0
        processes = subprocess.run(['/usr/bin/pgrep', '-f', re.escape(str(tick_script))],
                                   capture_output=True, text=True, timeout=3)
        if processes.returncode in (0, 1):
            row['tick_procs'] = len(processes.stdout.splitlines())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return row


def create_output(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'w')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-root', type=Path, required=True)
    parser.add_argument('--tick-script', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--until', required=True, help='UTC ISO-8601 end time, at most 24 hours away')
    parser.add_argument('--interval', type=int, default=300)
    args = parser.parse_args()
    end = datetime.fromisoformat(args.until.replace('Z', '+00:00'))
    if end.tzinfo is None or not 0 < end.timestamp() - time.time() <= 86400 or not 30 <= args.interval <= 3600:
        parser.error('bounded future end time and interval required')
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    with create_output(args.output) as stream:
        writer = csv.DictWriter(stream, FIELDS)
        writer.writeheader()
        while True:
            writer.writerow(snapshot(args.state_root, args.tick_script))
            stream.flush()
            os.fsync(stream.fileno())
            remaining = end.timestamp() - time.time()
            if remaining <= 0:
                break
            time.sleep(min(args.interval, remaining))


if __name__ == '__main__':
    main()
