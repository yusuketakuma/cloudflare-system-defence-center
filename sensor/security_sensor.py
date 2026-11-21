"""Local-only, bounded log capture with a transactional SQLite cursor."""
from contextlib import closing
import hashlib
import os
import sqlite3
import stat
from pathlib import Path

MAX_LINE = 16384
MAX_BATCH = 1024 * 1024
MAX_STORE = 64 * 1024 * 1024


class CaptureError(Exception):
    pass


def _private_directory(directory):
    path = Path(directory)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise CaptureError('UNSAFE_STORE_DIRECTORY')
    return path


def _open_source(source, expected_uid):
    parent = os.path.realpath(os.path.dirname(os.path.abspath(source)))
    name = os.path.basename(os.path.abspath(source))
    if not name or name in ('.', '..') or not hasattr(os, 'O_DIRECTORY'):
        raise CaptureError('UNSAFE_SOURCE')
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in [None, *parent.strip('/').split('/')]:
            if part:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                os.close(directory)
                directory = child
            info = os.fstat(directory)
            mode = stat.S_IMODE(info.st_mode)
            sticky_root = info.st_uid == 0 and mode & stat.S_ISVTX
            if info.st_uid not in (0, expected_uid) or mode & 0o022 and not sticky_root:
                raise CaptureError('UNSAFE_SOURCE_DIRECTORY')
        return os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory), os.path.join(parent, name)
    finally:
        os.close(directory)


def capture(directory, source, *, expected_uid):
    """Copy complete lines from an explicitly selected local file into a private store."""
    directory = _private_directory(directory)
    if not hasattr(os, 'O_NOFOLLOW'):
        raise CaptureError('PLATFORM_UNSUPPORTED')
    db_path = directory / 'security-events.sqlite3'
    flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
    dbfd = os.open(db_path, flags, 0o600)
    try:
        info = os.fstat(dbfd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1:
            raise CaptureError('UNSAFE_STORE')
        db_info = info
    finally:
        os.close(dbfd)
    fd, key = _open_source(source, expected_uid)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or info.st_nlink != 1 or (info.st_dev, info.st_ino) == (db_info.st_dev, db_info.st_ino):
            raise CaptureError('UNSAFE_SOURCE')
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise CaptureError('UNSAFE_SOURCE')
        with closing(sqlite3.connect(db_path, timeout=5)) as db, db:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version not in (0, 3) or version == 0 and db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]:
                raise CaptureError('UNKNOWN_SCHEMA')
            db.execute('CREATE TABLE IF NOT EXISTS sources (path TEXT PRIMARY KEY, dev INTEGER NOT NULL, inode INTEGER NOT NULL, offset INTEGER NOT NULL, fragment INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS records (path TEXT NOT NULL, dev INTEGER NOT NULL, inode INTEGER NOT NULL, offset INTEGER NOT NULL, raw BLOB NOT NULL, fragment INTEGER NOT NULL, PRIMARY KEY(path,dev,inode,offset))')
            db.execute('CREATE TABLE IF NOT EXISTS anchors (path TEXT PRIMARY KEY, digest BLOB NOT NULL)')
            if version == 0:
                db.execute('PRAGMA user_version=3')
            info = os.fstat(fd)
            if info.st_uid != expected_uid or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o022:
                raise CaptureError('UNSAFE_SOURCE')
            current = db.execute('SELECT dev,inode,offset,fragment FROM sources WHERE path=?', (key,)).fetchone()
            offset = current[2] if current and current[:2] == (info.st_dev, info.st_ino) else 0
            rec_inode = info.st_ino
            rotated = bool(current and (current[:2] != (info.st_dev, info.st_ino) or info.st_size < offset))
            if rotated:
                # Log rotation / truncation: restart the cursor at the new
                # file's start instead of failing permanently. A same-inode
                # truncation reuses the record key space, so the replay is kept
                # under a fresh negative generation key rather than dropping
                # the already captured rows.
                offset = 0
                if current[:2] == (info.st_dev, info.st_ino):
                    lowest = db.execute('SELECT MIN(inode) FROM records WHERE path=? AND dev=?', (key, info.st_dev)).fetchone()[0]
                    rec_inode = min(lowest or 0, 0) - 1
            if offset:
                saved = db.execute('SELECT digest FROM anchors WHERE path=?', (key,)).fetchone()
                anchor = os.pread(fd, min(offset, 4096), max(0, offset - 4096))
                if not saved or hashlib.sha256(anchor).digest() != saved[0]:
                    raise CaptureError('SOURCE_DISCONTINUITY')
            data = os.pread(fd, min(MAX_BATCH, info.st_size - offset), offset)
            if len(data) != min(MAX_BATCH, info.st_size - offset):
                raise CaptureError('SOURCE_CHANGED')
            chunks = []
            consumed = 0
            fragment = bool(current[3]) if current and not rotated else False
            while consumed < len(data):
                newline = data.find(b'\n', consumed, min(len(data), consumed + MAX_LINE))
                if newline >= 0:
                    end = newline + 1
                    chunks.append((data[consumed:end], int(fragment)))
                    fragment = False
                elif len(data) - consumed >= MAX_LINE:
                    end = consumed + MAX_LINE
                    chunks.append((data[consumed:end], 1))
                    fragment = True
                else:
                    break
                consumed = end
            stored = db.execute('SELECT COALESCE(SUM(length(raw)),0) FROM records').fetchone()[0]
            pruned = 0
            while stored + consumed > MAX_STORE:
                # Rotate out the oldest stored records instead of stalling
                # capture permanently once the store fills.
                row = db.execute('SELECT rowid, length(raw) FROM records ORDER BY rowid LIMIT 1').fetchone()
                if not row:
                    break
                db.execute('DELETE FROM records WHERE rowid=?', (row[0],))
                stored -= row[1]
                pruned += 1
            if stored + consumed > MAX_STORE:
                raise CaptureError('STORE_LIMIT')
            pos = offset
            for chunk, is_fragment in chunks:
                db.execute('INSERT INTO records VALUES(?,?,?,?,?,?)', (key,info.st_dev,rec_inode,pos,chunk,is_fragment))
                pos += len(chunk)
            anchor = os.pread(fd, min(pos, 4096), max(0, pos - 4096))
            after = os.fstat(fd)
            if after.st_uid != expected_uid or after.st_nlink != 1 or stat.S_IMODE(after.st_mode) & 0o022 or after.st_size < info.st_size or os.pread(fd, len(data), offset) != data:
                raise CaptureError('SOURCE_CHANGED')
            if offset:
                prior = os.pread(fd, min(offset, 4096), max(0, offset - 4096))
                if hashlib.sha256(prior).digest() != saved[0]:
                    raise CaptureError('SOURCE_CHANGED')
            db.execute('INSERT INTO anchors VALUES(?,?) ON CONFLICT(path) DO UPDATE SET digest=excluded.digest', (key,hashlib.sha256(anchor).digest()))
            db.execute('INSERT INTO sources VALUES(?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET dev=excluded.dev,inode=excluded.inode,offset=excluded.offset,fragment=excluded.fragment', (key,info.st_dev,info.st_ino,pos,int(fragment)))
            return {'records': len(chunks), 'lines': sum(chunk.endswith(b'\n') for chunk, _ in chunks), 'fragments': sum(flag for _, flag in chunks), 'pending_bytes': len(data) - consumed, 'backlog': info.st_size - offset > len(data) and consumed > 0, 'rotated': rotated, 'pruned_records': pruned, 'stored_raw_bytes': stored + consumed, 'raw_limit_bytes': MAX_STORE, 'capacity_warning': (stored + consumed) * 10 >= MAX_STORE * 8}
    finally:
        os.close(fd)


def main():
    import argparse
    import json
    import time

    parser = argparse.ArgumentParser(description='Capture complete lines into a private local store.')
    parser.add_argument('--store', required=True, help='Existing owner-only directory')
    parser.add_argument('--source', required=True, help='Explicit regular log file')
    parser.add_argument('--source-uid', required=True, type=int, help='Expected owner UID of source')
    parser.add_argument('--watch-seconds', type=int, help='Repeat capture at this interval (1–3600 seconds)')
    args = parser.parse_args()
    if args.watch_seconds is not None and not 1 <= args.watch_seconds <= 3600:
        parser.error('--watch-seconds must be between 1 and 3600')
    try:
        last_warning = None
        while True:
            result = capture(args.store, args.source, expected_uid=args.source_uid)
            warning = result.get('capacity_warning', False)
            if last_warning is None or result['records'] or warning != last_warning:
                print(json.dumps({'status': 'ok', **result}), flush=True)
            last_warning = warning
            if args.watch_seconds is None:
                return 0
            if not result.get('backlog', False):
                time.sleep(args.watch_seconds)
    except KeyboardInterrupt:
        print(json.dumps({'status': 'stopped'}), flush=True)
        return 0
    except (CaptureError, OSError, sqlite3.Error) as exc:
        print(json.dumps({'status': 'error', 'reason': str(exc) if isinstance(exc, CaptureError) else 'IO_OR_DATABASE_ERROR'}), flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
