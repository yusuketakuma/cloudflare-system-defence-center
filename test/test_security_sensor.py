from contextlib import closing
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sensor.security_sensor import CaptureError, capture, main


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source'
        self.source.write_bytes(b'first\rline\nsecond\npartial')
        self.uid = os.geteuid()

    def capture(self):
        return capture(self.root, self.source, expected_uid=self.uid)

    def test_cli_reports_counts_without_raw_content(self):
        result = subprocess.run([sys.executable, 'sensor/security_sensor.py', '--store', str(self.root), '--source', str(self.source), '--source-uid', str(self.uid)], capture_output=True, text=True, check=True)
        self.assertIn('\"records\": 2', result.stdout)
        self.assertNotIn('first', result.stdout + result.stderr)

    def test_watch_repeats_and_stops_on_error_without_raw_output(self):
        args = ['security_sensor.py', '--store', str(self.root), '--source', str(self.source), '--source-uid', str(self.uid), '--watch-seconds', '1']
        output = io.StringIO()
        with patch.object(sys, 'argv', args), patch('sys.stdout', output), patch('time.sleep'), patch('sensor.security_sensor.capture', side_effect=[{'records': 1}, CaptureError('STORE_LIMIT')]) as mocked:
            self.assertEqual(main(), 1)
        self.assertEqual(mocked.call_count, 2)
        self.assertIn('STORE_LIMIT', output.getvalue())
        self.assertNotIn('first', output.getvalue())

    def test_watch_drains_backlog_before_waiting(self):
        args = ['security_sensor.py', '--store', str(self.root), '--source', str(self.source), '--source-uid', str(self.uid), '--watch-seconds', '3']
        output = io.StringIO()
        with patch.object(sys, 'argv', args), patch('sys.stdout', output), patch('time.sleep', side_effect=KeyboardInterrupt) as sleep, patch('sensor.security_sensor.capture', side_effect=[{'records': 1, 'backlog': True}, {'records': 1, 'backlog': False}]) as mocked:
            self.assertEqual(main(), 0)
        self.assertEqual(mocked.call_count, 2)
        sleep.assert_called_once_with(3)

    def test_backlog_flag_does_not_busy_loop_on_partial_line(self):
        with patch('sensor.security_sensor.MAX_BATCH', 12), patch('sensor.security_sensor.MAX_LINE', 8):
            self.source.write_bytes(b'line1\nline2\nlast')
            self.assertTrue(self.capture()['backlog'])
            result = self.capture()
            self.assertFalse(result['backlog'])
            self.assertEqual(result['pending_bytes'], 4)

    def test_complete_lines_replay_and_partial(self):
        self.assertEqual(self.capture(), {'records': 2, 'lines': 2, 'fragments': 0, 'pending_bytes': 7, 'backlog': False, 'rotated': False, 'pruned_records': 0, 'stored_raw_bytes': 18, 'raw_limit_bytes': 64 * 1024 * 1024, 'capacity_warning': False})
        self.assertEqual(self.capture(), {'records': 0, 'lines': 0, 'fragments': 0, 'pending_bytes': 7, 'backlog': False, 'rotated': False, 'pruned_records': 0, 'stored_raw_bytes': 18, 'raw_limit_bytes': 64 * 1024 * 1024, 'capacity_warning': False})
        with self.source.open('ab') as f:
            f.write(b'\n')
        self.assertEqual(self.capture()['records'], 1)
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            self.assertEqual([r[0] for r in db.execute('SELECT raw FROM records ORDER BY offset')], [b'first\rline\n', b'second\n', b'partial\n'])

    def test_truncation_and_rotation_recover(self):
        self.capture()
        self.source.write_bytes(b'x\n')
        truncated = self.capture()
        self.assertTrue(truncated['rotated'])
        self.assertEqual(truncated['records'], 1)
        with self.source.open('ab') as f:
            f.write(b'y\n')
        appended = self.capture()
        self.assertFalse(appended['rotated'])
        self.assertEqual(appended['records'], 1)
        self.source.rename(self.root / 'old')
        self.source.write_bytes(b'new\n')
        rotated = self.capture()
        self.assertTrue(rotated['rotated'])
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            self.assertEqual(sorted(r[0] for r in db.execute('SELECT raw FROM records')), [b'first\rline\n', b'new\n', b'second\n', b'x\n', b'y\n'])

    def test_same_inode_rewrite_is_not_read_as_continuation(self):
        self.capture()
        self.source.write_bytes(b'X' * 30 + b'\n')
        with self.assertRaisesRegex(CaptureError, 'SOURCE_DISCONTINUITY'):
            self.capture()
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            self.assertEqual(db.execute('SELECT count(*) FROM records').fetchone()[0], 2)

    def test_symlink_rejected_and_large_line_is_captured_in_bounded_fragments(self):
        self.source.unlink()
        (self.root / 'real').write_bytes(b'x\n')
        self.source.symlink_to(self.root / 'real')
        with self.assertRaises(OSError):
            self.capture()
        self.source.unlink()
        raw = b'x' * (1024 * 1024 + 10) + b'\nnormal\n'
        self.source.write_bytes(raw)
        reports = [self.capture(), self.capture(), self.capture()]
        self.assertEqual(sum(r['lines'] for r in reports), 2)
        self.assertGreater(sum(r['fragments'] for r in reports), 1)
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            rows = db.execute('SELECT raw,fragment FROM records ORDER BY offset').fetchall()
        self.assertEqual(b''.join(r[0] for r in rows), raw)
        self.assertTrue(all(r[1] == 1 for r in rows[:-1]))
        self.assertEqual(rows[-1], (b'normal\n', 0))
        self.assertEqual(self.capture()['records'], 0)

    def test_append_during_read_succeeds_but_rewrite_is_rejected(self):
        real_pread = os.pread
        changed = False
        def append(fd, size, offset):
            nonlocal changed
            data = real_pread(fd, size, offset)
            if not changed:
                changed = True
                with self.source.open('ab') as f:
                    f.write(b'change\n')
            return data
        with patch('sensor.security_sensor.os.pread', side_effect=append):
            self.assertEqual(self.capture()['records'], 2)
        self.assertEqual(self.capture()['records'], 1)
        self.source.write_bytes(b'first\n')
        recovered = self.capture()
        self.assertTrue(recovered['rotated'])
        self.assertEqual(recovered['records'], 1)

    def test_rewrite_during_read_rolls_back(self):
        real_pread = os.pread
        changed = False
        def rewrite(fd, size, offset):
            nonlocal changed
            data = real_pread(fd, size, offset)
            if not changed:
                changed = True
                self.source.write_bytes(b'X' * len(self.source.read_bytes()))
            return data
        with patch('sensor.security_sensor.os.pread', side_effect=rewrite):
            with self.assertRaisesRegex(CaptureError, 'SOURCE_CHANGED'):
                self.capture()
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0], 0)

    def test_legacy_schema_is_not_implicitly_adopted(self):
        dbfile = self.root / 'security-events.sqlite3'
        with closing(sqlite3.connect(dbfile)) as db, db:
            db.execute('PRAGMA user_version=1')
            db.execute('CREATE TABLE old (data)')
        dbfile.chmod(0o600)
        with self.assertRaisesRegex(CaptureError, 'UNKNOWN_SCHEMA'):
            self.capture()

    def test_same_source_through_parent_alias_is_not_duplicated(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.capture()['records'], 2)
        self.assertEqual(capture(self.root, alias / 'source', expected_uid=self.uid)['records'], 0)

    def test_other_writable_parent_rejected(self):
        parent = self.root / 'writable'
        parent.mkdir(mode=0o700)
        source = parent / 'log'
        source.write_bytes(b'hello\n')
        parent.chmod(0o777)
        with self.assertRaisesRegex(CaptureError, 'UNSAFE_SOURCE_DIRECTORY'):
            capture(self.root, source, expected_uid=self.uid)

    def test_hardlinked_source_is_rejected(self):
        os.link(self.source, self.root / 'other-link')
        with self.assertRaisesRegex(CaptureError, 'UNSAFE_SOURCE'):
            self.capture()

    def test_old_v2_source_keys_are_not_implicitly_reused(self):
        dbfile = self.root / 'security-events.sqlite3'
        with closing(sqlite3.connect(dbfile)) as db, db:
            db.execute('PRAGMA user_version=2')
            db.execute('CREATE TABLE sources (path TEXT)')
        dbfile.chmod(0o600)
        with self.assertRaisesRegex(CaptureError, 'UNKNOWN_SCHEMA'):
            self.capture()
        with closing(sqlite3.connect(dbfile)) as db, db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 2)

    def test_other_writable_source_rejected(self):
        self.source.chmod(0o666)
        with self.assertRaisesRegex(CaptureError, 'UNSAFE_SOURCE'):
            self.capture()

    def test_capacity_warning_precedes_full_store(self):
        with patch('sensor.security_sensor.MAX_STORE', 20):
            result = self.capture()
        self.assertEqual(result['stored_raw_bytes'], 18)
        self.assertEqual(result['raw_limit_bytes'], 20)
        self.assertTrue(result['capacity_warning'])

    def test_capacity_failure_rolls_back_cursor_and_records(self):
        self.capture()
        with self.source.open('ab') as f:
            f.write(b'\nextra\n')
        with patch('sensor.security_sensor.MAX_STORE', 1):
            with self.assertRaisesRegex(CaptureError, 'STORE_LIMIT'):
                self.capture()
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            self.assertEqual(db.execute('SELECT count(*) FROM records').fetchone()[0], 2)
        self.assertEqual(self.capture()['records'], 2)

    def test_store_cannot_be_used_as_its_own_source(self):
        self.capture()
        with self.assertRaisesRegex(CaptureError, 'UNSAFE_SOURCE'):
            capture(self.root, self.root / 'security-events.sqlite3', expected_uid=self.uid)

    def test_directory_and_schema_guard(self):
        self.root.chmod(0o755)
        with self.assertRaisesRegex(CaptureError, 'UNSAFE_STORE_DIRECTORY'):
            self.capture()
        self.root.chmod(0o700)
        with closing(sqlite3.connect(self.root / 'security-events.sqlite3')) as db, db:
            db.execute('CREATE TABLE unrelated (x)')
        (self.root / 'security-events.sqlite3').chmod(0o600)
        with self.assertRaisesRegex(CaptureError, 'UNKNOWN_SCHEMA'):
            self.capture()
