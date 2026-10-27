import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sensor.security_sensor import CaptureError, capture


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

    def test_complete_lines_replay_and_partial(self):
        self.assertEqual(self.capture(), {'records': 2, 'pending_bytes': 7})
        self.assertEqual(self.capture(), {'records': 0, 'pending_bytes': 7})
        with self.source.open('ab') as f:
            f.write(b'\n')
        self.assertEqual(self.capture()['records'], 1)
        with sqlite3.connect(self.root / 'security-events.sqlite3') as db:
            self.assertEqual([r[0] for r in db.execute('SELECT raw FROM records ORDER BY offset')], [b'first\rline\n', b'second\n', b'partial\n'])

    def test_truncation_and_rotation_stop(self):
        self.capture()
        self.source.write_bytes(b'x\n')
        with self.assertRaisesRegex(CaptureError, 'SOURCE_DISCONTINUITY'):
            self.capture()
        self.source.rename(self.root / 'old')
        self.source.write_bytes(b'new\n')
        with self.assertRaisesRegex(CaptureError, 'SOURCE_DISCONTINUITY'):
            self.capture()

    def test_same_inode_rewrite_is_not_read_as_continuation(self):
        self.capture()
        self.source.write_bytes(b'X' * 30 + b'\n')
        with self.assertRaisesRegex(CaptureError, 'SOURCE_DISCONTINUITY'):
            self.capture()
        with sqlite3.connect(self.root / 'security-events.sqlite3') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM records').fetchone()[0], 2)

    def test_symlink_and_oversized_line_do_not_advance(self):
        self.source.unlink()
        (self.root / 'real').write_bytes(b'x\n')
        self.source.symlink_to(self.root / 'real')
        with self.assertRaises(OSError):
            self.capture()
        self.source.unlink()
        self.source.write_bytes(b'x' * 16385 + b'\n')
        with self.assertRaisesRegex(CaptureError, 'LINE_TOO_LONG'):
            self.capture()
        with sqlite3.connect(self.root / 'security-events.sqlite3') as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0], 0)

    def test_source_changed_while_reading_rolls_back(self):
        real_read = os.read
        def changed(fd, size):
            data = real_read(fd, size)
            with self.source.open('ab') as f:
                f.write(b'change\n')
            return data
        with patch('sensor.security_sensor.os.read', side_effect=changed):
            with self.assertRaisesRegex(CaptureError, 'SOURCE_CHANGED'):
                self.capture()
        with sqlite3.connect(self.root / 'security-events.sqlite3') as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0], 0)

    def test_capacity_failure_rolls_back_cursor_and_records(self):
        self.capture()
        with self.source.open('ab') as f:
            f.write(b'\nextra\n')
        with patch('sensor.security_sensor.MAX_STORE', 1):
            with self.assertRaisesRegex(CaptureError, 'STORE_LIMIT'):
                self.capture()
        with sqlite3.connect(self.root / 'security-events.sqlite3') as db:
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
        with sqlite3.connect(self.root / 'security-events.sqlite3') as db:
            db.execute('CREATE TABLE unrelated (x)')
        (self.root / 'security-events.sqlite3').chmod(0o600)
        with self.assertRaisesRegex(CaptureError, 'UNKNOWN_SCHEMA'):
            self.capture()
