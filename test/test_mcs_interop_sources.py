"""Check the cross-repository runner's file and line trust boundaries."""
import hashlib
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from run_mcs_interop import snapshot, Lines, send


class InteropBoundaries(unittest.TestCase):
    def test_snapshot_copies_only_requested_regular_file_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source, target = root / 'source', root / 'target'
            source.mkdir()
            (source / 'allowed.py').write_bytes(b'# synthetic source\n')
            (source / 'private.json').write_text('SYNTHETIC_NOT_SELECTED')
            result = snapshot(source, ['allowed.py'], target)
            self.assertEqual(result, {'allowed.py': hashlib.sha256(b'# synthetic source\n').hexdigest()})
            self.assertEqual(list(target.iterdir()), [target / 'allowed.py'])
            self.assertEqual((target / 'allowed.py').stat().st_mode & 0o777, 0o444)

    def test_snapshot_rejects_leaf_and_ancestor_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source, outside = root / 'source', root / 'outside'
            source.mkdir()
            outside.mkdir()
            (outside / 'synthetic.py').write_text('SYNTHETIC_NOT_ALLOWED')
            (source / 'leaf.py').symlink_to(outside / 'synthetic.py')
            (source / 'parent').symlink_to(outside, target_is_directory=True)
            for name in ['leaf.py', 'parent/synthetic.py']:
                with self.assertRaisesRegex(RuntimeError, 'SOURCE_NOT_REGULAR'):
                    snapshot(source, [name], root / 'target')

    def test_source_swap_to_symlink_is_rejected_at_open(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source, outside = root / 'source', root / 'outside.py'
            source.mkdir()
            selected = source / 'allowed.py'
            selected.write_text('# synthetic source')
            outside.write_text('SYNTHETIC_NOT_ALLOWED')
            original_open = os.open

            def swap(path, *args, **kwargs):
                if path == 'allowed.py' and 'dir_fd' in kwargs:
                    selected.unlink()
                    selected.symlink_to(outside)
                return original_open(path, *args, **kwargs)

            with patch('os.open', swap):
                with self.assertRaisesRegex(RuntimeError, 'SOURCE_NOT_REGULAR'):
                    snapshot(source, ['allowed.py'], root / 'target')
            self.assertFalse((root / 'target').exists())

    def test_line_reader_retains_multiple_frames_and_rejects_non_object(self):
        read, write = os.pipe()
        with os.fdopen(read, 'rb', buffering=0) as stream:
            os.write(write, b'{"op":"one"}\n{"op":"two"}\n[]\n')
            os.close(write)
            lines = Lines(stream, time.monotonic() + 5)
            self.assertEqual(lines.read(), {'op': 'one'})
            self.assertEqual(lines.read(), {'op': 'two'})
            with self.assertRaisesRegex(RuntimeError, 'PEER_LINE_INVALID'):
                lines.read()

    def test_line_reader_fails_closed_on_eof_and_expired_deadline(self):
        read, write = os.pipe()
        os.close(write)
        with os.fdopen(read, 'rb', buffering=0) as stream:
            with self.assertRaisesRegex(RuntimeError, 'PEER_ENDED_WITHOUT_RESULT'):
                Lines(stream, time.monotonic() + 5).read()
            with self.assertRaisesRegex(RuntimeError, 'INTEROP_TIMEOUT'):
                Lines(stream, time.monotonic() - 1).read()

    def test_send_stops_at_deadline_when_peer_is_not_reading(self):
        read, write = os.pipe()
        try:
            os.set_blocking(write, False)
            while True:
                try:
                    os.write(write, b'x' * 4096)
                except BlockingIOError:
                    break
            with os.fdopen(write, 'wb', buffering=0, closefd=False) as stream:
                with self.assertRaisesRegex(RuntimeError, 'INTEROP_TIMEOUT'):
                    send(stream, {'op': 'synthetic'}, time.monotonic() + 0.02)
        finally:
            os.close(read)
            os.close(write)


if __name__ == '__main__':
    unittest.main()
