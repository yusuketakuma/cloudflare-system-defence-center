import json
import os
from pathlib import Path
import tempfile
import unittest

from observe_r1_load import create_output, state_summary


class ObservationSafety(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / 'state.json'
        self.state.write_text(json.dumps(dict(sequence=9, dropped_events=0,
            last_result='SDC_ACCEPTED', clock_status='unknown', key='SYNTHETIC_SECRET')))
        self.state.chmod(0o600)

    def test_only_fixed_nonsecret_fields_and_unknown_preserved(self):
        result = state_summary(self.root)
        self.assertEqual(result['clock'], 'unknown')
        self.assertEqual(result['sequence'], 9)
        self.assertNotIn('SYNTHETIC_SECRET', json.dumps(result))
        self.assertEqual(set(result), {'sequence', 'dropped', 'last_result', 'clock', 'state_bytes', 'read_code'})

    def test_symlink_and_shared_permissions_rejected(self):
        self.state.chmod(0o644)
        with self.assertRaises(ValueError):
            state_summary(self.root)
        real = self.root / 'other'
        self.state.rename(real)
        self.state.symlink_to(real)
        with self.assertRaises(OSError):
            state_summary(self.root)

    def test_untrusted_result_text_is_not_exported(self):
        self.state.write_text(json.dumps(dict(sequence=9, dropped_events=0,
            last_result='=SYNTHETIC_SECRET()', clock_status='ok')))
        with self.assertRaises(ValueError):
            state_summary(self.root)

    def test_existing_output_never_truncated(self):
        output = self.root / 'observations.csv'
        with create_output(output) as stream:
            stream.write('previous evidence')
        with self.assertRaises(FileExistsError):
            create_output(output)
        self.assertEqual(output.read_text(), 'previous evidence')
        self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
