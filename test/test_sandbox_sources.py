"""Synthetic source selection excludes local tool state and generated bundles."""
import json
import re
import tempfile
import unittest
from pathlib import Path

from run_sandbox import source_files


class SourceSelectionTests(unittest.TestCase):
    def test_only_intended_source_and_contracts_are_copied(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wanted = {'fleet/support/broker.js', 'fleet/migrations/0010.sql',
                      'contracts/support/vector.json', 'test/example.test.js',
                      'docs/api/restart-openapi.yaml', 'docs/api/restart-registration-openapi.yaml',
                      'docs/api/provision-openapi.yaml', 'docs/api/diagnostics-openapi.yaml',
                      'docs/api/transfer-openapi.yaml', 'docs/api/configuration-openapi.yaml',
                      '.gitignore', 'docs/release/production-gates.public.json',
                      'docs/release/production-gates.md', 'docs/release/implementation-matrix.json',
                      'docs/release/mcs-autoupdate-v3-acceptance-ledger.json',
                      'docs/release/telemetry-console-20261221-deployment.json'}
            excluded = {'fleet/.wrangler/cache/synthetic.json', 'fleet/test-results/bundle.js',
                        'fleet/node_modules/example/index.js', 'test-results/synthetic.json',
                        'fleet/ignored.txt', 'docs/private.json', 'docs/api/other.yaml'}
            for name in wanted | excluded:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{}')
            self.assertEqual({str(p.relative_to(root)) for p in source_files(root)}, wanted)
            (root / 'fleet/support/link.js').symlink_to(root / 'fleet/support/broker.js')
            with self.assertRaisesRegex(RuntimeError, 'SOURCE_SYMLINK'):
                list(source_files(root))

    def test_syntax_check_lists_every_runtime_module(self):
        root = Path(__file__).resolve().parent.parent
        listed = re.findall(r'node --check (\S+)', json.loads((root / 'package.json').read_text())['scripts']['check'])
        modules = {str(p.relative_to(root)) for p in source_files(root)
                   if p.suffix == '.js' and p.relative_to(root).parts[0] in ('src', 'fleet')}
        self.assertEqual({name for name in listed if not name.startswith('test/')}, modules)


if __name__ == '__main__':
    unittest.main()
