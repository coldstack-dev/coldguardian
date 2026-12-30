import contextlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from coldguardian import __version__

ROOT = Path(__file__).resolve().parent.parent


def run(*args, home):
    env = {**os.environ, 'HOME': home, 'XDG_CONFIG_HOME': home, 'XDG_STATE_HOME': home,
           'PYTHONPATH': str(ROOT), 'PYTHONDONTWRITEBYTECODE': '1'}
    return subprocess.run([sys.executable, '-m', 'coldguardian.cli', *args], cwd=home, env=env,
                          capture_output=True, text=True, timeout=60)


class VersionTest(unittest.TestCase):
    def test_version_comes_from_the_package(self):
        self.assertRegex(__version__, r'^\d+\.\d+\.\d+$')
        pyproject = (ROOT / 'pyproject.toml').read_text()
        self.assertIn('dynamic = ["version"]', pyproject)
        self.assertIn('version = {attr = "coldguardian.__version__"}', pyproject)
        self.assertIsNone(re.search(r'(?m)^version\s*=\s*"', pyproject))

    def test_version_flags_print_version_and_touch_nothing(self):
        for flag in ('--version', '-V'):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as home:
                result = run(flag, home=home)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, f'coldguardian {__version__}\n', ''))
                self.assertEqual(list(Path(home).iterdir()), [])

    def test_version_in_process(self):
        from coldguardian import cli
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(cli.main(['--version']), 0)
        self.assertEqual(stdout.getvalue(), f'coldguardian {__version__}\n')

    def test_version_rejects_extra_arguments(self):
        for args in (('--version', 'demo'), ('--version', '--json'), ('-V', 'extra'),
                     ('--version', '--config', 'x'), ('--version', '--version')):
            with self.subTest(args=args), tempfile.TemporaryDirectory() as home:
                result = run(*args, home=home)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertIn('usage:', result.stderr)
                self.assertEqual(list(Path(home).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
