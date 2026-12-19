import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class LauncherTests(unittest.TestCase):
    def test_help_is_available_without_starting_network(self):
        result = subprocess.run([str(ROOT/'bin/quickshare-linux'), '--help'], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Quick Share desktop shell', result.stdout)

    def test_missing_environment_fails_with_explanation(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory)/'bin/quickshare-linux'
            script.parent.mkdir()
            shutil.copy2(ROOT/'bin/quickshare-linux', script)
            result = subprocess.run([str(script)], capture_output=True, text=True, timeout=10, env=os.environ.copy())
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('environment is missing', result.stderr)

if __name__ == '__main__': unittest.main()
