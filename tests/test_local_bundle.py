from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / 'packaging' / 'build-local-bundle.py'


class LocalBundleTests(unittest.TestCase):
    def test_build_relocate_and_import_offline(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            bundle = temp / 'built'
            result = subprocess.run([sys.executable, str(BUILDER), str(bundle)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            relocated = temp / 'relocated bundle'
            shutil.move(bundle, relocated)
            env = {'HOME': str(temp), 'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'}
            launcher = relocated / 'quickshare-linux'
            self.assertIn('python3 -P ', launcher.read_text(), 'launcher should exclude the caller working directory')
            self.assertTrue((relocated / 'README.md').is_file())
            for doc in ('BLE', 'BLUETOOTH-STREAM', 'HOTSPOT', 'WIFI-DIRECT'):
                self.assertTrue((relocated / 'docs' / (doc + '.md')).is_file(), doc)
            help_result = subprocess.run([str(launcher), '--help'], cwd=temp, env=env, capture_output=True, text=True)
            self.assertEqual(help_result.returncode, 0, help_result.stderr)
            self.assertNotIn('--experimental-real', help_result.stdout)
            self.assertIn('--interface', help_result.stdout)
            contaminated_env = dict(env, PYTHONHOME='/nonexistent/hostile-python-home')
            isolated = subprocess.run([str(launcher), '--experimental-real', '--interface', 'enp4s0', '--help'], cwd=temp, env=contaminated_env, capture_output=True, text=True)
            self.assertEqual(isolated.returncode, 0, isolated.stderr)
            probe = subprocess.run(['/usr/bin/python3', '-c',
                "import sys; sys.path[:0] = sys.argv[1:]; import gi, qsdesktop.backend, quickshare, cryptography, google.protobuf, zeroconf, ifaddr, tqdm, cffi, pycparser; gi.require_version('Gtk', '3.0'); from gi.repository import Gtk",
                str(relocated / 'app'), str(relocated / 'vendor')], cwd=temp, env=env, capture_output=True, text=True)
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertTrue((relocated / 'licenses' / 'LICENSE').is_file())
            self.assertTrue((relocated / 'licenses' / 'third_party' / 'NOTICE.md').is_file())
            self.assertFalse(any(p.name == '__pycache__' or p.suffix == '.pyc' for p in relocated.rglob('*')))


if __name__ == '__main__':
    unittest.main()
