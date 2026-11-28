"""Local harness checks for installing per-address containerd registry configuration."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.integration.p4_real import _INSTALL_HOSTS, pull_layout


class RuntimeProfileTests(unittest.TestCase):
    def test_installs_once_and_rejects_existing_conflicting_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / 'registry'
            content = 'local registry\n'
            command = ['sh', '-c', _INSTALL_HOSTS, 'p4', str(directory), content]
            subprocess.run(command, check=True)
            path = directory / 'hosts.toml'
            original = path.stat()
            subprocess.run(command, check=True)
            self.assertEqual(path.stat().st_mtime_ns, original.st_mtime_ns)
            path.write_text(content.rstrip())
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(path.read_text(), content.rstrip())

    def test_rejects_symlink_config(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            dest = directory / 'target'
            (directory / 'hosts.toml').symlink_to(dest)
            cmd = ['sh', '-c', _INSTALL_HOSTS, 'p4', root, 'local only']
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            self.assertFalse(dest.exists())

    def test_remote_registry_rejected_before_creating_output(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / 'layout'
            with self.assertRaises(ValueError):
                pull_layout(out, 'sha256:' + 'f' * 64, registry='https://example.invalid:443')
            self.assertFalse(out.exists())
