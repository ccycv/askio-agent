import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import collect


class Measurements(unittest.TestCase):
    def test_limit_is_numeric_only(self):
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            (proc / "environ").write_bytes(b"SECRET=hidden\0GOMEMLIMIT=2GiB\0")
            self.assertEqual(collect.memory_limit(proc), 2 * 1024**3)
            (proc / "environ").write_bytes(b"SECRET=hidden\0")
            with self.assertRaises(ValueError):
                collect.memory_limit(proc)

    def test_selector_presence_and_denial(self):
        config = {"services": {"demo": {}}, "selector": {"file": "ignored",
                  "release": {"key": "version", "present": "current", "absent": "legacy"}}}
        with patch.object(collect, "measure", side_effect=PermissionError()):
            for data, expected in [({"version":"untrusted-revision"}, "current"), ({}, "legacy")]:
                with patch.object(collect, "local_json", return_value=data):
                    result = collect.collect(config)
                    self.assertEqual(result["release"], expected)
                    self.assertEqual(result["services"], {})
                    self.assertNotIn("untrusted", str(result))
            with patch.object(collect, "local_json", side_effect=PermissionError()):
                self.assertNotIn("release", collect.collect(config))

    def test_held_no_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root / "x/y").mkdir(parents=True)
            (root / "x/y/result.json").touch()
            self.assertEqual(collect.held_count(str(root), "result.json", 2), 1)
            os.symlink(root / "x", root / "bad")
            with self.assertRaises(OSError):
                collect.held_count(str(root), "result.json", 2)

    def test_pid_socket_ownership(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "net").mkdir()
            (root / "net/tcp").write_text("header\n0 0:0050 0 0A x x x x x 1\n1 0:01BB 0 0A x x x x x 2\n")
            os.symlink("socket:[1]", root / "fd")
            self.assertEqual(collect.sockets(root,[root / "fd"]), [80])
