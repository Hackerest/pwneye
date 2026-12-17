import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from pwneye import config
from pwneye.core.utils import ownership, runtime


class RuntimeIdentityTests(unittest.TestCase):
    def test_normal_user_keeps_legacy_home_path(self):
        with tempfile.TemporaryDirectory() as home_dir:
            home = Path(home_dir)
            with patch.dict(os.environ, {}, clear=True), \
                 patch.object(runtime.os, "geteuid", return_value=501), \
                 patch.object(runtime.Path, "home", return_value=home):
                identity = runtime.resolve_runtime_identity()
        self.assertEqual(identity.directory, home / ".pwneye")
        self.assertEqual(identity.home_dir, home)
        self.assertIsNone(identity.owner_uid)
        self.assertIsNone(identity.owner_gid)

    def test_root_via_sudo_uses_invoking_user_home(self):
        with tempfile.TemporaryDirectory() as home_dir:
            home = Path(home_dir)
            entry = SimpleNamespace(pw_uid=1000, pw_gid=1001, pw_dir=str(home))
            fake_pwd = SimpleNamespace(getpwnam=lambda name: entry)
            env = {"SUDO_USER": "alice", "SUDO_UID": "1000", "SUDO_GID": "1001"}
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(runtime.os, "geteuid", return_value=0), \
                 patch.object(runtime, "pwd", fake_pwd), \
                 patch.object(runtime.Path, "home", return_value=Path("/root")):
                identity = runtime.resolve_runtime_identity()
        self.assertEqual(identity.directory, home / ".pwneye")
        self.assertEqual(identity.home_dir, home)
        self.assertEqual(identity.owner_uid, 1000)
        self.assertEqual(identity.owner_gid, 1001)

    def test_root_via_sudo_supports_runtime_override(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "home"
            override = Path(directory) / "custom-runtime"
            home.mkdir()
            entry = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir=str(home))
            fake_pwd = SimpleNamespace(getpwnam=lambda name: entry)
            env = {
                "SUDO_USER": "alice",
                "SUDO_UID": "1000",
                "SUDO_GID": "1000",
                "PWNEYE_HOME": str(override),
            }
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(runtime.os, "geteuid", return_value=0), \
                 patch.object(runtime, "pwd", fake_pwd):
                identity = runtime.resolve_runtime_identity()
        self.assertEqual(identity.directory, override)
        self.assertEqual(identity.owner_uid, 1000)
        self.assertEqual(identity.owner_gid, 1000)

    def test_root_without_valid_sudo_identity_falls_back_to_root_home(self):
        root_home = Path("/var/root")
        entry = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/Users/alice")
        fake_pwd = SimpleNamespace(getpwnam=lambda name: entry)
        cases = [
            {},
            {"SUDO_USER": "alice"},
            {"SUDO_USER": "alice", "SUDO_UID": "9999"},
            {"SUDO_USER": "missing", "SUDO_UID": "1000"},
        ]
        for env in cases:
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(runtime.os, "geteuid", return_value=0), \
                 patch.object(runtime, "pwd", fake_pwd), \
                 patch.object(runtime.Path, "home", return_value=root_home):
                identity = runtime.resolve_runtime_identity()
            self.assertEqual(identity.directory, root_home / ".pwneye")
            self.assertIsNone(identity.owner_uid)
            self.assertIsNone(identity.owner_gid)

    def test_config_exports_runtime_owner_constants(self):
        self.assertIn("PWNEYE_DIR", vars(config))
        self.assertIn("RUNTIME_OWNER_UID", vars(config))
        self.assertIn("RUNTIME_OWNER_GID", vars(config))


class OwnershipTests(unittest.TestCase):
    def test_chown_runtime_path_only_for_root_and_inside_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime_dir = Path(directory) / ".pwneye"
            runtime_dir.mkdir()
            target = runtime_dir / "cache.yaml"
            target.write_text("x", encoding="utf-8")
            outside = Path(directory) / "outside.yaml"
            outside.write_text("x", encoding="utf-8")

            with patch.object(config, "PWNEYE_DIR", runtime_dir), \
                 patch.object(config, "RUNTIME_OWNER_UID", 1000), \
                 patch.object(config, "RUNTIME_OWNER_GID", 1001), \
                 patch.object(ownership.os, "geteuid", return_value=0), \
                 patch.object(ownership.os, "chown") as chown:
                ownership.chown_runtime_path(target)
                ownership.chown_runtime_path(outside)

            chown.assert_called_once_with(
                target, 1000, 1001, follow_symlinks=False
            )

    def test_chown_is_noop_without_owner(self):
        with patch.object(config, "RUNTIME_OWNER_UID", None), \
             patch.object(config, "RUNTIME_OWNER_GID", None), \
             patch.object(ownership.os, "chown") as chown:
            ownership.chown_runtime_path(Path("/tmp/nonexistent"))
        chown.assert_not_called()

    def test_ensure_runtime_directory_creates_and_chowns(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime_dir = Path(directory) / ".pwneye"
            target_dir = runtime_dir / "recordings" / "192.0.2.5"
            with patch.object(config, "PWNEYE_DIR", runtime_dir), \
                 patch.object(config, "RUNTIME_OWNER_UID", 1000), \
                 patch.object(config, "RUNTIME_OWNER_GID", 1000), \
                 patch.object(ownership.os, "geteuid", return_value=0), \
                 patch.object(ownership.os, "chown") as chown:
                created = ownership.ensure_runtime_directory(target_dir)
            self.assertTrue(created)
            self.assertTrue(target_dir.is_dir())
            self.assertEqual(chown.call_count, 3)
            self.assertEqual(
                {call.args[0] for call in chown.call_args_list},
                {runtime_dir, runtime_dir / "recordings", target_dir},
            )


if __name__ == "__main__":
    unittest.main()
