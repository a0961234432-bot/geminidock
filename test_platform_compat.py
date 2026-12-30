"""Unit tests for platform_compat.py (cross-platform locks, PID checks, paths, protobuf)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import platform_compat


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _encode_ld_field(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _encode_varint_field(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


class PlatformCompatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="test-gd-compat-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_lock_file_contention_and_release(self) -> None:
        lock_path = self.tmp / "dispatch.lock"
        with open(lock_path, "a+") as fh1:
            self.assertTrue(platform_compat.lock_file_nonblocking(fh1))
            with open(lock_path, "a+") as fh2:
                self.assertFalse(platform_compat.lock_file_nonblocking(fh2))
            platform_compat.unlock_file(fh1)
        with open(lock_path, "a+") as fh3:
            self.assertTrue(platform_compat.lock_file_nonblocking(fh3))
            platform_compat.unlock_file(fh3)

    def test_pid_alive_current_and_dead(self) -> None:
        self.assertTrue(platform_compat.pid_alive(os.getpid()))
        self.assertFalse(platform_compat.pid_alive(0))
        self.assertFalse(platform_compat.pid_alive(-10))
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait(timeout=5)
        self.assertFalse(platform_compat.pid_alive(proc.pid))

    def test_build_exec_cmd(self) -> None:
        exe_cmd = platform_compat.build_exec_cmd(Path(r"C:\bin\tool.exe"), ["--check"])
        self.assertEqual(exe_cmd[-1], "--check")
        if platform_compat.IS_WINDOWS:
            self.assertEqual(exe_cmd[0], r"C:\bin\tool.exe")
            py_cmd = platform_compat.build_exec_cmd(self.tmp / "gemini-app-run", ["status"])
            self.assertEqual(py_cmd[0], sys.executable)
            self.assertEqual(py_cmd[2], "status")

    def test_merge_path_env_uses_os_pathsep(self) -> None:
        sep = os.pathsep
        env = {"PATH": sep.join([r"C:\Alpha", r"C:\Beta"])}
        merged = platform_compat.merge_path_env(env, [r"C:\Gamma", r"c:\alpha"])
        parts = merged["PATH"].split(sep)
        self.assertEqual(len(parts), 3)
        self.assertIn(r"C:\Gamma", parts)

    def test_is_subpath_case_and_cross_drive(self) -> None:
        root = self.tmp / "workspace"
        child = root / "sub" / "file.py"
        child.parent.mkdir(parents=True, exist_ok=True)
        child.write_text("ok\n", encoding="utf-8")
        self.assertTrue(platform_compat.is_subpath(str(child), str(root)))
        if platform_compat.IS_WINDOWS:
            self.assertTrue(platform_compat.is_subpath(str(child).lower(), str(root).upper()))
            self.assertFalse(platform_compat.is_subpath(r"Z:\Other\file.py", r"C:\Work"))

    def test_parse_account_config_active_alias_bytes(self) -> None:
        payload = (
            _encode_varint_field(1, 7)
            + _encode_ld_field(2, b"ignored")
            + _encode_ld_field(4, b"user2")
            + _encode_varint_field(5, 1)
        )
        self.assertEqual(platform_compat.parse_account_config_active_alias_bytes(payload), "user2")
        self.assertIsNone(platform_compat.parse_account_config_active_alias_bytes(b""))
        self.assertIsNone(platform_compat.parse_account_config_active_alias_bytes(b"\xff\xff"))

    def test_default_state_dir_respects_override(self) -> None:
        orig = os.environ.get("GEMINI_APP_RUN_STATE_DIR")
        try:
            os.environ["GEMINI_APP_RUN_STATE_DIR"] = str(self.tmp / "custom-state")
            self.assertEqual(platform_compat.default_state_dir(), self.tmp / "custom-state")
        finally:
            if orig is None:
                os.environ.pop("GEMINI_APP_RUN_STATE_DIR", None)
            else:
                os.environ["GEMINI_APP_RUN_STATE_DIR"] = orig


if __name__ == "__main__":
    unittest.main()
