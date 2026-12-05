#!/usr/bin/env python3
"""Mutation tests for tools/check_frozen_abi.py."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "check_frozen_abi.py"


class FrozenAbiGuardTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name) / "base"
        self.head = Path(self.temporary.name) / "head"
        for tree in (self.base, self.head):
            (tree / "include" / "bbp").mkdir(parents=True)
            for header in ("bbp.h", "bbp_osif.h"):
                shutil.copy(ROOT / "include" / "bbp" / header,
                            tree / "include" / "bbp" / header)

    def run_guard(self):
        return subprocess.run(
            [sys.executable, str(TOOL),
             "--base-root", str(self.base), "--head-root", str(self.head)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )

    def test_identical_and_comment_only_changes_pass(self):
        self.assertEqual(self.run_guard().returncode, 0)
        with (self.head / "include" / "bbp" / "bbp.h").open("a") as stream:
            stream.write("\n/* comment-only edits remain legal */\n")
        self.assertEqual(self.run_guard().returncode, 0)

    def test_implementation_only_changes_pass(self):
        (self.head / "include" / "bbp" / "bbp_crc64.h").write_text(
            "/* implementation may change; ABI may not */\n"
        )
        self.assertEqual(self.run_guard().returncode, 0)

    def test_constant_change_is_rejected(self):
        path = self.head / "include" / "bbp" / "bbp.h"
        data = path.read_bytes()
        old = b"#define BBP_VERSION_MINOR  1"
        self.assertIn(old, data)
        path.write_bytes(data.replace(old, b"#define BBP_VERSION_MINOR  2", 1))
        result = self.run_guard()
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"constants", result.stdout)

    def test_layout_change_is_rejected(self):
        path = self.head / "include" / "bbp" / "bbp.h"
        data = path.read_bytes()
        old = b"uint16_t   version_minor;"
        self.assertIn(old, data)
        path.write_bytes(data.replace(old, b"uint32_t   version_minor;", 1))
        result = self.run_guard()
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"declarations", result.stdout)

    def test_osif_layout_change_is_rejected(self):
        path = self.head / "include" / "bbp" / "bbp_osif.h"
        data = path.read_bytes()
        old = b"const char *os_name;"
        self.assertIn(old, data)
        path.write_bytes(data.replace(
            old, b"const char *os_name; uint64_t injected;", 1
        ))
        result = self.run_guard()
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"declarations", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)