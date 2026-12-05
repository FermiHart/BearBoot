#!/usr/bin/env python3
"""Old/new BBP parser replay tests over normalized BBPC captures."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import bbpctl  # noqa: E402
import handoff_replay  # noqa: E402


class HandoffReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline_revision = os.environ.get("HANDOFF_BASELINE_REV", "sdk-v1.4.0")
        available = subprocess.run(
            ["git", "rev-parse", "--verify", cls.baseline_revision],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False,
        )
        if available.returncode != 0:
            raise unittest.SkipTest(
                f"baseline revision {cls.baseline_revision} is unavailable"
            )
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name)
        cls.old_source = base / "old-src"
        cls.old_source.mkdir()
        handoff_replay.extract_baseline(cls.baseline_revision, cls.old_source)
        cls.old_binary = base / "replay-old"
        cls.new_binary = base / "replay-new"
        cc = os.environ.get("CC", "cc")
        handoff_replay.compile_replay(cls.old_source, cls.old_binary, cc)
        handoff_replay.compile_replay(ROOT, cls.new_binary, cc)
        cls.old_builder = base / "builder-old"
        cls.new_builder = base / "builder-new"
        handoff_replay.compile_builder_replay(cls.old_source, cls.old_builder, cc)
        handoff_replay.compile_builder_replay(ROOT, cls.new_builder, cc)
        cls.rust_replay = None
        if shutil.which("cargo"):
            subprocess.run(
                ["cargo", "build", "--manifest-path",
                 str(ROOT / "sdk" / "rust" / "bbp-wire" / "Cargo.toml"),
                 "--example", "handoff_replay"],
                cwd=ROOT, check=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            cls.rust_replay = (
                ROOT / "sdk" / "rust" / "bbp-wire" / "target" / "debug"
                / "examples" / "handoff_replay"
            )

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def compare(self, raw, name):
        directory = Path(self.temporary.name)
        report = handoff_replay.compare_capture(
            raw, self.old_binary, self.new_binary, directory, name
        )
        self.assertTrue(report["match"], report["old"]["stderr"])
        self.assertTrue(report["new_matches_python"])
        self.assertIn(b"INIT 0\n", report["new"]["stdout"])
        self.assertIn(b"FED 2\n", report["new"]["stdout"])
        return report

    def test_fixture_replays_identically_and_matches_python_evidence(self):
        report = self.compare(bbpctl.build_fixture(), "fixture")
        self.assertIn(b"WALK 2\n", report["new"]["stdout"])
        self.assertEqual(
            report["metadata"]["evidence_sha256"],
            hashlib.sha256(report["expected_evidence"]).hexdigest(),
        )

    def test_anonymized_capture_replays_identically(self):
        raw = bbpctl.anonymize_capture(bbpctl.build_fixture())
        report = self.compare(raw, "anonymized")
        self.assertEqual(report["metadata"]["tag_count"], 2)

    def test_builder_output_is_byte_identical_across_versions(self):
        report = handoff_replay.compare_builder(
            self.old_builder, self.new_builder, Path(self.temporary.name), "builder"
        )
        self.assertTrue(report["match"], report["old"]["stderr"])
        self.assertIn(b"FINALIZE 4194304\n", report["new"]["stdout"])
        self.assertIn(b"TAG_COUNT 4\n", report["new"]["stdout"])
        self.assertIn(b"OVERFLOW 0\n", report["new"]["stdout"])
        self.assertEqual(len(report["new"]["info"]), 144)
        self.assertEqual(len(report["new"]["arena"]), 8192)

    def test_c_and_rust_replay_agree_on_mutated_valid_images(self):
        if self.rust_replay is None:
            self.skipTest("cargo unavailable; Rust differential replay skipped")
        _, replay, _, _ = handoff_replay.normalize_capture(bbpctl.build_fixture())
        tag_count = struct.unpack_from("<I", replay, 16)[0]
        self.assertGreaterEqual(tag_count, 2)
        entries = [
            struct.unpack_from("<QQQQ", replay, 80 + index * 32)
            for index in range(tag_count)
        ]
        info_offset = struct.unpack_from("<Q", replay, 32)[0]
        state = 0x9E3779B97F4A7C15

        def random_u32():
            nonlocal state
            state = (state * 6364136223846793005 + 1442695040888963407) & (
                (1 << 64) - 1
            )
            return (state >> 32) & 0xFFFFFFFF

        for case in range(128):
            mutated = bytearray(replay)
            source, offset, size, _ = entries[1]
            mode = case % 6
            if mode in (0, 1, 2, 3):
                position = offset + 32 + random_u32() % (size - 32)
                mutated[position] ^= 1 << (random_u32() % 8)
                if mode == 1:
                    pass  # deliberately leave CRC invalid
                else:
                    if mode == 2:
                        mutated[offset + 16:offset + 24] = b"\0" * 8
                    elif mode == 3:
                        new_size = 32 + random_u32() % (size - 31)
                        struct.pack_into("<I", mutated, offset + 8, new_size)
                        size = new_size
                    bbpctl._pack_region_checksum(mutated, offset, size, 24)
            elif mode == 4:
                position = info_offset + 24 + random_u32() % 88
                mutated[position] ^= 1 << (random_u32() % 8)
                bbpctl._pack_region_checksum(mutated, info_offset, 144, 136)
            else:
                position = info_offset + 136 + random_u32() % 8
                mutated[position] ^= 1 << (random_u32() % 8)

            name = f"fuzz-{case}"
            c_result = handoff_replay.run_replay(
                self.new_binary, bytes(mutated),
                Path(self.temporary.name) / f"{name}.c.evidence",
            )
            rust_result = handoff_replay.run_replay(
                self.rust_replay, bytes(mutated),
                Path(self.temporary.name) / f"{name}.rust.evidence",
            )
            self.assertEqual(c_result["returncode"], rust_result["returncode"], name)
            self.assertEqual(c_result["stdout"], rust_result["stdout"], name)
            self.assertEqual(c_result["stderr"], rust_result["stderr"], name)
            self.assertEqual(c_result["evidence"], rust_result["evidence"], name)

    def test_declared_corpus_cases_replay(self):
        manifest_path = ROOT / "tests" / "vectors" / "handoffs" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("schema"), "bearboot-handoff-corpus-v1")
        for case in manifest.get("cases", []):
            vector_path = manifest_path.parent / case["vector"]
            vector = json.loads(vector_path.read_text(encoding="utf-8"))
            if vector.get("comparison", {}).get("mode", "identical") != "identical":
                continue
            capture_path = vector_path.parent / vector["capture"]
            raw = capture_path.read_bytes()
            self.assertEqual(
                hashlib.sha256(raw).hexdigest(), vector["capture_sha256"]
            )
            report = handoff_replay.compare_capture(
                raw, self.old_binary, self.new_binary,
                Path(self.temporary.name), vector["id"],
            )
            self.assertTrue(report["match"], vector["id"])
            self.assertTrue(report["new_matches_python"], vector["id"])

    def test_normalization_preserves_chain_and_uses_identity_hhdm(self):
        normalized, replay, evidence, metadata = handoff_replay.normalize_capture(
            bbpctl.build_fixture()
        )
        capture = bbpctl.parse_capture(normalized)
        errors, tags, _ = bbpctl.validation(capture)
        self.assertEqual(errors, [])
        self.assertEqual(len(replay), metadata["mapping_size"])
        self.assertEqual(metadata["tag_count"], 2)
        self.assertEqual(tags[0].tag_id, bbpctl.BBP_TAG_HHDM)
        self.assertEqual(tags[0].payload[32:40], b"\0" * 8)
        self.assertEqual(tags[0].next_tag, tags[1].source_phys)
        self.assertEqual(tags[1].next_tag, 0)
        self.assertEqual(evidence, bbpctl.evidence_bytes(capture)[0])
        self.assertTrue(replay.startswith(b"BBPRPL01"))


if __name__ == "__main__":
    unittest.main(verbosity=2)