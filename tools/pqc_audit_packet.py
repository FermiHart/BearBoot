#!/usr/bin/env python3
"""Build a deterministic, source-only audit packet for the sovereign PQC work."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]

SOURCE_ROOTS = (
    "Makefile",
    "include/bbp",
    "kernel",
    "bootloader",
    "bridge",
    "v2",
    "crypto/pqc",
    "adapters/pqc_bbp",
    "ports/pqc_native",
    "sdk/c/examples/pqc_verify_smoke.c",
    "sdk/c/examples/pqc_verify_smoke_vector.h",
    "tools/pqc_portability.sh",
    "tools/pqc_bench.c",
    "tools/gen_crc64_table.py",
    "tools/bbp_rollback_state.py",
    "tools/bbp_v2_envelope.py",
    "tests/abi_selftest.c",
    "tests/importers_selftest.c",
    "tests/test_pqc_envelope_tool.py",
    "tests/test_sdk_package.py",
    "sdk/rust/bbp-wire/Cargo.toml",
    "sdk/rust/bbp-wire/Cargo.lock",
    "sdk/rust/bbp-wire/src/lib.rs",
    "sdk/rust/bbp-wire/src/pqc.rs",
    "sdk/rust/bbp-wire/tests/pqc_conformance.rs",
    "sdk/rust/bbp-wire/tests/vectors/pqc-ml-envelope.hex",
    "sdk/rust/bbp-wire/tests/vectors/pqc-hybrid-envelope.hex",
    "docs/adr/0022-sovereign-pqc.md",
    "docs/rfc/0005-sovereign-pqc-envelope.md",
    "docs/audit/pqc-threat-model.md",
    "docs/audit/secret-path-review.md",
    "docs/migration/2026-12-05-sovereign-pqc.md",
    "docs/benchmarks/2026-12-05-pqc.md",
    "docs/plans/2026-12-04-sovereign-pqc-consolidation.md",
)

EXCLUDED_PARTS = {"build", "__pycache__", ".git"}
EXCLUDED_SUFFIXES = {".o", ".a", ".so", ".pyc", ".bin", ".elf"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def revision() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def collect() -> List[Tuple[PurePosixPath, bytes]]:
    files: Dict[PurePosixPath, bytes] = {}
    for name in SOURCE_ROOTS:
        path = ROOT / name
        if not path.exists():
            continue
        candidates = [path] if path.is_file() else sorted(path.rglob("*"))
        for candidate in candidates:
            if not candidate.is_file():
                continue
            relative = candidate.relative_to(ROOT)
            if any(part in EXCLUDED_PARTS for part in relative.parts):
                continue
            if candidate.suffix in EXCLUDED_SUFFIXES:
                continue
            files[PurePosixPath(relative.as_posix())] = candidate.read_bytes()
    return sorted(files.items(), key=lambda item: str(item[0]))


def object_manifest(directory: Optional[Path]) -> Dict[str, object]:
    if directory is None:
        return {"objects": []}
    entries = []
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            entries.append({
                "path": str(path.relative_to(directory)),
                "size": len(data),
                "sha256": sha256(data),
            })
    return {"objects": entries}



def normalize_evidence(data: bytes) -> bytes:
    """Remove run-specific timing, fuzz progress and temporary paths."""
    text = data.decode("utf-8", errors="replace")
    lines = []
    for line in text.splitlines():
        if line.startswith("#") or line.startswith("INFO: Seed:"):
            continue
        if " # Uses:" in line:
            continue
        if "exec/s:" in line or line.startswith("stat::"):
            continue
        if line.startswith("Done ") or "Recommended dictionary" in line:
            continue
        if "Entering directory" in line or "Leaving directory" in line:
            continue
        line = re.sub(r"Ran \d+ tests? in [0-9.]+s", "Ran tests in <time>", line)
        line = re.sub(r"/tmp/tmp[^/'\"]+", "/tmp/tmp<id>", line)
        line = re.sub(r"in [0-9.]+ second\(s\)", "in <time>", line)
        line = re.sub(
            r"^(test .*) \.\.\. ok$",
            lambda match: "TEST_OK " + match.group(1),
            line,
        )
        line = re.sub(
            r"Finished dev \[unoptimized \+ debuginfo\] target\(s\) in [0-9.]+s",
            "Finished dev [unoptimized + debuginfo] target(s) in <time>",
            line,
        )
        lines.append(line.rstrip())
    test_lines = sorted(line for line in lines if line.startswith("TEST_OK "))
    other_lines = [line for line in lines if not line.startswith("TEST_OK ")]
    return ("\n".join(other_lines + test_lines) + "\n").encode("utf-8")


def add_bytes(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    archive.addfile(info, io.BytesIO(data))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--evidence", action="append", default=[])
    parser.add_argument("--object-dir")
    args = parser.parse_args()

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    files = collect()
    source_manifest = {
        "schema": "bearboot-pqc-audit-v1",
        "git_revision": revision(),
        "files": [
            {"path": str(path), "size": len(data), "sha256": sha256(data)}
            for path, data in files
        ],
    }
    source_bytes = json.dumps(
        source_manifest, sort_keys=True, indent=2
    ).encode("utf-8") + b"\n"
    objects = object_manifest(Path(args.object_dir) if args.object_dir else None)
    object_bytes = json.dumps(
        objects, sort_keys=True, indent=2
    ).encode("utf-8") + b"\n"
    commands = (
        "make check\n"
        "make pqc-check\n"
        "make pqc-portability\n"
        "make pqc-bench\n"
        "make ports-hosted-check\n"
        "(cd SecureBox && make pqc-check)\n"
    ).encode("ascii")
    readme = (
        "BearBoot sovereign PQC audit packet\n"
        "===================================\n\n"
        "This archive contains source, public test vectors and normalized test\n"
        "evidence. Volatile timings, fuzz progress and temporary paths are\n"
        "removed so identical inputs produce identical archives. It contains\n"
        "no private keys and is not an independent audit or production\n"
        "qualification. See THREAT_MODEL.md and COMMANDS.txt.\n"
    ).encode("ascii")

    with output.open("wb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                add_bytes(archive, "README.txt", readme)
                add_bytes(archive, "THREAT_MODEL.md",
                          (ROOT / "docs/audit/pqc-threat-model.md").read_bytes())
                add_bytes(archive, "COMMANDS.txt", commands)
                add_bytes(archive, "source-manifest.json", source_bytes)
                add_bytes(archive, "object-manifest.json", object_bytes)
                for path, data in files:
                    add_bytes(archive, str(PurePosixPath("source") / path), data)
                for evidence_name in args.evidence:
                    evidence = Path(evidence_name)
                    add_bytes(
                        archive,
                        str(PurePosixPath("evidence") / evidence.name),
                        normalize_evidence(evidence.read_bytes()),
                    )
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())