#!/usr/bin/env python3
"""Normalize BBPC captures and differentially replay old/new BBP cores."""

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bbpctl  # noqa: E402


REPLAY_MAGIC = b"BBPRPL01"
REPLAY_HEADER_SIZE = 80
REPLAY_ENTRY_SIZE = 32
REPLAY_HEADER = struct.Struct("<8sIIIIQQQQQQQ")
REPLAY_ENTRY = struct.Struct("<QQQQ")
MAPPING_BASE = 0x10000000
MAX_REPLAY_FILE = 64 * 1024 * 1024


class ReplayError(Exception):
    """A capture cannot be normalized or a replay did not match."""


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _page_size() -> int:
    try:
        return int(os.sysconf("SC_PAGE_SIZE"))
    except (AttributeError, ValueError, OSError):
        return 4096


def normalize_capture(raw: bytes) -> Tuple[bytes, bytes, bytes, Dict[str, object]]:
    """Return (normalized_bbpc, replay_image, evidence, metadata).

    Normalization preserves tag order, IDs, sizes and non-HHDM payloads while
    moving physical links into a bounded host-replay window. HHDM is changed to
    identity because the host mapping is synthetic. Consequently the replay
    evidence is expected to match bbpctl on the normalized BBPC, not on the
    original capture. Original evidence must be recorded separately when it is
    available.
    """
    capture = bbpctl.parse_capture(raw)
    errors, tags, _ = bbpctl.validation(capture)
    if errors:
        raise ReplayError("capture is not valid: " + "; ".join(errors))

    page = _page_size()
    info_offset = page
    data_offset = _align(info_offset + bbpctl.INFO_SIZE, page)
    mapping_base = MAPPING_BASE

    placed = []
    cursor = data_offset
    for tag in tags:
        source_phys = mapping_base + cursor
        placed.append({
            "tag": tag,
            "source_phys": source_phys,
            "offset": cursor,
            "size": tag.tag_size,
        })
        cursor = _align(cursor + tag.tag_size, 8)
    mapping_size = _align(max(cursor, data_offset + 1), page)
    if mapping_size > MAX_REPLAY_FILE:
        raise ReplayError("normalized replay mapping exceeds 64 MiB")

    info = bytearray(capture.info)
    first_source = placed[0]["source_phys"] if placed else 0
    struct.pack_into("<Q", info, 120, first_source)
    bbpctl._pack_checksum(info, bbpctl.INFO_CHECKSUM_OFFSET)

    replay_tags = []
    for index, item in enumerate(placed):
        tag = item["tag"]
        payload = bytearray(tag.payload)
        next_source = placed[index + 1]["source_phys"] if index + 1 < len(placed) else 0
        struct.pack_into("<Q", payload, 16, next_source)
        if tag.tag_id == bbpctl.BBP_TAG_HHDM and len(payload) >= 40:
            payload[32:40] = b"\0" * 8
        bbpctl._pack_checksum(payload, bbpctl.TAG_CHECKSUM_OFFSET)
        replay_tags.append((item["source_phys"], bytes(payload)))

    info_phys = mapping_base + info_offset
    normalized = bbpctl.build_capture(bytes(info), info_phys, replay_tags)
    normalized_capture = bbpctl.parse_capture(normalized)
    normalized_errors, _, _ = bbpctl.validation(normalized_capture)
    if normalized_errors:
        raise ReplayError(
            "normalized capture failed validation: " + "; ".join(normalized_errors)
        )
    evidence, _, _ = bbpctl.evidence_bytes(normalized_capture)

    replay = bytearray(mapping_size)
    REPLAY_HEADER.pack_into(
        replay, 0, REPLAY_MAGIC, 1, REPLAY_HEADER_SIZE, len(placed),
        bbpctl.INFO_SIZE, info_phys, info_offset, mapping_base,
        mapping_size, mapping_size, REPLAY_HEADER_SIZE, 0,
    )
    replay[info_offset:info_offset + bbpctl.INFO_SIZE] = info
    for index, (item, (_, payload)) in enumerate(zip(placed, replay_tags)):
        REPLAY_ENTRY.pack_into(
            replay, REPLAY_HEADER_SIZE + index * REPLAY_ENTRY_SIZE,
            item["source_phys"], item["offset"], len(payload), 0,
        )
        replay[item["offset"]:item["offset"] + len(payload)] = payload

    metadata = {
        "schema": "bearboot-handoff-replay-v1",
        "mapping_base": f"0x{mapping_base:x}",
        "mapping_size": mapping_size,
        "info_phys": f"0x{info_phys:x}",
        "tag_count": len(placed),
        "tags": [
            {
                "tag_id": f"0x{item['tag'].tag_id:016x}",
                "tag_size": item["size"],
                "source_phys": f"0x{item['source_phys']:x}",
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
            }
            for item, (_, payload) in zip(placed, replay_tags)
        ],
        "normalized_capture_sha256": hashlib.sha256(normalized).hexdigest(),
        "evidence_sha256": hashlib.sha256(evidence).hexdigest(),
        "evidence_bytes": len(evidence),
    }
    return normalized, bytes(replay), evidence, metadata


def compile_replay(
    source_root: Path,
    output: Path,
    cc: str = "cc",
    source_name: str = "handoff_replay.c",
) -> None:
    root = Path(source_root)
    command = [
        cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-std=c11",
        f"-I{root / 'include'}", f"-I{root / 'kernel'}", f"-I{root / 'bootloader'}",
        str(Path(__file__).resolve().parents[1] / "tests" / source_name),
        str(root / "kernel" / "bbp_kernel.c"),
        str(root / "bootloader" / "bbp_build.c"),
        "-o", str(output),
    ]
    subprocess.run(command, check=True)


def compile_builder_replay(source_root: Path, output: Path, cc: str = "cc") -> None:
    compile_replay(source_root, output, cc, "handoff_builder_replay.c")


def extract_baseline(revision: str, destination: Path) -> Path:
    archive = subprocess.run(
        ["git", "archive", revision, "include", "kernel", "bootloader"],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    import io
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        tar.extractall(destination)
    return destination


def run_replay(
    binary: Path,
    replay_image: bytes,
    evidence_path: Path,
    timeout: float = 10.0,
) -> Dict[str, object]:
    image_path = evidence_path.with_suffix(".replay")
    image_path.write_bytes(replay_image)
    if evidence_path.exists():
        evidence_path.unlink()
    completed = subprocess.run(
        [str(binary), str(image_path), str(evidence_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "evidence": evidence_path.read_bytes() if evidence_path.exists() else None,
    }


def run_builder_replay(
    binary: Path,
    directory: Path,
    name: str,
    timeout: float = 10.0,
) -> Dict[str, object]:
    info_path = directory / f"{name}.info"
    arena_path = directory / f"{name}.arena"
    completed = subprocess.run(
        [str(binary), str(info_path), str(arena_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "info": info_path.read_bytes() if info_path.exists() else None,
        "arena": arena_path.read_bytes() if arena_path.exists() else None,
    }


def compare_builder(
    old_binary: Path,
    new_binary: Path,
    directory: Path,
    name: str = "builder",
) -> Dict[str, object]:
    old = run_builder_replay(old_binary, directory, f"{name}.old")
    new = run_builder_replay(new_binary, directory, f"{name}.new")
    match = (
        old["returncode"] == new["returncode"]
        and old["stdout"] == new["stdout"]
        and old["stderr"] == new["stderr"]
        and old["info"] == new["info"]
        and old["arena"] == new["arena"]
    )
    return {"name": name, "match": match, "old": old, "new": new}


def compare_capture(
    raw: bytes,
    old_binary: Path,
    new_binary: Path,
    directory: Path,
    name: str,
) -> Dict[str, object]:
    normalized, replay, expected_evidence, metadata = normalize_capture(raw)
    old = run_replay(old_binary, replay, directory / f"{name}.old.evidence")
    new = run_replay(new_binary, replay, directory / f"{name}.new.evidence")
    match = (
        old["returncode"] == new["returncode"]
        and old["stdout"] == new["stdout"]
        and old["stderr"] == new["stderr"]
        and old["evidence"] == new["evidence"]
    )
    return {
        "name": name,
        "match": match,
        "old": old,
        "new": new,
        "expected_evidence": expected_evidence,
        "new_matches_python": new["evidence"] == expected_evidence,
        "metadata": metadata,
        "normalized_capture": normalized,
    }


def _json_default(value):
    if isinstance(value, bytes):
        return {"hex": value.hex()}
    raise TypeError(type(value).__name__)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    normalize = commands.add_parser("normalize", help="write normalized BBPC/replay")
    normalize.add_argument("capture")
    normalize.add_argument("output_prefix")
    normalize.set_defaults(handler="normalize")

    compare = commands.add_parser("compare", help="compare old/new replay binaries")
    compare.add_argument("capture")
    compare.add_argument("old_binary")
    compare.add_argument("new_binary")
    compare.add_argument("output_dir")
    compare.set_defaults(handler="compare")

    args = parser.parse_args(argv)
    if args.handler == "normalize":
        raw = Path(args.capture).read_bytes()
        normalized, replay, evidence, metadata = normalize_capture(raw)
        prefix = Path(args.output_prefix)
        prefix.with_suffix(".normalized.bbpc").write_bytes(normalized)
        prefix.with_suffix(".replay").write_bytes(replay)
        prefix.with_suffix(".evidence").write_bytes(evidence)
        prefix.with_suffix(".json").write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n"
        )
        return 0

    directory = Path(args.output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    report = compare_capture(
        Path(args.capture).read_bytes(),
        Path(args.old_binary), Path(args.new_binary), directory,
        Path(args.capture).stem,
    )
    print(json.dumps(report, default=_json_default, indent=2, sort_keys=True))
    return 0 if report["match"] and report["new_matches_python"] else 1


if __name__ == "__main__":
    raise SystemExit(main())