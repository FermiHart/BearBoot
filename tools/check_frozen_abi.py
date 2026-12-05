#!/usr/bin/env python3
"""Compare the frozen BBP v1.1 public ABI surface between two source trees.

The parser/builder/CRC implementations may be hardened. The public wire and
consumer ABI may not drift: bbp.h and bbp_osif.h are compared by preprocessed
declarations and BBP constants, not by source text, so comments and formatting
remain editable.
"""

import argparse
import difflib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import List, Optional, Sequence, Tuple


HEADERS = ("bbp.h", "bbp_osif.h")


def _compiler() -> str:
    return os.environ.get("CC", "cc")


def _preprocess(root: Path, header: str) -> Tuple[bytes, bytes]:
    include = root / "include"
    source = include / "bbp" / header
    common = [_compiler(), f"-I{include}", str(source)]
    declarations = subprocess.run(
        [common[0], "-E", "-P", *common[1:]],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    macro_dump = subprocess.run(
        [common[0], "-dM", "-E", *common[1:]],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    macros = b"\n".join(
        sorted(
            line for line in macro_dump.splitlines()
            if line.startswith(b"#define BBP_")
        )
    ) + b"\n"
    return declarations, macros


def compare_roots(base: Path, head: Path) -> List[str]:
    differences = []
    for header in HEADERS:
        base_decl, base_macros = _preprocess(base, header)
        head_decl, head_macros = _preprocess(head, header)
        for label, left, right in (
            ("declarations", base_decl, head_decl),
            ("constants", base_macros, head_macros),
        ):
            if left == right:
                continue
            diff = difflib.unified_diff(
                left.decode("utf-8", errors="replace").splitlines(),
                right.decode("utf-8", errors="replace").splitlines(),
                fromfile=f"base/{header} {label}",
                tofile=f"head/{header} {label}",
                lineterm="",
            )
            differences.append("\n".join(diff))
    return differences


def materialize_revision(revision: str, destination: Path) -> Path:
    archive = subprocess.run(
        ["git", "archive", revision, "include/bbp"],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        tar.extractall(destination)
    return destination


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    base = parser.add_mutually_exclusive_group(required=True)
    base.add_argument("--base-root", type=Path)
    base.add_argument("--base-rev")
    head = parser.add_mutually_exclusive_group(required=True)
    head.add_argument("--head-root", type=Path)
    head.add_argument("--head-rev")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory() as temporary:
        temporary_path = Path(temporary)
        base_root = args.base_root or materialize_revision(
            args.base_rev, temporary_path / "base"
        )
        head_root = args.head_root or materialize_revision(
            args.head_rev, temporary_path / "head"
        )
        try:
            differences = compare_roots(base_root, head_root)
        except subprocess.CalledProcessError as error:
            sys.stderr.write(error.stderr.decode("utf-8", errors="replace"))
            return 2

    if differences:
        print("FROZEN ABI CHANGED:")
        for difference in differences:
            print(difference)
        return 1
    print("OK: frozen BBP public ABI is unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())