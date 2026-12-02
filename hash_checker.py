#!/usr/bin/env python3
"""hash-checker: compute and verify file checksums (sha256 / md5 / sha1).

Stdlib only. Python 3.10+.

Usage:
    python hash_checker.py FILE [FILE ...]
    python hash_checker.py --algo md5 FILE
    python hash_checker.py --algo sha1 FILE
    python hash_checker.py --verify <hash> FILE
    python hash_checker.py --verify <hash> --algo md5 FILE

Exit codes:
    0  success / hash MATCH (verify mode)
    1  hash MISMATCH (verify mode)
    2  usage error, missing file, or unreadable file
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys

SUPPORTED_ALGOS = ("sha256", "md5", "sha1")
CHUNK_SIZE = 1024 * 1024  # 1 MiB: stream large files instead of loading them


def compute_hash(path: str, algo: str) -> str:
    """Return the hex digest of *path* using *algo*.

    Reads the file in chunks so arbitrarily large files work.
    Raises FileNotFoundError / IsADirectoryError / PermissionError / OSError
    on filesystem problems; the caller turns those into a clean message.
    """
    digest = hashlib.new(algo)
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def describe_error(path: str, exc: OSError) -> str:
    """Turn an OSError into a short, human-readable reason for *path*."""
    if isinstance(exc, FileNotFoundError):
        return "No such file"
    if isinstance(exc, IsADirectoryError):
        return "Is a directory"
    if isinstance(exc, PermissionError):
        return "Permission denied"
    return str(exc) or exc.__class__.__name__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hash_checker",
        description="Compute and verify file checksums (sha256 / md5 / sha1).",
    )
    parser.add_argument(
        "files",
        metavar="FILE",
        nargs="+",
        help="one or more files to hash",
    )
    parser.add_argument(
        "--algo",
        choices=SUPPORTED_ALGOS,
        default="sha256",
        help="hash algorithm (default: sha256)",
    )
    parser.add_argument(
        "--verify",
        metavar="HASH",
        default=None,
        help="expected hash (hex); verify the file against it instead of "
        "just printing the digest. Prints MATCH or MISMATCH and exits 0/1. "
        "Only valid with exactly one FILE.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    expected: str | None = None
    if args.verify is not None:
        if len(args.files) != 1:
            print(
                "error: --verify requires exactly one FILE",
                file=sys.stderr,
            )
            return 2
        expected = args.verify.strip().lower()
        if not expected:
            print("error: --verify value is empty", file=sys.stderr)
            return 2
        if not all(c in "0123456789abcdef" for c in expected):
            print(
                f"error: --verify value is not a valid hex hash: {args.verify!r}",
                file=sys.stderr,
            )
            return 2
        if len(expected) % 2 != 0:
            print(
                f"error: --verify hash has odd length ({len(expected)} hex "
                f"chars); a hex hash always has an even length",
                file=sys.stderr,
            )
            return 2
        expected_len = hashlib.new(args.algo).digest_size * 2
        if len(expected) != expected_len:
            print(
                f"error: --verify hash is {len(expected)} hex chars but "
                f"{args.algo} produces {expected_len}; wrong length "
                f"(wrong algorithm?)",
                file=sys.stderr,
            )
            return 2

    had_error = False
    for path in args.files:
        try:
            digest = compute_hash(path, args.algo)
        except OSError as exc:
            print(
                f"hash_checker: {path}: {describe_error(path, exc)}",
                file=sys.stderr,
            )
            had_error = True
            continue

        if expected is not None:
            if digest == expected:
                print(f"MATCH: {path} ({args.algo})")
                print(f"  {digest}")
                return 0
            print(f"MISMATCH: {path} ({args.algo})")
            print(f"  expected: {expected}")
            print(f"  actual:   {digest}")
            return 1

        print(f"{digest}  {path}")

    return 2 if had_error else 0


if __name__ == "__main__":
    sys.exit(main())
