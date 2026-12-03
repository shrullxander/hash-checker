#!/usr/bin/env python3
"""hash-checker: compute and verify file checksums (sha256 / md5 / sha1).

Stdlib only. Python 3.10+.

Usage:
    python hash_checker.py FILE [FILE ...]
    python hash_checker.py DIR [DIR ...]        # hash every file under DIR, recursively
    python hash_checker.py --algo md5 FILE
    python hash_checker.py --algo sha1 FILE
    python hash_checker.py --verify <hash> FILE
    python hash_checker.py --verify <hash> --algo md5 FILE

Directories given on the command line are walked recursively and every
regular file under them is hashed, one "<hash>  <path>" line per file,
sorted by path so output is deterministic. Symlinked directories inside
a walked tree are not followed, and non-regular files (FIFOs, sockets,
device nodes) and broken symlinks are skipped; each skipped entry is
reported on stderr and makes the exit code 2, so nothing is ever
skipped silently.

Exit codes:
    0  success / hash MATCH (verify mode)
    1  hash MISMATCH (verify mode)
    2  usage error, missing file, unreadable file, or skipped entry
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys

SUPPORTED_ALGOS = ("sha256", "md5", "sha1")
CHUNK_SIZE = 1024 * 1024  # 1 MiB: stream large files instead of loading them


class NotARegularFileError(OSError):
    """Raised when a path exists but is not a regular file.

    Covers FIFOs, sockets and device nodes. Hashing those is refused
    outright: opening a FIFO blocks until a writer appears, and a
    device such as /dev/zero feeds bytes forever, so the tool would
    hang instead of ever printing a hash.
    """


def compute_hash(path: str, algo: str) -> str:
    """Return the hex digest of *path* using *algo*.

    Reads the file in chunks so arbitrarily large files work.
    Only regular files are hashed: anything else (FIFO, socket,
    device node) raises NotARegularFileError instead of blocking
    forever on open/read. Raises FileNotFoundError / IsADirectoryError /
    PermissionError / OSError on filesystem problems; the caller turns
    those into a clean message.
    """
    mode = os.stat(path).st_mode  # follows symlinks
    if not stat.S_ISREG(mode):
        raise NotARegularFileError(f"Not a regular file: {path}")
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
    if isinstance(exc, NotARegularFileError):
        return "Not a regular file (FIFO, socket, or device node)"
    if isinstance(exc, FileNotFoundError):
        if os.path.islink(path):
            return "Broken symlink (target does not exist)"
        return "No such file"
    if isinstance(exc, IsADirectoryError):
        return "Is a directory"
    if isinstance(exc, PermissionError):
        return "Permission denied"
    return str(exc) or exc.__class__.__name__


def collect_files(paths: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Expand CLI *paths* into a sorted list of regular files to hash.

    Directories are walked recursively; plain files are taken as-is.
    A path given explicitly is followed through symlinks (a symlinked
    file hashes as its target; a symlinked directory is walked as its
    target).

    Returns (files, problems): *files* is sorted by path string so
    output is deterministic; *problems* lists (path, reason) for
    entries that were skipped — symlinked directories inside a walked
    tree (not followed, to avoid loops), non-regular files, broken
    symlinks, and directories that could not be listed. The caller
    reports each problem; nothing is skipped silently.
    """
    files: list[str] = []
    problems: list[tuple[str, str]] = []

    def on_walk_error(exc: OSError) -> None:
        name = getattr(exc, "filename", None) or "<unknown>"
        problems.append((name, describe_error(name, exc)))

    for path in paths:
        if os.path.isdir(path):
            # os.walk follows the top-level path itself (even if it is
            # a symlink to a directory) but, with followlinks=False,
            # never descends into symlinked directories found inside.
            for root, dirnames, filenames in os.walk(path, onerror=on_walk_error):
                dirnames.sort()
                for dirname in list(dirnames):
                    full = os.path.join(root, dirname)
                    if os.path.islink(full):
                        problems.append(
                            (full, "Symlinked directory (not followed)")
                        )
                        dirnames.remove(dirname)
                filenames.sort()
                for filename in filenames:
                    full = os.path.join(root, filename)
                    if os.path.islink(full) and not os.path.exists(full):
                        problems.append(
                            (full, "Broken symlink (target does not exist)")
                        )
                    elif not os.path.isfile(full):
                        problems.append(
                            (
                                full,
                                "Not a regular file (FIFO, socket, or device node)",
                            )
                        )
                    else:
                        files.append(full)
        else:
            files.append(path)

    files.sort()
    return files, problems


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hash_checker",
        description="Compute and verify file checksums (sha256 / md5 / sha1). "
        "Directories are hashed recursively.",
    )
    parser.add_argument(
        "files",
        metavar="PATH",
        nargs="+",
        help="one or more files or directories to hash; directories are "
        "walked recursively and every regular file under them is hashed "
        "(sorted by path)",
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
        "Only valid with exactly one FILE (not a directory).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.verify is not None:
        if len(args.files) != 1:
            print(
                "error: --verify requires exactly one FILE",
                file=sys.stderr,
            )
            return 2
        if os.path.isdir(args.files[0]):
            print(
                "error: --verify requires a single FILE, not a directory",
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

        # Verify mode hashes one file directly and never walks.
        path = args.files[0]
        try:
            digest = compute_hash(path, args.algo)
        except OSError as exc:
            print(
                f"hash_checker: {path}: {describe_error(path, exc)}",
                file=sys.stderr,
            )
            return 2
        if digest == expected:
            print(f"MATCH: {path} ({args.algo})")
            print(f"  {digest}")
            return 0
        print(f"MISMATCH: {path} ({args.algo})")
        print(f"  expected: {expected}")
        print(f"  actual:   {digest}")
        return 1

    files, problems = collect_files(args.files)

    had_error = False
    for path, reason in problems:
        print(f"hash_checker: {path}: {reason} (skipped)", file=sys.stderr)
        had_error = True

    for path in files:
        try:
            digest = compute_hash(path, args.algo)
        except OSError as exc:
            print(
                f"hash_checker: {path}: {describe_error(path, exc)}",
                file=sys.stderr,
            )
            had_error = True
            continue

        print(f"{digest}  {path}")

    return 2 if had_error else 0


if __name__ == "__main__":
    sys.exit(main())
