#!/usr/bin/env python3
"""hash-checker: compute and verify file checksums (sha256 / sha512 / blake2b / md5 / sha1 / sha3_256 / sha3_512 / shake_128 / shake_256).

Stdlib only. Python 3.10+.

Usage:
    python hash_checker.py FILE [FILE ...]
    python hash_checker.py DIR [DIR ...]        # hash every file under DIR, recursively
    python hash_checker.py --algo md5 FILE
    python hash_checker.py --algo sha1 FILE
    python hash_checker.py --algo sha512 FILE
    python hash_checker.py --algo blake2b FILE
    python hash_checker.py --algo sha3_256 FILE
    python hash_checker.py --algo sha3_512 FILE
    python hash_checker.py --algo shake_128 FILE
    python hash_checker.py --algo shake_256 --digest-length 64 FILE
    python hash_checker.py --verify <hash> FILE
    python hash_checker.py --verify <hash> --algo md5 FILE
    python hash_checker.py --verify-all sha256:<hash> --verify-all md5:<hash> FILE
    python hash_checker.py --compare FILE1 FILE2
    python hash_checker.py --progress big.iso   # progress bar on stderr
    python hash_checker.py --compare --algo sha512 FILE1 FILE2
    python hash_checker.py --compare --hmac --key SECRET FILE1 FILE2
    python hash_checker.py --generate checksums.txt FILE [FILE ...]
    python hash_checker.py --generate checksums.txt --algo sha512 DIR
    python hash_checker.py --generate checksums.txt --exclude "*.log" DIR
    python hash_checker.py --manifest-json manifest.json DIR
    python hash_checker.py --manifest-json - FILE [FILE ...]   # JSON on stdout
    python hash_checker.py --generate checksums.txt --manifest-json manifest.json DIR
    python hash_checker.py --verify-manifest manifest.json
    python hash_checker.py --manifest-json - DIR | python hash_checker.py --verify-manifest -
    python hash_checker.py --diff-manifest old.json new.json
    python hash_checker.py --manifest-json - DIR | python hash_checker.py --diff-manifest old.json -
    python hash_checker.py --check checksums.txt
    python hash_checker.py --check checksums.txt --algo sha512
    python hash_checker.py --exclude "*.tmp" --exclude "build/**" DIR
    python hash_checker.py --min-size 1KB --max-size 10MB DIR
    python hash_checker.py --follow-symlinks DIR
    python hash_checker.py --hmac --key SECRET FILE
    python hash_checker.py --hmac --key-file key.txt --algo sha256 FILE
    python hash_checker.py --hmac --key-env MY_KEY FILE

shake_128 / shake_256 are extendable-output functions: their digest
length is chosen with --digest-length (bytes, default 32, 1-1024).
--verify and --check expect the same --digest-length the digest was
made with, so a shake digest of the wrong length is rejected the same
way a sha256 hash is rejected for --algo sha512. --verify-all checks
one file against several algorithms at once ("ALGO:<hex>" pairs, one
per algorithm); each pair is length-checked for its own algorithm, and
the run exits 0 only when every algorithm matches. --digest-length
applies to a shake pair even when --algo is left at its default: the
pairs name their own algorithms, so --algo does not gate it there.

--progress shows a per-file progress bar on stderr while hashing
(stdout stays clean, so checksum lines remain pipeable). It works in
every mode that hashes: plain, --verify, --verify-all, --compare,
--generate, --manifest-json, --verify-manifest, and --check.

--manifest-json PATH writes a JSON manifest of the hashed files
instead of printing checksum lines: a top-level object naming the
format, algorithm, HMAC mode, and shake digest length, plus a
"files" list with one {"path", "algorithm", "digest", "size"}
entry per file, in the same sorted order as the checksum lines.
There is deliberately no timestamp, so re-running over an unchanged
tree produces a byte-identical manifest. "--manifest-json -" prints
the JSON on stdout (and nothing else there) for piping into other
tools. It composes with recursive hashing, --exclude,
--min-size/--max-size, --follow-symlinks, --algo/--digest-length,
HMAC mode (the key itself is never written; only "hmac": true), and
--generate (both files are written from the same hashing pass —
except that "-" cannot combine with --generate, whose summary line
would corrupt the JSON). Like --generate, the manifest file itself
is never hashed even inside a walked directory, refusing to
overwrite it when it is the only input, an existing manifest is
overwritten atomically (temp file + rename, normal permissions),
and on any hashing error nothing is written or printed. It cannot
be combined with --verify, --verify-all, --compare, or --check,
which hash exactly the files they name.

--verify-manifest PATH reads a manifest --manifest-json wrote back
("-" reads it from stdin, so "--manifest-json - DIR" pipes straight
into it) and verifies every listed file, printing "<path>: OK" /
"<path>: FAILED" / "<path>: FAILED open or read" per file, exactly
like --check; paths are resolved relative to the current directory.
The manifest is authoritative: its "algorithm", shake
"digest_length", and "hmac" flag decide how files are re-hashed, so
neither --algo nor --digest-length needs repeating — giving one that
disagrees with the manifest is a usage error (exit 2), as is giving
an HMAC key for a plain manifest, or no key for an "hmac": true
manifest (the key itself is never in the manifest). A recorded
"size" that no longer matches also counts as FAILED. Unlike
--check's line-by-line tolerance, a malformed manifest (invalid
JSON, wrong "format", unsupported "version", unknown algorithm, a
digest of the wrong length, "count"/"total_size" disagreeing with
the entries, ...) is rejected whole with exit 2 before anything is
verified: a JSON document is either the manifest it claims to be or
it is not. An empty "files" list verifies nothing and exits 0, like
an empty checksum file. It cannot be combined with --verify,
--verify-all, --compare, --generate, --manifest-json, --check,
--exclude, --min-size/--max-size, --follow-symlinks, or PATH
arguments — the manifest is its argument.

--diff-manifest OLD NEW compares two manifests --manifest-json
wrote, without hashing anything: entries only in NEW are
"added", only in OLD are "removed", entries in both whose digest
(or recorded size) differs are "changed", and the rest are
"unchanged", each group sorted by path, with a summary line. One
side may be "-" to read that manifest from stdin (not both). Both
manifests are validated exactly as strictly as --verify-manifest
validates one — a malformed manifest on either side is exit 2
before anything is compared. A difference in the manifests
themselves (algorithm, shake digest_length, or the hmac flag) is
reported and counts as a difference, and a shared path then
counts as changed even if the digest text happened to match,
because digests from different algorithms / keys / lengths are
not comparable; "generated_by" is ignored, so a manifest written
by a newer version still diffs clean against an older one. Exit
0 when there are no differences, 1 when there are, 2 on a
malformed/unreadable manifest or a usage error. It cannot be
combined with any other mode or option that hashes, walks, or
writes (--verify, --verify-all, --compare, --generate,
--manifest-json, --verify-manifest, --check, --exclude,
--min-size/--max-size, --follow-symlinks, --algo,
--digest-length, HMAC key options, --progress, or PATH
arguments) — the two manifests are its arguments, and they
already record their algorithm and HMAC mode.

--compare hashes two files with the same algorithm (and the same key
in HMAC mode) and reports IDENTICAL or DIFFERENT with the digests;
it exits 0 when the digests match, 1 when they differ, 2 when a file
cannot be read. Comparing digests instead of bytes means the files
are never both loaded into memory, so it works on files of any size.

Directories given on the command line are walked recursively and every
regular file under them is hashed, one "<hash>  <path>" line per file,
sorted by path so output is deterministic. Symlinks inside a walked
tree — to files and to directories alike — are not followed by
default, and non-regular files (FIFOs, sockets, device nodes) and
broken symlinks are skipped; each skipped entry is reported on stderr
and makes the exit code 2, so nothing is ever skipped silently. A path
named explicitly on the command line is always followed through
symlinks, flag or no flag.

--follow-symlinks follows the symlinks inside a walked tree instead:
a symlinked file is hashed under the symlink's own path (listed even
when its target is also in the tree, so a checksum file covers both
paths), and a symlinked directory is descended into. A symlinked
directory pointing at one of its own ancestors is reported as a loop
and pruned rather than walked forever; a symlink to a FIFO, socket,
or device node is reported and never opened; a broken or self-looping
symlink is reported cleanly. It composes with --generate,
--manifest-json, --exclude, and --min-size/--max-size (a followed
symlink is judged by its target's size); it cannot be combined
with --check, --verify,
--verify-all, or --compare, which hash exactly the files they name
(and already follow a symlink named there).

HMAC mode (--hmac, or any --key / --key-file / --key-env option) computes
a keyed HMAC instead of a plain hash, using the same algorithm (default
sha256). The key is never printed, logged, or written to any file: it
only lives in memory while hashing. Prefer --key-file or --key-env over
--key, because a --key value shows up in shell history and process lists.

Filenames containing a backslash, a newline, or a carriage return are
escaped the way GNU sha256sum does it (backslash -> "\\\\", newline ->
"\\n", and the whole line is prefixed with "\\"), plus a carriage
return -> "\\r", which GNU does not escape: a raw CR in a checksum
line used to split the line on read (universal newlines) and break
the --generate/--check roundtrip for a filename containing one. With
the escaping the output stays one line per file and "sha256sum --check"
keeps working for the backslash/newline cases. --generate writes those
same lines to a checksum file instead of printing them; the output file
itself is never hashed, even when it sits inside a walked directory.

--exclude PATTERN (repeatable) skips files matching a glob while
walking directories: the pattern matches the file name ("*.log") or
the path relative to the walked directory ("sub/*.tmp"). Matching
is per path segment: "*" and "?" never cross "/", so "sub/*.tmp"
matches "sub/a.tmp" but not "sub/deep/b.tmp"; a whole "**" segment
matches zero or more segments, so "build/**" excludes everything
under build/ at any depth and "**/*.tmp" excludes .tmp files at
any depth. Excluded files are skipped silently (they are not
reported as problems) and the exclusion also applies to files named
explicitly. It composes with --generate and --manifest-json; it
cannot be combined with --check or --verify, which do not walk
directories.

--min-size / --max-size SIZE keep only files whose size is within
the given bounds (both bounds inclusive) while hashing directories
recursively; like --exclude, they also apply to files named
explicitly, and they compose with --generate and --manifest-json.
SIZE is a byte count, plain ("1024") or with a suffix: B,
KB/MB/GB/TB/PB (decimal, powers
of 1000) or KiB/MiB/GiB/TiB/PiB (binary, powers of 1024), optionally
with a decimal fraction ("1.5MB") as long as it lands on a whole
number of bytes. Unlike --exclude, size-filtered files are not
silent: the run reports how many were skipped on stderr, and if the
filter removes every file the run fails with exit code 2 instead of
printing nothing. They cannot be combined with --check, --verify,
--verify-all, or --compare, which hash exactly the files they name.

--check reads a checksum file back (the files --generate writes, or
any sha256sum-style file) and verifies every listed file, printing
"<path>: OK" / "<path>: FAILED" / "<path>: FAILED open or read" per
file. It accepts the two-space and one-space separators, the "*"
binary-mode marker, and "\\"-prefixed escaped names, and --algo
selects which digest length a line must have. Paths in the file are
resolved relative to the current directory, like GNU sha256sum.

Exit codes:
    0  success / hash MATCH (verify mode) / every algorithm MATCH
       (--verify-all) / all checksums OK (--check) / every manifest
       entry OK (--verify-manifest) / files IDENTICAL (--compare)
       / manifests identical (--diff-manifest)
    1  hash MISMATCH (verify mode) / any algorithm MISMATCH
       (--verify-all) / a checksum FAILED, a listed file
       could not be read, or a line was improperly formatted (--check)
       / a manifest entry FAILED or could not be read
       (--verify-manifest) / files DIFFERENT (--compare)
       / manifests differ (--diff-manifest)
    2  usage error, missing file, unreadable file, skipped entry,
       or a malformed / unreadable manifest (--verify-manifest,
       --diff-manifest)
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import errno
import fnmatch
from functools import lru_cache
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tempfile

SUPPORTED_ALGOS = (
    "sha256",
    "sha512",
    "blake2b",
    "md5",
    "sha1",
    "sha3_256",
    "sha3_512",
    "shake_128",
    "shake_256",
)
# Extendable-output functions: their digest length is chosen by the
# caller instead of fixed by the algorithm (hashlib reports a
# digest_size of 0 for them).
SHAKE_ALGOS = ("shake_128", "shake_256")
DEFAULT_DIGEST_LENGTH = 32  # bytes; same hex length as sha256
MAX_DIGEST_LENGTH = 1024  # bytes; a longer "digest" is not a digest
CHUNK_SIZE = 1024 * 1024  # 1 MiB: stream large files instead of loading them

__version__ = "1.15.0"


def expected_hex_length(algo: str, digest_length: int = DEFAULT_DIGEST_LENGTH) -> int:
    """Hex characters a digest of *algo* has (2 per digest byte).

    Fixed-output algorithms use their hashlib digest_size; the shake
    algorithms use the chosen --digest-length instead, because
    hashlib reports their digest_size as 0.
    """
    if algo in SHAKE_ALGOS:
        return digest_length * 2
    return hashlib.new(algo).digest_size * 2


class NotARegularFileError(OSError):
    """Raised when a path exists but is not a regular file.

    Covers FIFOs, sockets and device nodes. Hashing those is refused
    outright: opening a FIFO blocks until a writer appears, and a
    device such as /dev/zero feeds bytes forever, so the tool would
    hang instead of ever printing a hash.
    """


def _report_progress(path: str, done: int, total: int, stream) -> None:
    """One progress-bar update on *stream* (stderr by default).

    Carriage-return redraws while hashing; the 100% update ends with
    a newline so the next output starts on a fresh line. An empty
    file reports 100% immediately.
    """
    percent = 100.0 if total <= 0 else min(100.0, done * 100.0 / total)
    filled = int(percent / 100 * 30)
    bar = "#" * filled + "-" * (30 - filled)
    end = "\n" if percent >= 100.0 else ""
    print(f"\r{path}: [{bar}] {percent:5.1f}% ({done}/{total} bytes)",
          end=end, file=stream, flush=True)


def _hmac_shake_hexdigest(
    path: str, algo: str, key: bytes, digest_length: int,
    progress: bool = False, progress_stream=None,
) -> str:
    """HMAC over a shake algorithm, as a hex digest of *digest_length* bytes.

    The stdlib hmac module cannot drive shake: it calls digest() with
    no length, which shake rejects (and shake reports digest_size 0).
    So this is RFC 2104 HMAC by hand, treating "shake with output
    length N" as the fixed-output hash function: the key is hashed
    (to N bytes) when longer than the block size, then padded to the
    block size, and both the inner and outer hashes are read out at
    N bytes. shake_128's block size is 168 bytes, shake_256's is 136.
    """
    block_size = hashlib.new(algo).block_size
    hashed_key = key
    if len(hashed_key) > block_size:
        hashed_key = hashlib.new(algo, hashed_key).digest(digest_length)
    padded_key = hashed_key.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in padded_key)
    opad = bytes(b ^ 0x5C for b in padded_key)
    inner = hashlib.new(algo)
    inner.update(ipad)
    total = os.path.getsize(path) if progress else 0
    done = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            inner.update(chunk)
            if progress:
                done += len(chunk)
                _report_progress(path, done, total,
                                 progress_stream or sys.stderr)
    if progress and done == 0:
        _report_progress(path, 0, total, progress_stream or sys.stderr)
    outer = hashlib.new(algo)
    outer.update(opad)
    outer.update(inner.digest(digest_length))
    return outer.hexdigest(digest_length)


def compute_hash(
    path: str, algo: str, key: bytes | None = None,
    digest_length: int = DEFAULT_DIGEST_LENGTH,
    progress: bool = False, progress_stream=None,
) -> str:
    """Return the hex digest of *path* using *algo*.

    Reads the file in chunks so arbitrarily large files work.
    Only regular files are hashed: anything else (FIFO, socket,
    device node) raises NotARegularFileError instead of blocking
    forever on open/read. Raises FileNotFoundError / IsADirectoryError /
    PermissionError / OSError on filesystem problems; the caller turns
    those into a clean message.

    When *key* is given, an HMAC is computed instead of a plain hash
    (same algorithm, same digest length). The key is only used in
    memory and never written anywhere by this function.

    shake_128 / shake_256 are extendable-output functions, so their
    digest is read out at *digest_length* bytes (default 32); the
    other algorithms ignore *digest_length* and use their fixed size.
    """
    mode = os.stat(path).st_mode  # follows symlinks
    if not stat.S_ISREG(mode):
        raise NotARegularFileError(f"Not a regular file: {path}")
    if key is not None and algo in SHAKE_ALGOS:
        return _hmac_shake_hexdigest(
            path, algo, key, digest_length, progress, progress_stream)
    if key is None:
        digest = hashlib.new(algo)
    else:
        digest = hmac.new(key, digestmod=algo)
    total = os.path.getsize(path) if progress else 0
    done = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            if progress:
                done += len(chunk)
                _report_progress(path, done, total,
                                 progress_stream or sys.stderr)
    if progress and done == 0:
        _report_progress(path, 0, total, progress_stream or sys.stderr)
    if algo in SHAKE_ALGOS:
        return digest.hexdigest(digest_length)
    return digest.hexdigest()


class KeySourceError(ValueError):
    """Raised when the HMAC key cannot be obtained from its source.

    The message never contains the key itself, only which source
    failed and why, so keys can never leak through an error message.
    """


def load_key(args: argparse.Namespace) -> bytes | None:
    """Return the HMAC key for this run, or None for plain-hash mode.

    Exactly one key source may be given: --key (literal text), --key-file
    (raw bytes from a regular file), or --key-env (name of an environment
    variable). Giving any of them enables HMAC mode, as does --hmac.
    --hmac on its own still needs exactly one key source.

    Raises KeySourceError on a missing, empty, or ambiguous key source.
    """
    sources = [
        name
        for name in ("key", "key_file", "key_env")
        if getattr(args, name) is not None
    ]
    if args.hmac and not sources:
        raise KeySourceError(
            "--hmac requires a key: give exactly one of --key, "
            "--key-file, or --key-env"
        )
    if not sources:
        return None
    if len(sources) > 1:
        given = ", ".join("--" + s.replace("_", "-") for s in sources)
        raise KeySourceError(
            f"give exactly one key source, not several: {given}"
        )

    if args.key is not None:
        if not args.key:
            raise KeySourceError("--key must not be empty")
        return args.key.encode("utf-8")

    if args.key_file is not None:
        path = args.key_file
        mode = os.stat(path).st_mode  # follows symlinks; raises OSError
        if not stat.S_ISREG(mode):
            raise KeySourceError(
                f"--key-file {path!r} is not a regular file"
            )
        with open(path, "rb") as fh:
            key = fh.read()
        if not key:
            raise KeySourceError(f"--key-file {path!r} is empty")
        return key

    # --key-env: only the variable *name* is ever reported, never its value.
    name = args.key_env
    if not name:
        raise KeySourceError("--key-env must name an environment variable")
    value = os.environ.get(name)
    if value is None:
        raise KeySourceError(
            f"environment variable {name!r} is not set"
        )
    if not value:
        raise KeySourceError(
            f"environment variable {name!r} is empty"
        )
    return value.encode("utf-8")


def format_checksum_line(digest: str, path: str) -> str:
    """Format one "<digest>  <path>" output line, GNU sha256sum style.

    Filenames containing a backslash, a newline, or a carriage return
    are escaped (backslash -> "\\\\", newline -> "\\n", carriage return
    -> "\\r") and the whole line is prefixed with "\\", exactly like
    GNU coreutils does for backslash and newline. The carriage return
    is this tool's own extension: GNU leaves a raw CR in place, but
    this tool reads checksum files with universal newlines, so a raw
    CR split the line in two on read and a filename containing one
    could never round-trip through --generate/--check. Without the
    escaping, a newline in a filename splits the output into two
    lines and "sha256sum --check" rejects the result as improperly
    formatted. Plain filenames are emitted unchanged.
    """
    if "\\" in path or "\n" in path or "\r" in path:
        escaped = (
            path.replace("\\", "\\\\")
            .replace("\r", "\\r")
            .replace("\n", "\\n")
        )
        return f"\\{digest}  {escaped}"
    return f"{digest}  {path}"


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


def _glob_match(pattern: str, candidate: str) -> bool:
    """True when *candidate* matches the --exclude glob *pattern*.

    Both are "/"-separated paths, matched segment by segment: each
    pattern segment is an fnmatch glob for one candidate segment, so
    "*" and "?" never cross "/" — "sub/*.tmp" matches "sub/a.tmp"
    but not "sub/deep/b.tmp". A whole "**" segment matches zero or
    more candidate segments, so "build/**" matches everything under
    build/ at any depth and "**/*.tmp" matches .tmp files at any
    depth (including the top level, where "**" matches zero).
    """
    pattern_segments = pattern.split("/")
    candidate_segments = candidate.split("/")

    @lru_cache(maxsize=None)
    def match_from(pattern_index: int, candidate_index: int) -> bool:
        if pattern_index == len(pattern_segments):
            return candidate_index == len(candidate_segments)
        segment = pattern_segments[pattern_index]
        if segment == "**":
            return any(
                match_from(pattern_index + 1, skip_to)
                for skip_to in range(
                    candidate_index, len(candidate_segments) + 1)
            )
        return (
            candidate_index < len(candidate_segments)
            and fnmatch.fnmatch(
                candidate_segments[candidate_index], segment)
            and match_from(pattern_index + 1, candidate_index + 1)
        )

    return match_from(0, 0)


def _matches_exclude(path: str, rel: str, patterns: list[str]) -> bool:
    """True when *path* matches any --exclude glob.

    A pattern matches the file's base name ("*.log") or its path
    relative to the walked directory ("sub/*.tmp", always with "/"
    separators). Matching is per path segment (see _glob_match):
    "*" does not cross "/", so "sub/*.tmp" matches "sub/a.tmp" but
    not "sub/deep/b.tmp", while a "**" segment crosses segments
    ("build/**", "**/*.tmp"). This used to hand the whole path to
    fnmatch.fnmatch, whose "*" DOES cross "/" — "sub/*.tmp" silently
    excluded nested files too, contradicting the documented rule.
    """
    candidates = {os.path.basename(path), rel.replace(os.sep, "/")}
    return any(
        _glob_match(pattern, candidate)
        for candidate in candidates
        for pattern in patterns
    )


_SIZE_SUFFIXES = {
    "": 1, "b": 1,
    "kb": 1000, "mb": 1000 ** 2, "gb": 1000 ** 3,
    "tb": 1000 ** 4, "pb": 1000 ** 5,
    "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3,
    "tib": 1024 ** 4, "pib": 1024 ** 5,
}
_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?|\.\d+)\s*([a-zA-Z]{0,3})$")


def parse_size(text: str, option: str = "--min-size") -> int:
    """Parse a --min-size / --max-size value into a byte count.

    Accepts a plain byte count ("1024"), or a number with a suffix:
    B, KB/MB/GB/TB/PB (decimal, powers of 1000 — the same split the
    data units use elsewhere) or KiB/MiB/GiB/TiB/PiB (binary, powers
    of 1024). A decimal fraction is allowed ("1.5MB" = 1,500,000
    bytes) as long as the result is a whole number of bytes; the
    arithmetic is exact (Decimal), so "0.1KB" is exactly 100.
    Raises ValueError with a user-facing message for anything else:
    negative, empty, non-numeric, an unknown suffix, or a fraction
    of a byte.
    """
    match = _SIZE_RE.match(text.strip())
    if not match or match.group(2).lower() not in _SIZE_SUFFIXES:
        raise ValueError(
            f"{option} {text!r} is not a valid size (expected a "
            "non-negative byte count, optionally with a B, KB/MB/GB/"
            "TB/PB or KiB/MiB/GiB/TiB/PiB suffix, e.g. 1024, 512KB, "
            "1.5MB, 2GiB)"
        )
    number, suffix = match.groups()
    result = Decimal(number) * _SIZE_SUFFIXES[suffix.lower()]
    if result != result.to_integral_value():
        raise ValueError(
            f"{option} {text!r} is not a whole number of bytes"
        )
    return int(result)


def _within_size(path: str, min_size: int | None,
                 max_size: int | None) -> bool:
    """True when *path*'s size is within the (inclusive) bounds.

    A path that cannot be stat'ed, or is not a regular file, counts
    as within bounds: it stays in the list so the hashing step
    reports the real problem (missing file, FIFO, ...) instead of
    the size filter silently swallowing it.
    """
    if min_size is None and max_size is None:
        return True
    try:
        mode = os.stat(path).st_mode  # follows symlinks
    except OSError:
        return True
    if not stat.S_ISREG(mode):
        return True
    size = os.path.getsize(path)
    if min_size is not None and size < min_size:
        return False
    if max_size is not None and size > max_size:
        return False
    return True


def collect_files(
    paths: list[str], exclude: list[str] | None = None,
    min_size: int | None = None, max_size: int | None = None,
    follow_symlinks: bool = False,
) -> tuple[list[str], list[tuple[str, str]], int, int]:
    """Expand CLI *paths* into a sorted list of regular files to hash.

    Directories are walked recursively; plain files are taken as-is.
    A path given explicitly is followed through symlinks (a symlinked
    file hashes as its target; a symlinked directory is walked as its
    target), with or without *follow_symlinks* — naming a path is
    already the instruction to hash what it points at.

    Symlinks found *inside* a walked tree are a different matter.
    By default they are not followed: a symlinked file and a
    symlinked directory are both skipped and reported, so a tree
    cannot silently pull in files from outside itself. With
    *follow_symlinks* they are followed instead: a symlinked file is
    hashed under the symlink's own path (even when its target is
    also in the tree — both paths get a line, so a checksum file
    covers both), and a symlinked directory is descended into.
    A symlinked directory that points at one of its own ancestors
    would loop forever, so it is reported and pruned instead of
    descended; a symlink to a non-regular file (FIFO, socket, device
    node) is reported and never opened, and a broken or self-looping
    symlink is reported — following symlinks never hangs.

    Returns (files, problems, excluded, size_filtered): *files* is
    sorted by path
    string so output is deterministic, with duplicates removed — the
    same file given twice, or once directly and once inside a walked
    directory, is hashed once, not twice; *problems* lists (path,
    reason) for entries that were skipped — symlinks inside a walked
    tree (not followed, unless *follow_symlinks*), non-regular
    files, broken symlinks, and directories that could not be listed.
    The caller reports each problem; nothing is skipped silently.
    Overlapping roots (a directory and its own subdirectory, or the
    same directory twice) report each problem and count each
    filtered file only once, the same way the files themselves are
    hashed only once — they used to be reported/counted per root.
    *excluded* counts the files --exclude removed: an exclusion is a
    user request, not a problem, so excluded files are skipped
    silently and never appear in *problems*. *exclude* is a list of
    per-segment globs (see _glob_match: "*" never crosses "/", a
    "**" segment matches zero or more segments); each is matched
    against the file's base name and
    against its path relative to the walked directory (for a file
    named explicitly, the path as given on the command line). It
    also matches a symlinked directory's name, pruning it silently
    instead of reporting it as skipped.
    *size_filtered* counts the regular files --min-size / --max-size
    removed (bounds inclusive, applied to walked and explicitly
    named files alike, like --exclude; a followed symlink is judged
    by its target's size); the caller reports the
    count, so a size filter is never silent either.
    """
    # (path, via_symlink): via_symlink marks entries reached through
    # a symlink inside a walked tree (the symlink itself, or a file
    # under a followed symlinked directory). Those are listed per
    # path, not deduped against their target — see the docstring.
    files: list[tuple[str, bool]] = []
    problems: list[tuple[str, str]] = []
    # Excluded / size-filtered entries are counted by absolute path
    # so overlapping roots cannot count the same file twice.
    excluded_paths: set[str] = set()
    size_filtered_paths: set[str] = set()
    patterns = exclude or []

    def on_walk_error(exc: OSError) -> None:
        name = getattr(exc, "filename", None) or "<unknown>"
        problems.append((name, describe_error(name, exc)))

    def symlink_problem(full: str) -> str:
        """Reason a symlink cannot be followed: broken or looping."""
        try:
            os.stat(full)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return "Symlink loop (target cannot be resolved)"
        return "Broken symlink (target does not exist)"

    for path in paths:
        if os.path.isdir(path):
            # os.walk follows the top-level path itself (even if it is
            # a symlink to a directory). followlinks=True lets it
            # descend into symlinked directories found inside, but
            # only the ones kept below: dirnames is pruned in place
            # (topdown) before any descent, so a symlinked directory
            # is entered only when follow_symlinks is on and it does
            # not point at an ancestor. root_chain[root] is the tuple of
            # real paths from the walked root down to root, and
            # root_via_symlink[root] says whether root was reached
            # through a followed symlinked directory.
            root_chain: dict[str, tuple[str, ...]] = {
                path: (os.path.realpath(path),)
            }
            root_via_symlink: dict[str, bool] = {path: False}
            for root, dirnames, filenames in os.walk(
                    path, onerror=on_walk_error, followlinks=True):
                dirnames.sort()
                chain = root_chain.get(root, (os.path.realpath(root),))
                via_symlink = root_via_symlink.get(root, False)
                for dirname in list(dirnames):
                    full = os.path.join(root, dirname)
                    if os.path.islink(full):
                        if patterns and _matches_exclude(
                            full, os.path.relpath(full, path), patterns
                        ):
                            excluded_paths.add(os.path.abspath(full))
                            dirnames.remove(dirname)
                        elif not follow_symlinks:
                            problems.append(
                                (full, "Symlinked directory (not followed)")
                            )
                            dirnames.remove(dirname)
                        elif os.path.realpath(full) in chain:
                            # Points at an ancestor (or itself):
                            # descending would walk the same tree
                            # forever, so report and prune it.
                            problems.append(
                                (full, "Symlinked directory loop "
                                       "(not followed)")
                            )
                            dirnames.remove(dirname)
                        else:
                            root_chain[full] = chain + (
                                os.path.realpath(full),)
                            root_via_symlink[full] = True
                    else:
                        root_chain[full] = chain + (
                            os.path.realpath(full),)
                        root_via_symlink[full] = via_symlink
                filenames.sort()
                for filename in filenames:
                    full = os.path.join(root, filename)
                    if patterns and _matches_exclude(
                        full, os.path.relpath(full, path), patterns
                    ):
                        excluded_paths.add(os.path.abspath(full))
                    elif os.path.islink(full) and not os.path.exists(full):
                        problems.append((full, symlink_problem(full)))
                    elif os.path.islink(full) and not follow_symlinks:
                        problems.append(
                            (full, "Symlinked file (not followed)")
                        )
                    elif not os.path.isfile(full):
                        problems.append(
                            (
                                full,
                                "Not a regular file (FIFO, socket, or device node)",
                            )
                        )
                    elif not _within_size(full, min_size, max_size):
                        size_filtered_paths.add(os.path.abspath(full))
                    else:
                        files.append(
                            (full, via_symlink or os.path.islink(full)))
        elif patterns and _matches_exclude(path, path, patterns):
            excluded_paths.add(os.path.abspath(path))
        elif not _within_size(path, min_size, max_size):
            size_filtered_paths.add(os.path.abspath(path))
        else:
            files.append((path, False))

    files.sort(key=lambda item: item[0])
    # The same path can reach the list twice: given explicitly twice,
    # or once directly and once inside a walked directory. Hashing it
    # twice prints a duplicate line and doubles the work, so dedupe.
    # Dedupe by real path, not by spelling: "a.txt" and "./a.txt" are
    # the same file and used to be hashed twice. The first (sorted)
    # spelling is the one printed. Entries reached through a followed
    # symlink are the exception: the symlink's own path is a distinct
    # directory entry a checksum file should cover, so it is listed
    # even when its target is listed too — only an exact repeat of
    # the same path is deduped for those.
    seen_paths: set[str] = set()
    seen_real: set[str] = set()
    unique: list[str] = []
    for path, via_symlink in files:
        absolute = os.path.abspath(path)
        if absolute in seen_paths:
            continue
        seen_paths.add(absolute)
        if not via_symlink:
            key = os.path.realpath(path)
            if key in seen_real:
                continue
            seen_real.add(key)
        unique.append(path)
    # Overlapping roots walk the same subtree twice, so the same
    # skipped entry used to be reported once per root. Report each
    # (path, reason) once, keeping the first spelling seen.
    seen_problems: set[tuple[str, str]] = set()
    unique_problems: list[tuple[str, str]] = []
    for problem_path, reason in problems:
        key = (os.path.abspath(problem_path), reason)
        if key in seen_problems:
            continue
        seen_problems.add(key)
        unique_problems.append((problem_path, reason))
    return (unique, unique_problems,
            len(excluded_paths), len(size_filtered_paths))


def _target_mode(path: str) -> int:
    """File mode for a file written by --generate.

    tempfile.mkstemp() creates its temp file with mode 0600, so a
    checksum file written through it used to end up owner-only even
    when the umask allows group/other read — a checksum file meant to
    be shared or checked by someone else was unreadable to them.
    Keep the mode of a file being overwritten, and otherwise honour
    the umask (0666 & ~umask) the way a plain open() would.
    """
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        current_umask = os.umask(0)
        os.umask(current_umask)
        return 0o666 & ~current_umask


def write_text_file(path: str, text: str) -> None:
    """Write *text* to *path*, atomically (temp file + os.replace).

    Raises OSError on failure; a failed write never leaves a partial
    file behind, so a stale or half-written file can never be
    mistaken for a complete one. An existing file is overwritten,
    keeping its mode (see _target_mode).
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_name = tempfile.mkstemp(prefix=".hash-checker-", dir=directory)
    try:
        # surrogateescape: a filename can hold bytes that are not
        # valid UTF-8 (e.g. latin-1 bytes on a Unix filesystem).
        # Writing with strict UTF-8 used to crash here with an
        # uncaught UnicodeEncodeError traceback; surrogateescape
        # writes those bytes back unchanged, so the file round-trips
        # through --check byte-for-byte.
        with os.fdopen(
            fd, "w", encoding="utf-8", errors="surrogateescape", newline="\n"
        ) as fh:
            fh.write(text)
        os.chmod(tmp_name, _target_mode(path))
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_checksum_file(path: str, lines: list[str]) -> None:
    """Write checksum lines to *path*, atomically (see write_text_file)."""
    write_text_file(path, "".join(line + "\n" for line in lines))


def _output_write_problem(path: str) -> str | None:
    """Why writing an output file to *path* would fail, or None.

    Checked before any output is written when --generate and
    --manifest-json are combined, so one bad path cannot leave the
    other file freshly written by a run that then failed. Only the
    statically knowable problems are covered (the path is a
    directory or another non-regular file, its parent directory
    does not exist); permission and disk errors still surface from
    the write itself.
    """
    if os.path.isdir(path):
        return "Is a directory"
    try:
        mode = os.stat(path).st_mode  # follows symlinks
    except OSError:
        mode = None  # does not exist yet: the normal case
    if mode is not None and not stat.S_ISREG(mode):
        # The write is an atomic temp-file + os.replace, so naming
        # an existing FIFO, socket, or device node used to replace
        # that node with a regular file — "--generate /dev/null
        # FILE" destroyed /dev/null (where permissions allowed)
        # and reported success. Refuse, like every other path this
        # tool opens. A symlink to a regular file is fine (the link
        # itself is replaced); a symlink to a non-regular file is
        # refused too, since the user named that target.
        return "Not a regular file (FIFO, socket, or device node)"
    parent = os.path.dirname(os.path.abspath(path)) or "."
    if not os.path.isdir(parent):
        return f"parent directory does not exist: {parent}"
    return None


def build_manifest(
    entries: list[tuple[str, str, int]],
    algo: str,
    hmac_mode: bool = False,
    digest_length: int = DEFAULT_DIGEST_LENGTH,
) -> dict:
    """Build the --manifest-json document for hashed *entries*.

    *entries* is a list of (path, digest, size) in hashing order
    (sorted by path). The document names the format and its version,
    the algorithm, whether the digests are HMACs (never the key),
    and the shake digest length (null for fixed-output algorithms),
    then one {"path", "algorithm", "digest", "size"} object per
    file. There is deliberately no timestamp: re-running over an
    unchanged tree produces a byte-identical manifest, so manifests
    can be diffed and committed.
    """
    return {
        "format": "hash-checker-manifest",
        "version": 1,
        "generated_by": f"hash_checker {__version__}",
        "algorithm": algo,
        "hmac": hmac_mode,
        "digest_length": (
            digest_length if algo in SHAKE_ALGOS else None
        ),
        "count": len(entries),
        "total_size": sum(size for _path, _digest, size in entries),
        "files": [
            {
                "path": path,
                "algorithm": algo,
                "digest": digest,
                "size": size,
            }
            for path, digest, size in entries
        ],
    }


def manifest_json_text(
    entries: list[tuple[str, str, int]],
    algo: str,
    hmac_mode: bool = False,
    digest_length: int = DEFAULT_DIGEST_LENGTH,
) -> str:
    """Serialize build_manifest() as indented JSON text.

    ensure_ascii keeps the output pure ASCII, hence valid JSON for
    any parser: a filename holding bytes that are not valid UTF-8
    is written as a "\\udcXX" escape, which Python's json.loads
    reads back as the same surrogateescape string, so the original
    filename bytes round-trip; other parsers still see valid JSON.
    """
    manifest = build_manifest(entries, algo, hmac_mode, digest_length)
    return json.dumps(manifest, indent=2, ensure_ascii=True) + "\n"


class ManifestError(ValueError):
    """Raised when a --verify-manifest document cannot be used.

    Covers an unreadable or non-regular manifest file and every
    way the JSON can fail to be a hash-checker manifest (invalid
    JSON, wrong format, unsupported version, unknown algorithm,
    inconsistent entries). The message is user-facing and never
    contains an HMAC key; the caller reports it and exits 2.
    """


def _is_manifest_int(value: object) -> bool:
    """True for a JSON integer (bool is an int subclass: exclude it)."""
    return isinstance(value, int) and not isinstance(value, bool)


def load_manifest(
    path: str,
) -> tuple[str, bool, int, list[tuple[str, str, int | None]]]:
    """Read and validate the manifest at *path* ("-" means stdin).

    Returns (algorithm, hmac_mode, digest_length, entries), where
    entries is a list of (path, digest, size-or-None) in manifest
    order, digests normalised to lowercase. Raises ManifestError
    with a user-facing message on any problem; nothing is verified
    from a manifest that fails validation.

    The core schema --manifest-json writes is required ("format",
    "version", "algorithm", "hmac", "files", plus "digest_length"
    for the shake algorithms); "count" and "total_size" are
    checked against the entries when present, an entry's
    "algorithm" must agree with the top level when present, and
    unknown extra keys are ignored so a newer manifest stays
    readable. A recorded "size" is optional per entry. A path may
    appear only once: --manifest-json never writes a duplicate
    (collect_files dedupes), and a hand-written manifest listing
    one path twice — worst case with two different digests, so
    --verify-manifest printed both "a.txt: OK" and "a.txt:
    FAILED" for the same file — is malformed, not two opinions.
    """
    display = "stdin" if path == "-" else path
    if path == "-":
        buffer = getattr(sys.stdin, "buffer", None)
        try:
            raw = (buffer.read() if buffer is not None
                   else sys.stdin.read().encode(
                       "utf-8", errors="surrogateescape"))
        except OSError as exc:
            raise ManifestError(
                f"cannot read manifest from stdin: {exc}") from exc
    else:
        try:
            # Only a regular file is ever read as a manifest, the
            # same guard --check has: opening a FIFO would block
            # until a writer appeared and /dev/zero would feed
            # bytes forever. "-" above is the way to pipe one in.
            mode = os.stat(path).st_mode  # follows symlinks
        except OSError as exc:
            raise ManifestError(
                f"cannot read {path}: {exc}") from exc
        if stat.S_ISDIR(mode):
            raise ManifestError(f"{path}: Is a directory")
        if not stat.S_ISREG(mode):
            raise ManifestError(
                f"{path}: Not a regular file "
                "(FIFO, socket, or device node)")
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise ManifestError(
                f"cannot read {path}: {exc}") from exc
    try:
        # surrogateescape mirrors manifest_json_text: a "\udcXX"
        # escape in the JSON reads back as the exact filename
        # string, and hand-written UTF-8 paths decode normally.
        document = json.loads(raw.decode("utf-8", errors="surrogateescape"))
    except json.JSONDecodeError as exc:
        raise ManifestError(
            f"{display}: malformed manifest: invalid JSON "
            f"({exc.msg} at line {exc.lineno} column {exc.colno})"
        ) from exc

    def malformed(reason: str) -> ManifestError:
        return ManifestError(f"{display}: malformed manifest: {reason}")

    if not isinstance(document, dict):
        raise malformed("top level must be a JSON object")
    if document.get("format") != "hash-checker-manifest":
        raise malformed(
            f"\"format\" is {document.get('format')!r}, expected "
            "'hash-checker-manifest'")
    version = document.get("version")
    if not _is_manifest_int(version) or version != 1:
        raise malformed(
            f"unsupported \"version\" {version!r} (expected 1)")
    algo = document.get("algorithm")
    if algo not in SUPPORTED_ALGOS:
        raise malformed(
            f"unknown algorithm {algo!r} "
            f"(supported: {', '.join(SUPPORTED_ALGOS)})")
    hmac_mode = document.get("hmac")
    if not isinstance(hmac_mode, bool):
        raise malformed("\"hmac\" must be true or false")
    digest_length = document.get("digest_length")
    if algo in SHAKE_ALGOS:
        if (not _is_manifest_int(digest_length)
                or not 1 <= digest_length <= MAX_DIGEST_LENGTH):
            raise malformed(
                f"\"digest_length\" must be an integer between 1 and "
                f"{MAX_DIGEST_LENGTH} for {algo}, not "
                f"{digest_length!r}")
    elif digest_length is not None:
        raise malformed(
            f"\"digest_length\" must be null for {algo} (a "
            f"fixed-output algorithm), not {digest_length!r}")
    else:
        digest_length = DEFAULT_DIGEST_LENGTH
    files = document.get("files")
    if not isinstance(files, list):
        raise malformed("\"files\" must be a list")
    count = document.get("count")
    if count is not None and (
            not _is_manifest_int(count) or count != len(files)):
        raise malformed(
            f"\"count\" is {count!r} but \"files\" has "
            f"{len(files)} entr{'y' if len(files) == 1 else 'ies'}")

    expected_len = expected_hex_length(algo, digest_length)
    entries: list[tuple[str, str, int | None]] = []
    seen_paths: set[str] = set()
    for index, entry in enumerate(files, start=1):
        where = f"\"files\" entry {index}"
        if not isinstance(entry, dict):
            raise malformed(f"{where} must be a JSON object")
        entry_algo = entry.get("algorithm", algo)
        if entry_algo != algo:
            raise malformed(
                f"{where} has algorithm {entry_algo!r}, expected "
                f"the manifest algorithm {algo!r}")
        file_path = entry.get("path")
        if not isinstance(file_path, str) or not file_path:
            raise malformed(f"{where} has no non-empty \"path\"")
        if file_path in seen_paths:
            raise malformed(
                f"{where} duplicates the path {file_path!r}; "
                "a manifest lists each path once")
        seen_paths.add(file_path)
        digest = entry.get("digest")
        if not isinstance(digest, str):
            raise malformed(f"{where} has no \"digest\"")
        digest = digest.strip().lower()
        if (len(digest) != expected_len
                or not all(c in "0123456789abcdef" for c in digest)):
            raise malformed(
                f"{where} digest is not {expected_len} hex chars "
                f"as {algo} produces")
        size = entry.get("size")
        if size is not None and (
                not _is_manifest_int(size) or size < 0):
            raise malformed(
                f"{where} \"size\" must be a non-negative integer, "
                f"not {size!r}")
        entries.append((file_path, digest, size))
    total_size = document.get("total_size")
    if total_size is not None:
        if not _is_manifest_int(total_size) or total_size < 0:
            raise malformed(
                f"\"total_size\" must be a non-negative integer, "
                f"not {total_size!r}")
        if any(size is None for _p, _d, size in entries):
            raise malformed(
                "\"total_size\" is present but an entry has no "
                "\"size\" to check it against")
        if total_size != sum(size for _p, _d, size in entries
                             if size is not None):
            raise malformed(
                f"\"total_size\" is {total_size} but the entry "
                "sizes do not add up to it")
    return algo, hmac_mode, digest_length, entries


def verify_manifest(
    path: str,
    key: bytes | None = None,
    cli_algo: str | None = None,
    cli_digest_length: int | None = None,
    progress: bool = False,
) -> int:
    """Verify every entry of the manifest at *path* ("-" = stdin).

    Prints "<path>: OK" / "<path>: FAILED" / "<path>: FAILED open
    or read" per listed file on stdout (paths resolved relative to
    the current directory, like --check) and returns 0 when every
    entry matched, 1 when any entry failed or could not be read,
    2 when the manifest itself is unreadable or malformed, or the
    command line disagrees with it. The manifest decides the
    algorithm, shake digest length, and HMAC mode; *cli_algo* /
    *cli_digest_length* are only accepted when they repeat what
    the manifest already says, a key is required exactly when the
    manifest says "hmac": true, and a recorded size that no longer
    matches counts as FAILED even if the digest were to match.
    """
    try:
        algo, hmac_mode, digest_length, entries = load_manifest(path)
    except ManifestError as exc:
        print(f"error: --verify-manifest: {exc}", file=sys.stderr)
        return 2
    if cli_algo is not None and cli_algo != algo:
        print(
            f"error: --algo {cli_algo} does not match the manifest "
            f"algorithm {algo}; the manifest decides how its files "
            "are verified (drop --algo, or repeat the manifest's)",
            file=sys.stderr,
        )
        return 2
    if cli_digest_length is not None:
        if algo not in SHAKE_ALGOS:
            print(
                "error: --digest-length only applies to shake_128 / "
                f"shake_256, but the manifest algorithm is {algo}",
                file=sys.stderr,
            )
            return 2
        if cli_digest_length != digest_length:
            print(
                f"error: --digest-length {cli_digest_length} does "
                f"not match the manifest digest_length "
                f"{digest_length}; the manifest decides how its "
                "files are verified (drop --digest-length, or "
                "repeat the manifest's)",
                file=sys.stderr,
            )
            return 2
    if hmac_mode and key is None:
        print(
            "error: --verify-manifest: the manifest was made in "
            "HMAC mode (\"hmac\": true) but no key was given; give "
            "the key with --key, --key-file, or --key-env (the key "
            "itself is never in the manifest)",
            file=sys.stderr,
        )
        return 2
    if not hmac_mode and key is not None:
        print(
            "error: --verify-manifest: the manifest was not made "
            "in HMAC mode (\"hmac\": false) but a key was given; "
            "drop --hmac/--key/--key-file/--key-env, or verify an "
            "HMAC manifest with its key",
            file=sys.stderr,
        )
        return 2
    failed = missing = 0
    for file_path, digest, size in entries:
        try:
            actual_size = (os.path.getsize(file_path)
                           if size is not None else None)
            actual = compute_hash(file_path, algo, key, digest_length,
                                  progress=progress)
        except OSError:
            print(f"{file_path}: FAILED open or read")
            missing += 1
            continue
        if (hmac.compare_digest(actual, digest)
                and (size is None or actual_size == size)):
            print(f"{file_path}: OK")
        else:
            print(f"{file_path}: FAILED")
            failed += 1
    if failed:
        print(
            f"hash_checker: WARNING: {failed} computed checksum(s) "
            "did NOT match",
            file=sys.stderr,
        )
    if missing:
        print(
            f"hash_checker: WARNING: {missing} listed file(s) could "
            "not be read",
            file=sys.stderr,
        )
    return 1 if (failed or missing) else 0


def _manifest_label(algo: str, hmac_mode: bool,
                    digest_length: int) -> str:
    """Short label for a manifest's digest kind, e.g. "hmac-sha256"
    or "shake_256-48" — the same label style --compare prints."""
    label = f"hmac-{algo}" if hmac_mode else algo
    if algo in SHAKE_ALGOS:
        label += f"-{digest_length}"
    return label


def diff_manifests(old_path: str, new_path: str) -> int:
    """Compare two manifests; print added/removed/changed/unchanged.

    Both sides are read and validated with load_manifest() — the
    same strict schema --verify-manifest enforces — so a malformed
    or unreadable manifest on either side returns 2 before
    anything is compared ("-" reads that side from stdin; main()
    rejects "-" for both). Nothing is hashed: the recorded
    digests are compared as recorded.

    Entries only in the new manifest are "added", only in the old
    are "removed", entries in both whose digest or recorded size
    differs are "changed" (with both digests/sizes shown), and
    the rest are "unchanged"; each group is sorted by path and a
    summary line ends the report. A size recorded on one side
    only also counts as changed — the manifests do not record the
    same thing about that file. If the manifests themselves
    differ in algorithm, shake digest_length, or the hmac flag,
    that is reported first and counts as a difference, and every
    shared path counts as changed even if its digest text happens
    to match: digests from different algorithms, keys, or lengths
    are not comparable, so calling them unchanged would be a lie.
    "generated_by" (and the derived "count"/"total_size") are not
    compared, so re-generating an unchanged tree with a newer
    version diffs clean. Returns 0 when there are no differences,
    1 when there are, 2 when a manifest cannot be used.
    """
    try:
        old_algo, old_hmac, old_length, old_entries = load_manifest(
            old_path)
        new_algo, new_hmac, new_length, new_entries = load_manifest(
            new_path)
    except ManifestError as exc:
        print(f"error: --diff-manifest: {exc}", file=sys.stderr)
        return 2
    old_by_path = {path: (digest, size)
                   for path, digest, size in old_entries}
    new_by_path = {path: (digest, size)
                   for path, digest, size in new_entries}

    metadata_diffs: list[str] = []
    if old_algo != new_algo:
        metadata_diffs.append(
            f"algorithm: {old_algo} -> {new_algo}")
    if old_hmac != new_hmac:
        metadata_diffs.append(
            "hmac: {} -> {}".format(
                "true" if old_hmac else "false",
                "true" if new_hmac else "false"))
    # digest_length is only meaningful for shake; load_manifest
    # already forces it to the default for fixed-output algorithms,
    # and an algorithm change is reported above, so comparing the
    # lengths directly never double-reports a shake->fixed change
    # whose recorded length equals the default — but a shake
    # manifest at length 48 against sha256 would report both, so
    # only compare lengths when both sides are shake.
    if (old_algo in SHAKE_ALGOS and new_algo in SHAKE_ALGOS
            and old_length != new_length):
        metadata_diffs.append(
            f"digest_length: {old_length} -> {new_length}")
    comparable = not metadata_diffs

    added = sorted(new_by_path.keys() - old_by_path.keys())
    removed = sorted(old_by_path.keys() - new_by_path.keys())
    changed: list[str] = []
    unchanged: list[str] = []
    for path in sorted(old_by_path.keys() & new_by_path.keys()):
        if comparable and old_by_path[path] == new_by_path[path]:
            unchanged.append(path)
        else:
            changed.append(path)

    def size_text(size: int | None) -> str:
        return "size not recorded" if size is None else f"{size} bytes"

    for diff in metadata_diffs:
        print(diff)
    for path in added:
        digest, size = new_by_path[path]
        print(f"added: {path} ({size_text(size)})")
    for path in removed:
        digest, size = old_by_path[path]
        print(f"removed: {path} ({size_text(size)})")
    old_label = _manifest_label(old_algo, old_hmac, old_length)
    new_label = _manifest_label(new_algo, new_hmac, new_length)
    for path in changed:
        old_digest, old_size = old_by_path[path]
        new_digest, new_size = new_by_path[path]
        print(f"changed: {path}")
        print(f"  old: {old_label}:{old_digest} ({size_text(old_size)})")
        print(f"  new: {new_label}:{new_digest} ({size_text(new_size)})")
    for path in unchanged:
        print(f"unchanged: {path}")
    print(f"summary: {len(added)} added, {len(removed)} removed, "
          f"{len(changed)} changed, {len(unchanged)} unchanged")
    if metadata_diffs or added or removed or changed:
        return 1
    print("manifests are identical")
    return 0


# One "<hex>  <path>" line: the digest, then the separator, then the
# path (which may itself contain spaces). The separator is exactly one
# blank plus an optional "*" binary-mode marker plus one more blank
# for the two-space form — never a run of blanks. A greedy "[ \t]+"
# used to eat the leading blanks of a filename that itself starts
# with a space or a tab, so "--check" looked for "foo.txt" when the
# file was really " foo.txt" and reported "FAILED open or read", even
# though GNU sha256sum --check accepts the same line. Consuming the
# separator character-by-character keeps a leading blank in the
# filename. (A one-space separator in front of a tab-leading filename
# stays ambiguous — the tab is read as the second separator blank —
# exactly like GNU, which also consumes two characters there.)
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]+)[ \t](\*?)[ \t]?(.*)$")


def unescape_checksum_path(escaped: str) -> str:
    """Undo GNU sha256sum filename escaping: "\\\\" -> "\\", "\\n" ->
    newline, "\\r" -> carriage return.

    Only those three escapes are undone; any other backslash is left
    alone, so a name that legitimately ends in a backslash followed by
    some other character is not mangled.
    """
    out: list[str] = []
    i = 0
    while i < len(escaped):
        char = escaped[i]
        if char == "\\" and i + 1 < len(escaped) and escaped[i + 1] in (
            "\\", "n", "r",
        ):
            nxt = escaped[i + 1]
            out.append("\n" if nxt == "n" else "\r" if nxt == "r" else "\\")
            i += 2
        else:
            out.append(char)
            i += 1
    return "".join(out)


def parse_checksum_line(line: str) -> tuple[str, str] | None:
    """Parse one checksum-file line into (digest, path), or None.

    Accepts the two-space and one-space separators, the "*" binary-mode
    marker, and "\\"-prefixed escaped names (backslash -> "\\\\",
    newline -> "\\n", carriage return -> "\\r", exactly like
    format_checksum_line() writes them).
    A filename that starts with a space or a tab is kept intact: the
    separator is consumed character-by-character, not as a run of
    blanks, so the name's own leading blank is never eaten.
    Returns None for a line that is not a well-formed checksum line;
    blank lines are the caller's job to skip before calling this.
    """
    text = line.rstrip("\n")
    escaped = text.startswith("\\")
    if escaped:
        text = text[1:]
    match = CHECKSUM_LINE_RE.match(text)
    if not match:
        return None
    digest, _binary_marker, path = match.groups()
    if not path:
        return None
    if escaped:
        path = unescape_checksum_path(path)
    return digest.lower(), path


def check_checksums(
    path: str,
    algo: str,
    key: bytes | None = None,
    digest_length: int = DEFAULT_DIGEST_LENGTH,
    progress: bool = False,
) -> int:
    """Verify every entry of the checksum file at *path*.

    Prints "<path>: OK" / "<path>: FAILED" / "<path>: FAILED open or
    read" per listed file on stdout, warnings for improperly formatted
    lines on stderr, and returns 0 when every listed file matched, 1
    when any file failed, could not be read, or any line was improperly
    formatted, 2 when the checksum file itself cannot be read. An
    empty checksum file checks nothing and returns 0, like GNU
    sha256sum --check. In HMAC mode the expected value is the HMAC hex
    digest, computed with the same key as --generate wrote. For the
    shake algorithms the expected digest length is --digest-length
    (default 32 bytes), so a file generated with --digest-length 64
    must be checked with the same value.
    """
    try:
        # Only a regular file is ever read as a checksum file. Opening
        # a FIFO here used to block until a writer appeared, and
        # opening /dev/zero fed bytes forever while readlines() grew
        # without bound — the same hang the hashed-file checks refuse
        # outright, but this path never had the guard.
        mode = os.stat(path).st_mode  # follows symlinks
        if stat.S_ISDIR(mode):
            print(
                f"error: --check: {path}: Is a directory", file=sys.stderr
            )
            return 2
        if not stat.S_ISREG(mode):
            print(
                f"error: --check: {path}: Not a regular file "
                "(FIFO, socket, or device node)",
                file=sys.stderr,
            )
            return 2
    except OSError as exc:
        print(f"error: --check: cannot read {path}: {exc}", file=sys.stderr)
        return 2
    try:
        # surrogateescape, matching write_checksum_file: filenames in
        # the file may hold bytes that are not valid UTF-8, and they
        # must survive the read so the file on disk is found again.
        with open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
            lines = fh.readlines()
    except OSError as exc:
        print(f"error: --check: cannot read {path}: {exc}", file=sys.stderr)
        return 2
    expected_len = expected_hex_length(algo, digest_length)
    ok = failed = missing = bad = 0
    for lineno, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue  # blank lines are skipped, not errors
        parsed = parse_checksum_line(raw)
        if parsed is None:
            print(
                f"hash_checker: {path}:{lineno}: improperly formatted "
                "line (skipped)",
                file=sys.stderr,
            )
            bad += 1
            continue
        digest, file_path = parsed
        if (
            len(digest) != expected_len
            or not all(c in "0123456789abcdef" for c in digest)
        ):
            # For shake the "produces" length depends on the chosen
            # --digest-length, so name it; otherwise the number looks
            # like a property of the algorithm.
            produces = (
                f"{algo} with --digest-length {digest_length} "
                f"produces {expected_len}"
                if algo in SHAKE_ALGOS
                else f"{algo} produces {expected_len}"
            )
            print(
                f"hash_checker: {path}:{lineno}: improperly formatted "
                f"line (digest is {len(digest)} hex chars but "
                f"{produces}) (skipped)",
                file=sys.stderr,
            )
            bad += 1
            continue
        try:
            actual = compute_hash(file_path, algo, key, digest_length,
                                  progress=progress)
        except OSError:
            print(f"{file_path}: FAILED open or read")
            missing += 1
            continue
        if hmac.compare_digest(actual, digest):
            print(f"{file_path}: OK")
            ok += 1
        else:
            print(f"{file_path}: FAILED")
            failed += 1
    if bad:
        print(
            f"hash_checker: WARNING: {bad} line(s) improperly formatted",
            file=sys.stderr,
        )
    if failed:
        print(
            f"hash_checker: WARNING: {failed} computed checksum(s) "
            "did NOT match",
            file=sys.stderr,
        )
    if missing:
        print(
            f"hash_checker: WARNING: {missing} listed file(s) could "
            "not be read",
            file=sys.stderr,
        )
    return 1 if (failed or missing or bad) else 0


def parse_verify_all_spec(
    spec: str, digest_length: int = DEFAULT_DIGEST_LENGTH
) -> tuple[str, str]:
    """Parse one --verify-all item ("ALGO:<hex>") into (algo, hex digest).

    Raises ValueError with a user-facing message on any problem: no
    colon, an unknown algorithm, a non-hex or odd-length hash, or a
    hash of the wrong length for its algorithm (for the shake
    algorithms the length is the chosen --digest-length).
    """
    if ":" not in spec:
        raise ValueError(
            f"--verify-all {spec!r} is not ALGO:HASH "
            "(expected e.g. sha256:<hex>)"
        )
    algo, _, expected = spec.partition(":")
    algo = algo.strip().lower()
    expected = expected.strip().lower()
    if algo not in SUPPORTED_ALGOS:
        raise ValueError(
            f"--verify-all {spec!r}: unknown algorithm {algo!r} "
            f"(supported: {', '.join(SUPPORTED_ALGOS)})"
        )
    if not expected:
        raise ValueError(f"--verify-all {spec!r}: the hash is empty")
    if not all(c in "0123456789abcdef" for c in expected):
        raise ValueError(
            f"--verify-all {spec!r}: the hash is not valid hex"
        )
    if len(expected) % 2 != 0:
        raise ValueError(
            f"--verify-all {spec!r}: the hash has odd length "
            f"({len(expected)} hex chars); a hex hash always has an "
            "even length"
        )
    expected_len = expected_hex_length(algo, digest_length)
    if len(expected) != expected_len:
        raise ValueError(
            f"--verify-all {spec!r}: the hash is {len(expected)} hex "
            f"chars but {algo} produces {expected_len}; wrong length "
            "(wrong algorithm?)"
        )
    return algo, expected


def verify_all(
    path: str,
    specs: list[tuple[str, str]],
    key: bytes | None = None,
    digest_length: int = DEFAULT_DIGEST_LENGTH,
    progress: bool = False,
) -> int:
    """Verify *path* against several (algo, expected) pairs at once.

    Prints "<label>: MATCH" / "<label>: MISMATCH" per algorithm (with
    the expected/actual digests on a mismatch, like --verify) and
    returns 0 only when every algorithm matches, 1 when any
    mismatches, 2 when the file cannot be read. All digests are
    computed before anything is printed, so a read failure reports
    cleanly instead of printing partial results. In HMAC mode the
    expected value per algorithm is its HMAC hex digest.
    """
    try:
        computed = [
            (algo, expected, compute_hash(path, algo, key, digest_length,
                                         progress=progress))
            for algo, expected in specs
        ]
    except OSError as exc:
        print(
            f"hash_checker: {path}: {describe_error(path, exc)}",
            file=sys.stderr,
        )
        return 2
    all_match = True
    for algo, expected, digest in computed:
        label = f"hmac-{algo}" if key is not None else algo
        if algo in SHAKE_ALGOS:
            label += f"-{digest_length}"
        # Constant-time comparison, same habit as --verify.
        if hmac.compare_digest(digest, expected):
            print(f"{label}: MATCH")
        else:
            print(f"{label}: MISMATCH")
            print(f"  expected: {expected}")
            print(f"  actual:   {digest}")
            all_match = False
    return 0 if all_match else 1


def compare_files(
    path1: str,
    path2: str,
    algo: str,
    key: bytes | None = None,
    digest_length: int = DEFAULT_DIGEST_LENGTH,
    progress: bool = False,
) -> int:
    """Compare two files by hash and report IDENTICAL or DIFFERENT.

    Both files are hashed with the same algorithm (and the same key
    in HMAC mode) and the digests are compared, so the files are
    never both loaded into memory and files of any size work. Prints
    "IDENTICAL: <p1> <p2> (<label>)" plus the shared digest, or
    "DIFFERENT: <p1> <p2> (<label>)" plus each file's digest, and
    returns 0 when the digests match, 1 when they differ, 2 when a
    file cannot be read. The same file given twice (by any spelling)
    is hashed once and reported IDENTICAL.
    """
    label = f"hmac-{algo}" if key is not None else algo
    if algo in SHAKE_ALGOS:
        label += f"-{digest_length}"
    for path in (path1, path2):
        if os.path.isdir(path):
            print(f"hash_checker: {path}: Is a directory", file=sys.stderr)
            return 2
    if os.path.realpath(path1) == os.path.realpath(path2):
        try:
            digest = compute_hash(path1, algo, key, digest_length,
                                  progress=progress)
        except OSError as exc:
            print(
                f"hash_checker: {path1}: {describe_error(path1, exc)}",
                file=sys.stderr,
            )
            return 2
        print(f"IDENTICAL: {path1} {path2} ({label})")
        print(f"  {digest}")
        return 0
    digests: list[str] = []
    for path in (path1, path2):
        try:
            digests.append(compute_hash(path, algo, key, digest_length,
                                        progress=progress))
        except OSError as exc:
            print(
                f"hash_checker: {path}: {describe_error(path, exc)}",
                file=sys.stderr,
            )
            return 2
    digest1, digest2 = digests
    # Constant-time comparison, same habit as --verify: the digests
    # are not secrets here, but compare_digest costs nothing.
    if hmac.compare_digest(digest1, digest2):
        print(f"IDENTICAL: {path1} {path2} ({label})")
        print(f"  {digest1}")
        return 0
    print(f"DIFFERENT: {path1} {path2} ({label})")
    print(f"  {path1}: {digest1}")
    print(f"  {path2}: {digest2}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hash_checker",
        description="Compute and verify file checksums "
        "(sha256 / sha512 / blake2b / md5 / sha1 / sha3_256 / sha3_512 / "
        "shake_128 / shake_256). "
        "Directories are hashed recursively.",
    )
    parser.add_argument(
        "files",
        metavar="PATH",
        nargs="*",
        help="one or more files or directories to hash; directories are "
        "walked recursively and every regular file under them is hashed "
        "(sorted by path). Not used with --check or --verify-manifest.",
    )
    parser.add_argument(
        "--algo",
        choices=SUPPORTED_ALGOS,
        # None (not "sha256") so --verify-manifest can tell an
        # explicit --algo from the default: the manifest's own
        # algorithm is authoritative there, and an explicit --algo
        # must repeat it. main() resolves None to sha256 elsewhere.
        default=None,
        help="hash algorithm (default: sha256; with "
        "--verify-manifest the manifest's algorithm is used unless "
        "--algo repeats it). sha512, blake2b and "
        "sha3_512 produce 128-hex-char digests; sha3_256 produces a "
        "64-hex-char digest like sha256; md5/sha1 are offered only "
        "because publishers still ship those checksums. shake_128 and "
        "shake_256 produce a digest of --digest-length bytes instead "
        "of a fixed size.",
    )
    parser.add_argument(
        "--digest-length",
        metavar="BYTES",
        type=int,
        default=None,
        help="digest length in bytes for --algo shake_128 / shake_256 "
        "(default: 32; allowed 1-1024). Only valid with a shake "
        "algorithm; --verify and --check expect the same value the "
        "digest was made with. With --verify-manifest the length "
        "recorded in the manifest is used unless --digest-length "
        "repeats it.",
    )
    parser.add_argument(
        "--verify",
        metavar="HASH",
        default=None,
        help="expected hash (hex); verify the file against it instead of "
        "just printing the digest. Prints MATCH or MISMATCH and exits 0/1. "
        "Only valid with exactly one FILE (not a directory). In HMAC mode "
        "the expected value is the HMAC hex digest.",
    )
    parser.add_argument(
        "--verify-all",
        metavar="ALGO:HASH",
        action="append",
        default=None,
        help="verify the file against several hashes at once: one "
        "ALGO:HASH pair per use (e.g. --verify-all sha256:<hex> "
        "--verify-all md5:<hex>), repeatable. Prints '<algo>: MATCH' / "
        "'<algo>: MISMATCH' per algorithm and exits 0 only when every "
        "algorithm matches, 1 when any mismatches. Only valid with "
        "exactly one FILE (not a directory). In HMAC mode each "
        "expected value is that algorithm's HMAC hex digest; shake "
        "pairs use --digest-length.",
    )
    parser.add_argument(
        "--verify-manifest",
        metavar="PATH",
        default=None,
        help="read a JSON manifest (the kind --manifest-json writes) "
        "and verify every listed file, printing '<path>: OK' / "
        "'<path>: FAILED' per file like --check; paths are resolved "
        "relative to the current directory. PATH '-' reads the "
        "manifest from stdin, so '--manifest-json - DIR' pipes "
        "straight into it. The manifest's algorithm, shake "
        "digest_length, and hmac flag decide how files are "
        "re-hashed: --algo/--digest-length need not be repeated "
        "(giving a different value is an error), an '\"hmac\": true' "
        "manifest needs its key via --key/--key-file/--key-env, and "
        "a key given for a plain manifest is an error. A malformed "
        "manifest is rejected whole (exit 2) before anything is "
        "verified. Cannot be combined with --verify, --verify-all, "
        "--compare, --generate, --manifest-json, --check, "
        "--exclude, --min-size/--max-size, --follow-symlinks, "
        "--diff-manifest, or PATH arguments.",
    )
    parser.add_argument(
        "--diff-manifest",
        metavar=("OLD", "NEW"),
        nargs=2,
        default=None,
        help="compare two JSON manifests (the kind --manifest-json "
        "writes) without hashing anything: print 'added:', "
        "'removed:', 'changed:' (with both digests and sizes), and "
        "'unchanged:' entries sorted by path, plus a summary. One "
        "side may be '-' to read that manifest from stdin (not "
        "both), so '--manifest-json - DIR' pipes straight into it. "
        "Both manifests are validated as strictly as "
        "--verify-manifest validates one (a malformed manifest is "
        "exit 2); a difference in algorithm, shake digest_length, "
        "or hmac mode is reported and counts as a difference, with "
        "shared paths counting as changed. Exits 0 when the "
        "manifests are identical, 1 when they differ, 2 on a "
        "malformed/unreadable manifest. Cannot be combined with "
        "--verify, --verify-all, --compare, --generate, "
        "--manifest-json, --verify-manifest, --check, --exclude, "
        "--min-size/--max-size, --follow-symlinks, --algo, "
        "--digest-length, HMAC key options, --progress, or PATH "
        "arguments.",
    )
    parser.add_argument(
        "--compare",
        action="store_true",
        help="compare the two PATH files by hash: hash both with --algo "
        "(and the same key in HMAC mode) and print IDENTICAL or "
        "DIFFERENT with the digests. Exits 0 when the digests match, "
        "1 when they differ. Only valid with exactly two PATH files "
        "(not directories); cannot be combined with --verify, "
        "--verify-all, --generate, --manifest-json, --check, or "
        "--exclude.",
    )
    parser.add_argument(
        "--progress",
        action="store_true",
        help="show a per-file progress bar on stderr while hashing "
        "(stdout stays clean); works in every mode that hashes "
        "(plain, --verify, --verify-all, --compare, --generate, "
        "--manifest-json, --verify-manifest, --check)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="print the version and exit.",
    )
    parser.add_argument(
        "--generate",
        metavar="PATH",
        default=None,
        help="write the checksums to PATH in sha256sum format instead of "
        "printing them (one '<digest>  <path>' line per file, same "
        "escaping as stdout). The output file itself is never hashed, "
        "even when it sits inside a walked directory. Cannot be combined "
        "with --verify; on any hashing error nothing is written. "
        "Composes with --manifest-json PATH (both files are written "
        "from the same hashing pass).",
    )
    parser.add_argument(
        "--manifest-json",
        metavar="PATH",
        default=None,
        help="write a JSON manifest of the hashed files to PATH instead "
        "of printing checksum lines: an object naming the algorithm, "
        "HMAC mode, and shake digest length, plus a 'files' list with "
        "one {'path', 'algorithm', 'digest', 'size'} entry per file, "
        "sorted by path, with no timestamp (re-runs over an unchanged "
        "tree are byte-identical). PATH '-' prints the JSON on stdout "
        "and nothing else there. The manifest file itself is never "
        "hashed, even inside a walked directory; an existing manifest "
        "is overwritten atomically, and on any hashing error nothing "
        "is written or printed. Composes with --generate PATH, "
        "--exclude, --min-size/--max-size, --follow-symlinks, --algo/"
        "--digest-length, and HMAC mode (the key is never written, "
        "only '\"hmac\": true'); cannot be combined with --verify, "
        "--verify-all, --verify-manifest, --compare, --check, or "
        "'--generate' when PATH is '-'. Verify a manifest back "
        "with --verify-manifest.",
    )
    parser.add_argument(
        "--check",
        metavar="PATH",
        default=None,
        help="read a checksum file (the kind --generate writes, or any "
        "sha256sum-style file) and verify every listed file, printing "
        "'<path>: OK' / '<path>: FAILED' per file. Paths are resolved "
        "relative to the current directory. Cannot be combined with "
        "--verify, --generate, or PATH arguments; --algo selects which "
        "digest length a line must have.",
    )
    parser.add_argument(
        "--exclude",
        metavar="PATTERN",
        action="append",
        default=None,
        help="skip files matching this glob when walking directories "
        "(repeatable): the pattern matches the file name ('*.log') or "
        "the path relative to the walked directory ('sub/*.tmp'). "
        "Matching is per path segment: '*' and '?' never cross '/', "
        "so 'sub/*.tmp' does not match 'sub/deep/b.tmp'; a whole '**' "
        "segment matches zero or more segments ('build/**' excludes "
        "everything under build/, '**/*.tmp' any depth). Excluded "
        "files are skipped silently. Cannot be combined with "
        "--check or --verify; composes with --generate and "
        "--manifest-json.",
    )
    parser.add_argument(
        "--min-size",
        metavar="SIZE",
        default=None,
        help="only hash files of at least SIZE bytes (inclusive) when "
        "walking directories; also applies to files named explicitly, "
        "like --exclude, and composes with --generate and "
        "--manifest-json. SIZE is a byte "
        "count, plain ('1024') or with a suffix: B, KB/MB/GB/TB/PB "
        "(decimal, powers of 1000) or KiB/MiB/GiB/TiB/PiB (binary, "
        "powers of 1024); a fraction like '1.5MB' is allowed if it "
        "lands on a whole number of bytes. Files the filter removes "
        "are counted on stderr, never skipped silently. Cannot be "
        "combined with --check, --verify, --verify-all, or --compare.",
    )
    parser.add_argument(
        "--max-size",
        metavar="SIZE",
        default=None,
        help="only hash files of at most SIZE bytes (inclusive); "
        "same SIZE format and rules as --min-size. When both are "
        "given, --min-size must not exceed --max-size.",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="follow symlinks found inside walked directories: hash a "
        "symlinked file under the symlink's own path (listed even when "
        "its target is also in the tree) and descend into symlinked "
        "directories. Without it, symlinks inside a walked tree are "
        "skipped and reported (a path named explicitly is always "
        "followed). A symlinked directory pointing at an ancestor is "
        "reported as a loop and pruned, a symlink to a FIFO/socket/"
        "device node is reported and never opened, and a broken "
        "symlink is reported. Composes with --generate, "
        "--manifest-json, --exclude and --min-size/--max-size; "
        "cannot be combined with --check, "
        "--verify, --verify-all, or --compare.",
    )
    parser.add_argument(
        "--hmac",
        action="store_true",
        help="compute a keyed HMAC instead of a plain hash, using --algo "
        "(default: sha256). Requires exactly one key source: --key, "
        "--key-file, or --key-env. Giving a key source already enables "
        "HMAC mode; --hmac just states the intent explicitly.",
    )
    parser.add_argument(
        "--key",
        metavar="KEY",
        default=None,
        help="HMAC key as literal text (UTF-8). Enables HMAC mode. The "
        "key is never printed or logged, but it does appear in shell "
        "history and process lists — prefer --key-file or --key-env.",
    )
    parser.add_argument(
        "--key-file",
        metavar="PATH",
        default=None,
        help="read the HMAC key as raw bytes from a regular file (used "
        "byte-for-byte, no trailing-newline stripping). Enables HMAC "
        "mode. The key is never printed or logged.",
    )
    parser.add_argument(
        "--key-env",
        metavar="NAME",
        default=None,
        help="read the HMAC key from the environment variable NAME "
        "(UTF-8). Enables HMAC mode. The key is never printed or "
        "logged, only the variable name appears in error messages.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # Filenames can hold bytes that are not valid UTF-8; print them
    # back byte-for-byte instead of replacing them with U+FFFD, so
    # piped output stays checkable (e.g. by sha256sum --check).
    # StringIO (used by the test harness) has no reconfigure, so this
    # is best-effort.
    try:
        sys.stdout.reconfigure(errors="surrogateescape")
    except (AttributeError, ValueError):
        pass

    if args.exclude and any(pattern == "" for pattern in args.exclude):
        # An empty glob matches nothing, so --exclude '' used to be
        # silently ignored while the user believed files were skipped.
        print("error: --exclude pattern must not be empty", file=sys.stderr)
        return 2
    if args.manifest_json == "":
        print(
            "error: --manifest-json path must not be empty "
            "(use '-' for stdout)",
            file=sys.stderr,
        )
        return 2
    if args.verify_manifest == "":
        print(
            "error: --verify-manifest path must not be empty "
            "(use '-' for stdin)",
            file=sys.stderr,
        )
        return 2
    if args.diff_manifest is not None and "" in args.diff_manifest:
        print(
            "error: --diff-manifest paths must not be empty "
            "(use '-' for stdin)",
            file=sys.stderr,
        )
        return 2
    try:
        min_size = (parse_size(args.min_size, "--min-size")
                    if args.min_size is not None else None)
        max_size = (parse_size(args.max_size, "--max-size")
                    if args.max_size is not None else None)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if (min_size is not None and max_size is not None
            and min_size > max_size):
        print(
            f"error: --min-size ({args.min_size}) is larger than "
            f"--max-size ({args.max_size}); no file could match",
            file=sys.stderr,
        )
        return 2
    size_filter = min_size is not None or max_size is not None
    try:
        key = load_key(args)
    except KeySourceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        # --key-file that does not exist / is unreadable: the path is
        # safe to print (it is not the key), the key itself never is.
        print(
            f"error: --key-file: {describe_error(args.key_file, exc)}",
            file=sys.stderr,
        )
        return 2
    if (args.verify_manifest is None and args.diff_manifest is None
            and args.algo is None):
        # --algo defaults to None only so --verify-manifest can
        # distinguish "not given" (use the manifest's algorithm)
        # from an explicit value that must agree with it, and so
        # --diff-manifest can reject an explicit --algo outright
        # (the two manifests record their own algorithms).
        args.algo = "sha256"
    label = (
        (f"hmac-{args.algo}" if key is not None else args.algo)
        if args.algo is not None else ""
    )

    # --digest-length only means something for the shake algorithms,
    # whose output length is chosen, not fixed. Reject it for the
    # others instead of silently ignoring a flag the user set — except
    # in --verify-all mode, where --algo is meaningless (each pair
    # names its own algorithm) and a shake pair is what makes the
    # length meaningful. That case used to be rejected here too, so
    # "--verify-all shake_256:<hex> --digest-length 48" failed with
    # no --algo given, even though the pair itself was shake; the
    # shake check for that mode happens in the --verify-all branch,
    # after the pairs are known.
    if args.digest_length is not None:
        if (args.verify_all is None and args.verify_manifest is None
                and args.diff_manifest is None
                and args.algo not in SHAKE_ALGOS):
            print(
                "error: --digest-length only applies to --algo shake_128 / "
                "shake_256",
                file=sys.stderr,
            )
            return 2
        if not (1 <= args.digest_length <= MAX_DIGEST_LENGTH):
            print(
                "error: --digest-length must be between 1 and "
                f"{MAX_DIGEST_LENGTH} bytes, not {args.digest_length}",
                file=sys.stderr,
            )
            return 2
    digest_length = (
        args.digest_length
        if args.digest_length is not None
        else DEFAULT_DIGEST_LENGTH
    )
    if args.algo in SHAKE_ALGOS:
        label += f"-{digest_length}"

    if args.diff_manifest is not None:
        # --diff-manifest only reads the two manifests it names:
        # it hashes, walks, and writes nothing, and the manifests
        # record their own algorithm / digest length / HMAC mode,
        # so every other mode and hashing option is rejected up
        # front instead of being silently ignored.
        for option, given in (
            ("--check", args.check is not None),
            ("--verify", args.verify is not None),
            ("--verify-all", args.verify_all is not None),
            ("--compare", args.compare),
            ("--generate", args.generate is not None),
            ("--manifest-json", args.manifest_json is not None),
            ("--verify-manifest", args.verify_manifest is not None),
            ("--exclude", bool(args.exclude)),
            ("--min-size/--max-size", size_filter),
            ("--follow-symlinks", args.follow_symlinks),
            ("--algo", args.algo is not None),
            ("--digest-length", args.digest_length is not None),
            ("--progress", args.progress),
        ):
            if given:
                print(
                    f"error: --diff-manifest cannot be combined "
                    f"with {option}",
                    file=sys.stderr,
                )
                return 2
        if args.hmac or key is not None:
            print(
                "error: --diff-manifest cannot be combined with "
                "--hmac/--key/--key-file/--key-env (the manifests "
                "record whether their digests are HMACs; diffing "
                "needs no key)",
                file=sys.stderr,
            )
            return 2
        if args.files:
            print(
                "error: --diff-manifest takes no PATH arguments "
                "— the two manifests are its arguments",
                file=sys.stderr,
            )
            return 2
        old_manifest, new_manifest = args.diff_manifest
        if old_manifest == "-" and new_manifest == "-":
            print(
                "error: --diff-manifest cannot read both "
                "manifests from stdin ('-' may be given for at "
                "most one side)",
                file=sys.stderr,
            )
            return 2
        return diff_manifests(old_manifest, new_manifest)

    if args.verify_manifest is not None:
        # --verify-manifest hashes exactly the files the manifest
        # names, so every walking / writing / other-verifying mode
        # is rejected up front, mirroring the --check guards. The
        # manifest itself decides algorithm, digest length, and
        # HMAC mode; verify_manifest() rejects a --algo,
        # --digest-length, or key that disagrees with it.
        for option, given in (
            ("--check", args.check is not None),
            ("--verify", args.verify is not None),
            ("--verify-all", args.verify_all is not None),
            ("--compare", args.compare),
            ("--generate", args.generate is not None),
            ("--manifest-json", args.manifest_json is not None),
            ("--exclude", bool(args.exclude)),
            ("--min-size/--max-size", size_filter),
            ("--follow-symlinks", args.follow_symlinks),
        ):
            if given:
                print(
                    f"error: --verify-manifest cannot be combined "
                    f"with {option}",
                    file=sys.stderr,
                )
                return 2
        if args.files:
            print(
                "error: --verify-manifest takes no PATH arguments "
                "— the manifest is its argument",
                file=sys.stderr,
            )
            return 2
        return verify_manifest(
            args.verify_manifest, key, cli_algo=args.algo,
            cli_digest_length=args.digest_length,
            progress=args.progress)

    if args.check is not None:
        if args.follow_symlinks:
            print(
                "error: --follow-symlinks cannot be combined with "
                "--check (--check reads paths from the checksum file, "
                "it does not walk directories)",
                file=sys.stderr,
            )
            return 2
        if args.exclude:
            print(
                "error: --exclude cannot be combined with --check "
                "(--check reads paths from the checksum file, it does "
                "not walk directories)",
                file=sys.stderr,
            )
            return 2
        if size_filter:
            print(
                "error: --min-size/--max-size cannot be combined with "
                "--check (--check reads paths from the checksum file, "
                "it does not walk directories)",
                file=sys.stderr,
            )
            return 2
        if args.verify is not None:
            print(
                "error: --check and --verify cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.verify_all is not None:
            print(
                "error: --check and --verify-all cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.generate is not None:
            print(
                "error: --check and --generate cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.compare:
            print(
                "error: --check and --compare cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.manifest_json is not None:
            print(
                "error: --check and --manifest-json cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.files:
            print(
                "error: --check takes no PATH arguments — the checksum "
                "file is its argument",
                file=sys.stderr,
            )
            return 2
        return check_checksums(args.check, args.algo, key, digest_length,
                               progress=args.progress)

    if args.compare:
        # --compare is a flag and its two files are the PATH
        # arguments, so these combinations are rejected up front,
        # before the --verify / --verify-all branches (which would
        # otherwise report a misleading "exactly one FILE" error).
        if args.verify is not None:
            print(
                "error: --compare and --verify cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.verify_all is not None:
            print(
                "error: --compare and --verify-all cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.generate is not None:
            print(
                "error: --compare and --generate cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.manifest_json is not None:
            print(
                "error: --compare and --manifest-json cannot be combined",
                file=sys.stderr,
            )
            return 2
        if args.exclude:
            print(
                "error: --exclude cannot be combined with --compare "
                "(--compare hashes exactly two named files)",
                file=sys.stderr,
            )
            return 2
        if size_filter:
            print(
                "error: --min-size/--max-size cannot be combined with "
                "--compare (--compare hashes exactly two named files)",
                file=sys.stderr,
            )
            return 2
        if args.follow_symlinks:
            print(
                "error: --follow-symlinks cannot be combined with "
                "--compare (--compare hashes exactly two named files)",
                file=sys.stderr,
            )
            return 2

    if args.verify is not None and args.generate is not None:
        print(
            "error: --verify and --generate cannot be combined",
            file=sys.stderr,
        )
        return 2

    if args.verify is not None and args.verify_all is not None:
        print(
            "error: --verify and --verify-all cannot be combined",
            file=sys.stderr,
        )
        return 2

    if args.verify_all is not None and args.generate is not None:
        print(
            "error: --verify-all and --generate cannot be combined",
            file=sys.stderr,
        )
        return 2

    if args.verify is not None and args.manifest_json is not None:
        print(
            "error: --verify and --manifest-json cannot be combined",
            file=sys.stderr,
        )
        return 2

    if args.verify_all is not None and args.manifest_json is not None:
        print(
            "error: --verify-all and --manifest-json cannot be combined",
            file=sys.stderr,
        )
        return 2

    if args.generate is not None and args.manifest_json == "-":
        # The JSON owns stdout in that mode; --generate's summary
        # line would land in the middle of it.
        print(
            "error: --generate cannot be combined with "
            "--manifest-json - (the JSON owns stdout; give "
            "--manifest-json a file path instead)",
            file=sys.stderr,
        )
        return 2

    if (args.generate is not None and args.manifest_json is not None
            and os.path.realpath(args.generate)
            == os.path.realpath(args.manifest_json)):
        print(
            "error: --generate and --manifest-json name the same "
            f"file ({args.generate}); they would overwrite each other",
            file=sys.stderr,
        )
        return 2

    if args.verify_all is not None and args.exclude:
        print(
            "error: --exclude cannot be combined with --verify-all "
            "(--verify-all hashes exactly one named file)",
            file=sys.stderr,
        )
        return 2

    if args.verify_all is not None and size_filter:
        print(
            "error: --min-size/--max-size cannot be combined with "
            "--verify-all (--verify-all hashes exactly one named file)",
            file=sys.stderr,
        )
        return 2

    if args.verify is not None and args.exclude:
        print(
            "error: --exclude cannot be combined with --verify "
            "(--verify hashes exactly one named file)",
            file=sys.stderr,
        )
        return 2

    if args.follow_symlinks and args.verify_all is not None:
        print(
            "error: --follow-symlinks cannot be combined with "
            "--verify-all (--verify-all hashes exactly one named file)",
            file=sys.stderr,
        )
        return 2

    if args.follow_symlinks and args.verify is not None:
        print(
            "error: --follow-symlinks cannot be combined with "
            "--verify (--verify hashes exactly one named file)",
            file=sys.stderr,
        )
        return 2

    if args.verify is not None and size_filter:
        print(
            "error: --min-size/--max-size cannot be combined with "
            "--verify (--verify hashes exactly one named file)",
            file=sys.stderr,
        )
        return 2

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
        expected_len = expected_hex_length(args.algo, digest_length)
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
            digest = compute_hash(path, args.algo, key, digest_length,
                                  progress=args.progress)
        except OSError as exc:
            print(
                f"hash_checker: {path}: {describe_error(path, exc)}",
                file=sys.stderr,
            )
            return 2
        # Constant-time comparison: the digest is not a secret here,
        # but compare_digest costs nothing and is the right habit for
        # an HMAC verification path.
        if hmac.compare_digest(digest, expected):
            print(f"MATCH: {path} ({label})")
            print(f"  {digest}")
            return 0
        print(f"MISMATCH: {path} ({label})")
        print(f"  expected: {expected}")
        print(f"  actual:   {digest}")
        return 1

    if args.verify_all is not None:
        if len(args.files) != 1:
            print(
                "error: --verify-all requires exactly one FILE",
                file=sys.stderr,
            )
            return 2
        if os.path.isdir(args.files[0]):
            print(
                "error: --verify-all requires a single FILE, not a "
                "directory",
                file=sys.stderr,
            )
            return 2
        # --verify-all is a repeatable single-value option, so it
        # already arrives as a flat list in argument order.
        raw_specs = list(args.verify_all)
        if args.digest_length is not None:
            # --digest-length is only meaningful for a shake pair.
            # The top-level gate let it through in this mode because
            # --algo is meaningless here; reject it now when no pair
            # is a shake algorithm, before parsing (which would
            # otherwise report it as a wrong-length hash instead).
            spec_algos = [
                item.partition(":")[0].strip().lower()
                for item in raw_specs
            ]
            if not any(algo in SHAKE_ALGOS for algo in spec_algos):
                print(
                    "error: --digest-length only applies to "
                    "shake_128 / shake_256 --verify-all pairs",
                    file=sys.stderr,
                )
                return 2
        try:
            specs = [
                parse_verify_all_spec(item, digest_length)
                for item in raw_specs
            ]
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return verify_all(args.files[0], specs, key, digest_length,
                          progress=args.progress)

    if args.compare:
        if len(args.files) != 2:
            print(
                "error: --compare requires exactly two PATH files",
                file=sys.stderr,
            )
            return 2
        return compare_files(
            args.files[0], args.files[1], args.algo, key, digest_length,
            progress=args.progress,
        )

    if not args.files:
        print("error: expected at least one PATH to hash", file=sys.stderr)
        return 2

    files, problems, excluded, size_filtered = collect_files(
        args.files, exclude=args.exclude,
        min_size=min_size, max_size=max_size,
        follow_symlinks=args.follow_symlinks)

    # Output files (--generate, --manifest-json with a real path):
    # never hash an output file itself — it would be a stale hash of
    # the previous contents, or of a half-written file.
    outputs: list[tuple[str, str, str]] = []  # (option, path, what)
    if args.generate is not None:
        outputs.append(("--generate", args.generate, "checksum file"))
    if args.manifest_json is not None and args.manifest_json != "-":
        outputs.append(
            ("--manifest-json", args.manifest_json, "manifest"))
    removed_outputs: list[tuple[str, str, str]] = []
    for output in outputs:
        out_abs = os.path.realpath(output[1])
        kept = [p for p in files if os.path.realpath(p) != out_abs]
        if len(kept) != len(files):
            removed_outputs.append(output)
        files = kept

    if removed_outputs and not files and not problems:
        # An output file was the only thing to hash, so writing
        # would replace it with an empty output: "--generate
        # a.txt a.txt" used to wipe a.txt and exit 0 reporting
        # "Wrote 0 checksum(s)". Refuse instead of destroying it.
        # (An empty directory still writes an empty output file,
        # and an output file inside a walked tree with other files
        # is still simply left out, as documented.)
        option, out_path, what = removed_outputs[0]
        print(
            f"error: {option} {out_path} is the only file to "
            f"hash; refusing to overwrite it with an empty {what}",
            file=sys.stderr,
        )
        return 2

    if not files and not problems and (excluded or size_filtered):
        # Every candidate was filtered out: say so instead of
        # exiting 0 with no output, the way an empty directory does.
        if excluded and size_filtered:
            reason = "--exclude and the size filter removed"
        elif size_filtered:
            reason = "--min-size/--max-size filtered out"
        else:
            reason = "--exclude excluded"
        print(
            f"error: {reason} every file to hash",
            file=sys.stderr,
        )
        return 2

    if size_filtered:
        # A size filter is a user request, not a problem — but it is
        # reported, never silent, so a missing line is explainable.
        print(
            f"hash_checker: {size_filtered} file(s) skipped by size "
            "filter (--min-size/--max-size)",
            file=sys.stderr,
        )

    had_error = False
    for path, reason in problems:
        print(f"hash_checker: {path}: {reason} (skipped)", file=sys.stderr)
        had_error = True

    lines: list[str] = []
    entries: list[tuple[str, str, int]] = []
    for path in files:
        try:
            # The manifest records each file's size; stat it in the
            # same breath as hashing so a vanished file is reported
            # exactly like a hashing failure. getsize follows
            # symlinks, so a followed symlink records its target's
            # size — the size of the bytes actually hashed.
            size = (os.path.getsize(path)
                    if args.manifest_json is not None else 0)
            digest = compute_hash(path, args.algo, key, digest_length,
                                  progress=args.progress)
        except OSError as exc:
            print(
                f"hash_checker: {path}: {describe_error(path, exc)}",
                file=sys.stderr,
            )
            had_error = True
            continue

        lines.append(format_checksum_line(digest, path))
        entries.append((path, digest, size))

    if args.generate is not None or args.manifest_json is not None:
        # On any hashing error nothing is written or printed: a
        # partial checksum file or manifest would look complete to
        # whoever checks against it.
        if had_error:
            return 2
        # Preflight every output before writing any of them, so a
        # bad --manifest-json path cannot leave a fresh checksum
        # file behind from a run that then failed (or vice versa).
        for option, out_path, _what in outputs:
            problem = _output_write_problem(out_path)
            if problem is not None:
                print(
                    f"error: {option}: cannot write {out_path}: "
                    f"{problem}",
                    file=sys.stderr,
                )
                return 2
        summaries: list[str] = []
        if args.generate is not None:
            try:
                write_checksum_file(args.generate, lines)
            except OSError as exc:
                print(
                    f"error: --generate: cannot write "
                    f"{args.generate}: {exc}",
                    file=sys.stderr,
                )
                return 2
            summaries.append(
                f"Wrote {len(lines)} checksum(s) to "
                f"{args.generate} ({label})")
        if args.manifest_json is not None:
            text = manifest_json_text(
                entries, args.algo, hmac_mode=key is not None,
                digest_length=digest_length)
            if args.manifest_json == "-":
                # The JSON is the whole of stdout in this mode: no
                # summary line, so it pipes straight into a parser.
                sys.stdout.write(text)
            else:
                try:
                    write_text_file(args.manifest_json, text)
                except OSError as exc:
                    print(
                        f"error: --manifest-json: cannot write "
                        f"{args.manifest_json}: {exc}",
                        file=sys.stderr,
                    )
                    return 2
                noun = "entry" if len(entries) == 1 else "entries"
                summaries.append(
                    f"Wrote {len(entries)} manifest {noun} to "
                    f"{args.manifest_json} ({label})")
        for summary in summaries:
            print(summary)
        return 0

    for line in lines:
        print(line)

    return 2 if had_error else 0


if __name__ == "__main__":
    sys.exit(main())
