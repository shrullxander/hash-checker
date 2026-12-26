#!/usr/bin/env python3
"""Tests for hash_checker.py. Stdlib only (unittest).

Run:  python3 -m unittest test_hash_checker -v

Covers the plain-hash behaviour (sha256 / sha512 / blake2b / md5 / sha1 /
sha3_256 / sha3_512 / shake_128 / shake_256),
the HMAC mode (checked against the published RFC 4231 / RFC 2202 test
vectors, not against this tool's own output), the GNU-style filename
escaping (including carriage returns), the --exclude glob, the
--min-size/--max-size size filters, the duplicate-path dedupe, the --generate checksum-file mode,
the --check checksum-file mode, --verify-all (one file against several
algorithms at once), --compare (two files by hash), --follow-symlinks
(symlinks inside a walked tree), --manifest-json (JSON manifest of the
hashed files), --verify-manifest (verifying files against such a
manifest), --diff-manifest (comparing two such manifests), and the
non-regular-file refusals.
The HMAC key must never appear in stdout or stderr.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hash_checker

# RFC 4231 test case 1: key = 0x0b * 20, data = "Hi There".
RFC4231_TC1_KEY = b"\x0b" * 20
RFC4231_TC1_DATA = b"Hi There"
RFC4231_TC1_SHA256 = (
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
)
RFC4231_TC1_SHA1 = "b617318655057264e28bc0b6fb378c8ef146be00"

# RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?"
RFC4231_TC2_KEY = b"Jefe"
RFC4231_TC2_DATA = b"what do ya want for nothing?"
RFC4231_TC2_SHA256 = (
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
)

# RFC 2202 test case 1: key = 0x0b * 16, data = "Hi There".
RFC2202_TC1_KEY = b"\x0b" * 16
RFC2202_TC1_MD5 = "9294727a3638bb1c13f48ef8158bfc9d"


class RunResult:
    """Captured stdout/stderr plus the exit code from main()."""

    def __init__(self, code: int, out: str, err: str):
        self.code = code
        self.out = out
        self.err = err


def run_cli(argv: list[str], env: dict | None = None) -> RunResult:
    """Run hash_checker.main(argv) with captured output."""
    old_env = dict(os.environ)
    if env is not None:
        os.environ.update(env)
    try:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = hash_checker.main(argv)
        return RunResult(code, out.getvalue(), err.getvalue())
    finally:
        os.environ.clear()
        os.environ.update(old_env)


class HashCheckerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    # -- plain hashes -------------------------------------------------

    def test_plain_sha256_matches_hashlib(self):
        path = self.write("a.txt", b"abc")
        res = run_cli([path])
        self.assertEqual(res.code, 0)
        self.assertEqual(
            res.out, hashlib.sha256(b"abc").hexdigest() + "  " + path + "\n"
        )

    def test_plain_md5_and_sha1(self):
        path = self.write("empty.bin", b"")
        self.assertEqual(
            run_cli(["--algo", "md5", path]).out.split()[0],
            hashlib.md5(b"").hexdigest(),
        )
        self.assertEqual(
            run_cli(["--algo", "sha1", path]).out.split()[0],
            hashlib.sha1(b"").hexdigest(),
        )

    def test_plain_sha512_and_blake2b_match_hashlib(self):
        path = self.write("a.txt", b"abc")
        for algo in ("sha512", "blake2b"):
            res = run_cli(["--algo", algo, path])
            self.assertEqual(res.code, 0, algo)
            digest = hashlib.new(algo, b"abc").hexdigest()
            self.assertEqual(len(digest), 128, algo)  # 64-byte digests
            self.assertEqual(res.out.split()[0], digest, algo)

    def test_plain_sha3_256_and_sha3_512_match_hashlib(self):
        path = self.write("a.txt", b"abc")
        for algo, expected_len in (("sha3_256", 64), ("sha3_512", 128)):
            res = run_cli(["--algo", algo, path])
            self.assertEqual(res.code, 0, algo)
            digest = hashlib.new(algo, b"abc").hexdigest()
            self.assertEqual(len(digest), expected_len, algo)
            self.assertEqual(res.out.split()[0], digest, algo)

    def test_verify_sha3_512(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.sha3_512(b"abc").hexdigest()
        self.assertEqual(
            run_cli(["--verify", digest, "--algo", "sha3_512", path]).code, 0
        )
        self.assertEqual(
            run_cli(["--verify", "0" * 128, "--algo", "sha3_512", path]).code, 1
        )
        # A sha256-length hash is the wrong length for sha3_512.
        res = run_cli(["--verify", "0" * 64, "--algo", "sha3_512", path])
        self.assertEqual(res.code, 2)
        self.assertIn("wrong length", res.err)

    def test_verify_sha512_and_blake2b(self):
        path = self.write("a.txt", b"abc")
        for algo in ("sha512", "blake2b"):
            digest = hashlib.new(algo, b"abc").hexdigest()
            self.assertEqual(
                run_cli(["--verify", digest, "--algo", algo, path]).code, 0, algo
            )
            self.assertEqual(
                run_cli(["--verify", "0" * 128, "--algo", algo, path]).code, 1, algo
            )
            # A sha256-length hash is the wrong length for these algorithms.
            res = run_cli(["--verify", "0" * 64, "--algo", algo, path])
            self.assertEqual(res.code, 2, algo)
            self.assertIn("wrong length", res.err, algo)

    def test_unknown_algo_is_usage_error(self):
        path = self.write("a.txt", b"abc")
        with self.assertRaises(SystemExit):
            run_cli(["--algo", "sha999", path])

    def test_verify_match_and_mismatch(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(run_cli(["--verify", digest, path]).code, 0)
        self.assertEqual(run_cli(["--verify", "0" * 64, path]).code, 1)
        self.assertIn("MISMATCH", run_cli(["--verify", "0" * 64, path]).out)

    # -- HMAC: RFC test vectors ---------------------------------------

    def test_hmac_sha256_rfc4231_tc1_key_file(self):
        data = self.write("data.bin", RFC4231_TC1_DATA)
        keyfile = self.write("key.bin", RFC4231_TC1_KEY)
        res = run_cli(["--hmac", "--key-file", keyfile, data])
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.split()[0], RFC4231_TC1_SHA256)
        # Cross-check against the stdlib, not just the published vector.
        self.assertEqual(
            res.out.split()[0],
            hmac.new(RFC4231_TC1_KEY, RFC4231_TC1_DATA, "sha256").hexdigest(),
        )

    def test_hmac_sha256_rfc4231_tc2_key_arg(self):
        data = self.write("data.bin", RFC4231_TC2_DATA)
        res = run_cli(["--hmac", "--key", "Jefe", data])
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.split()[0], RFC4231_TC2_SHA256)

    def test_hmac_sha1_rfc4231_tc1(self):
        data = self.write("data.bin", RFC4231_TC1_DATA)
        keyfile = self.write("key.bin", RFC4231_TC1_KEY)
        res = run_cli(["--hmac", "--algo", "sha1", "--key-file", keyfile, data])
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.split()[0], RFC4231_TC1_SHA1)

    def test_hmac_md5_rfc2202_tc1(self):
        data = self.write("data.bin", RFC4231_TC1_DATA)
        keyfile = self.write("key.bin", RFC2202_TC1_KEY)
        res = run_cli(["--hmac", "--algo", "md5", "--key-file", keyfile, data])
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.split()[0], RFC2202_TC1_MD5)

    def test_hmac_sha512_and_blake2b_match_stdlib(self):
        # No RFC vector is quoted here from memory; cross-check against
        # the stdlib hmac module instead (same pattern as the RFC tests
        # above, which also cross-check).
        data = self.write("data.bin", RFC4231_TC2_DATA)
        for algo in ("sha512", "blake2b"):
            res = run_cli(["--hmac", "--algo", algo, "--key", "Jefe", data])
            self.assertEqual(res.code, 0, algo)
            self.assertEqual(
                res.out.split()[0],
                hmac.new(b"Jefe", RFC4231_TC2_DATA, algo).hexdigest(),
                algo,
            )
            # And --verify accepts the same digest back.
            ok = run_cli(["--hmac", "--algo", algo, "--key", "Jefe",
                          "--verify", res.out.split()[0], data])
            self.assertEqual(ok.code, 0, algo)
            self.assertIn(f"hmac-{algo}", ok.out, algo)

    def test_hmac_sha3_256_matches_stdlib(self):
        data = self.write("data.bin", RFC4231_TC2_DATA)
        res = run_cli(["--hmac", "--algo", "sha3_256", "--key", "Jefe", data])
        self.assertEqual(res.code, 0)
        self.assertEqual(
            res.out.split()[0],
            hmac.new(b"Jefe", RFC4231_TC2_DATA, "sha3_256").hexdigest(),
        )

    def test_key_arg_implies_hmac_mode(self):
        # --key alone (no --hmac flag) still computes an HMAC.
        data = self.write("data.bin", RFC4231_TC2_DATA)
        res = run_cli(["--key", "Jefe", data])
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.split()[0], RFC4231_TC2_SHA256)

    def test_hmac_key_env(self):
        data = self.write("data.bin", RFC4231_TC2_DATA)
        res = run_cli(
            ["--hmac", "--key-env", "HC_TEST_KEY", data],
            env={"HC_TEST_KEY": "Jefe"},
        )
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.split()[0], RFC4231_TC2_SHA256)

    def test_hmac_verify_match_and_mismatch(self):
        data = self.write("data.bin", RFC4231_TC2_DATA)
        ok = run_cli(["--hmac", "--key", "Jefe", "--verify",
                      RFC4231_TC2_SHA256, data])
        self.assertEqual(ok.code, 0)
        self.assertIn("MATCH", ok.out)
        self.assertIn("hmac-sha256", ok.out)
        bad = run_cli(["--hmac", "--key", "Jefe", "--verify",
                       "0" * 64, data])
        self.assertEqual(bad.code, 1)
        self.assertIn("MISMATCH", bad.out)

    # -- HMAC key handling: errors, and the key must never leak -------

    def test_hmac_without_key_is_usage_error(self):
        data = self.write("data.bin", b"x")
        res = run_cli(["--hmac", data])
        self.assertEqual(res.code, 2)
        self.assertIn("--hmac requires a key", res.err)

    def test_two_key_sources_is_usage_error(self):
        data = self.write("data.bin", b"x")
        keyfile = self.write("key.bin", b"secret")
        res = run_cli(["--hmac", "--key", "secret",
                       "--key-file", keyfile, data])
        self.assertEqual(res.code, 2)
        self.assertIn("exactly one key source", res.err)

    def test_empty_key_is_usage_error(self):
        data = self.write("data.bin", b"x")
        res = run_cli(["--hmac", "--key", "", data])
        self.assertEqual(res.code, 2)

    def test_unset_env_key_is_usage_error(self):
        data = self.write("data.bin", b"x")
        res = run_cli(["--hmac", "--key-env", "HC_DEFINITELY_UNSET_VAR", data])
        self.assertEqual(res.code, 2)
        self.assertIn("HC_DEFINITELY_UNSET_VAR", res.err)

    def test_missing_key_file_is_usage_error(self):
        data = self.write("data.bin", b"x")
        res = run_cli(["--hmac", "--key-file",
                       os.path.join(self.dir, "nope.bin"), data])
        self.assertEqual(res.code, 2)

    def test_key_never_appears_in_output(self):
        secret = "s3cr3t-UNIQUE-KEY-9f27"
        data = self.write("data.bin", b"payload")
        keyfile = self.write("key.bin", secret.encode())
        for argv in (
            ["--hmac", "--key", secret, data],
            ["--hmac", "--key-file", keyfile, data],
            ["--hmac", "--key-env", "HC_TEST_KEY", data],
        ):
            res = run_cli(argv, env={"HC_TEST_KEY": secret})
            self.assertEqual(res.code, 0)
            self.assertNotIn(secret, res.out)
            self.assertNotIn(secret, res.err)
        # And not in an error message either (two key sources).
        res = run_cli(["--hmac", "--key", secret,
                       "--key-file", keyfile, data])
        self.assertEqual(res.code, 2)
        self.assertNotIn(secret, res.out)
        self.assertNotIn(secret, res.err)

    # -- filename escaping (GNU sha256sum style) -----------------------

    def test_newline_in_filename_escapes_and_roundtrips(self):
        name = "weird\nname.txt"
        path = self.write(name, b"x")
        res = run_cli([path])
        self.assertEqual(res.code, 0)
        # One line only, GNU-style: leading backslash, \n escaped.
        lines = res.out.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("\\"))
        self.assertIn("weird\\nname.txt", lines[0])
        # Round-trips through the real sha256sum --check.
        if shutil.which("sha256sum"):
            check = subprocess.run(
                ["sha256sum", "--check", "-"],
                input=res.out.encode(), capture_output=True, cwd=self.dir,
            )
            self.assertEqual(check.returncode, 0, check.stderr.decode())

    def test_backslash_in_filename_escapes(self):
        path = self.write("back\\slash.txt", b"y")
        res = run_cli([path])
        self.assertEqual(res.code, 0)
        self.assertTrue(res.out.startswith("\\"))
        self.assertIn("back\\\\slash.txt", res.out)
        if shutil.which("sha256sum"):
            check = subprocess.run(
                ["sha256sum", "--check", "-"],
                input=res.out.encode(), capture_output=True, cwd=self.dir,
            )
            self.assertEqual(check.returncode, 0, check.stderr.decode())

    def test_carriage_return_in_filename_escapes_and_roundtrips(self):
        # REGRESSION: a filename containing \r used to break the
        # --generate/--check roundtrip — the raw CR split the checksum
        # line in two on read (universal newlines), so --check reported
        # "FAILED open or read" for the first half and "improperly
        # formatted" for the second. It is now escaped as \r, like \n.
        name = "weird\rname.txt"
        path = self.write(name, b"x")
        res = run_cli([path])
        self.assertEqual(res.code, 0)
        lines = res.out.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("\\"))
        self.assertIn("weird\\rname.txt", lines[0])
        out = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--generate", out, path])
        self.assertEqual(res.code, 0, res.err)
        res = run_cli(["--check", out])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(": OK", res.out)

    def test_plain_filename_not_escaped(self):
        path = self.write("normal.txt", b"z")
        res = run_cli([path])
        self.assertEqual(res.code, 0)
        self.assertFalse(res.out.startswith("\\"))
        self.assertEqual(res.out.count("\n"), 1)

    # -- non-regular files and directory walking ----------------------

    def test_fifo_direct_is_refused(self):
        fifo = os.path.join(self.dir, "pipe")
        os.mkfifo(fifo)
        res = run_cli([fifo])
        self.assertEqual(res.code, 2)
        self.assertIn("Not a regular file", res.err)

    def test_dev_zero_is_refused(self):
        res = run_cli(["/dev/zero"])
        self.assertEqual(res.code, 2)
        self.assertIn("Not a regular file", res.err)

    def test_directory_walk_skips_symlinked_dir(self):
        real = self.write("real/f.txt", b"r")
        target = os.path.join(self.dir, "target")
        os.makedirs(target)
        self.write("target/g.txt", b"g")
        os.symlink(target, os.path.join(self.dir, "linkdir"))
        os.symlink("/nonexistent", os.path.join(self.dir, "broken.txt"))
        res = run_cli([self.dir])
        self.assertEqual(res.code, 2)  # skipped entries reported
        self.assertIn("Symlinked directory (not followed)", res.err)
        self.assertIn("Broken symlink", res.err)
        hashed = [line.split()[-1] for line in res.out.splitlines()]
        self.assertIn(real, hashed)
        self.assertIn(os.path.join(target, "g.txt"), hashed)

    def test_missing_file_is_error(self):
        res = run_cli([os.path.join(self.dir, "nope.txt")])
        self.assertEqual(res.code, 2)
        self.assertIn("No such file", res.err)

    def test_duplicate_spellings_hashed_once(self):
        # The same file via two spellings ("a.txt" and "sub/../a.txt")
        # used to be hashed twice: dedupe compared strings, not files.
        # The "sub/../" spelling sorts after the plain one, so the
        # plain spelling is the one printed.
        path = self.write("a.txt", b"abc")
        res = run_cli([path, os.path.join(self.dir, "sub", "..", "a.txt")])
        self.assertEqual(res.code, 0)
        self.assertEqual(res.out.count("\n"), 1)
        self.assertEqual(
            res.out, hashlib.sha256(b"abc").hexdigest() + "  " + path + "\n"
        )


class GenerateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path
    def test_generate_writes_sha256sum_format(self):
        a = self.write("a.txt", b"abc")
        b = self.write("sub/b.txt", b"def")
        out = os.path.join(self.dir, "checksums.txt")
        res = run_cli(["--generate", out, a, b])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("Wrote 2 checksum(s)", res.out)
        self.assertEqual(res.out.count("\n"), 1)  # nothing else printed
        lines = Path(out).read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, [
            hashlib.sha256(b"abc").hexdigest() + "  " + a,
            hashlib.sha256(b"def").hexdigest() + "  " + b,
        ])
        # The file round-trips through the real sha256sum --check.
        if shutil.which("sha256sum"):
            check = subprocess.run(
                ["sha256sum", "--check", out],
                capture_output=True, cwd=self.dir,
            )
            self.assertEqual(check.returncode, 0, check.stderr.decode())

    def test_generate_with_sha512_and_hmac(self):
        data = self.write("data.bin", RFC4231_TC2_DATA)
        out = os.path.join(self.dir, "checksums.txt")
        res = run_cli(["--generate", out, "--algo", "sha512", data])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("sha512", res.out)
        digest = Path(out).read_text(encoding="utf-8").split()[0]
        self.assertEqual(digest, hashlib.sha512(RFC4231_TC2_DATA).hexdigest())
        # HMAC digests land in the file too, under the same format.
        res = run_cli(["--generate", out, "--hmac", "--key", "Jefe", data])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("hmac-sha256", res.out)
        digest = Path(out).read_text(encoding="utf-8").split()[0]
        self.assertEqual(
            digest,
            hmac.new(b"Jefe", RFC4231_TC2_DATA, "sha256").hexdigest())

    def test_generate_excludes_itself_inside_walked_dir(self):
        # The output file lives inside the walked directory with stale
        # contents; it must not be hashed (not even as its old self).
        data = self.write("a.txt", b"abc")
        out = os.path.join(self.dir, "checksums.txt")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("stale junk\n")
        res = run_cli(["--generate", out, self.dir])
        self.assertEqual(res.code, 0, res.err)
        lines = Path(out).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].split()[0],
                         hashlib.sha256(b"abc").hexdigest())
        self.assertIn(data, lines[0])

    def test_generate_rejects_verify_combo(self):
        path = self.write("a.txt", b"abc")
        out = os.path.join(self.dir, "checksums.txt")
        res = run_cli(["--generate", out, "--verify", "0" * 64, path])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        self.assertFalse(os.path.exists(out))

    def test_generate_missing_file_writes_nothing(self):
        out = os.path.join(self.dir, "checksums.txt")
        res = run_cli(["--generate", out,
                       os.path.join(self.dir, "nope.txt")])
        self.assertEqual(res.code, 2)
        self.assertIn("No such file", res.err)
        self.assertFalse(os.path.exists(out))

    def test_generate_into_missing_directory_is_error(self):
        path = self.write("a.txt", b"abc")
        out = os.path.join(self.dir, "no-such-dir", "checksums.txt")
        res = run_cli(["--generate", out, path])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot write", res.err)

    def test_generate_output_has_normal_permissions(self):
        # --generate writes through a mkstemp temp file, which is born
        # mode 0600; the finished checksum file used to stay 0600 too,
        # unreadable to anyone but the owner. A new file must honour
        # the umask instead, and overwriting a file must keep its mode.
        path = self.write("a.txt", b"abc")
        out = os.path.join(self.dir, "checksums.txt")
        current_umask = os.umask(0)
        os.umask(current_umask)
        try:
            expected = 0o666 & ~current_umask
            res = run_cli(["--generate", out, path])
            self.assertEqual(res.code, 0, res.err)
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), expected)
            # Overwriting keeps the existing file's mode.
            os.chmod(out, 0o640)
            res = run_cli(["--generate", out, path])
            self.assertEqual(res.code, 0, res.err)
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o640)
        finally:
            os.umask(current_umask)


    def test_generate_refuses_to_overwrite_its_only_input(self):
        # REGRESSION: "--generate a.txt a.txt" removed the output
        # file from the hash list (as documented), found nothing
        # left, and overwrote a.txt with an empty checksum file,
        # exiting 0 with "Wrote 0 checksum(s)" — destroying the
        # input. It must refuse and leave the file untouched.
        path = self.write("a.txt", b"important data\n")
        res = run_cli(["--generate", path, path])
        self.assertEqual(res.code, 2)
        self.assertIn("only file to hash", res.err)
        self.assertEqual(Path(path).read_bytes(), b"important data\n")
        # The documented cases still work: output inside a walked
        # tree with other files is left out, not an error.
        other = self.write("b.txt", b"b")
        res = run_cli(["--generate", path, self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("Wrote 1 checksum(s)", res.out)
        self.assertIn(other, Path(path).read_text(encoding="utf-8"))


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def generate(self, *paths: str, extra: list[str] | None = None) -> str:
        out = os.path.join(self.dir, "checksums.txt")
        res = run_cli(["--generate", out, *(extra or []), *paths])
        self.assertEqual(res.code, 0, res.err)
        return out

    def test_check_all_ok(self):
        a = self.write("a.txt", b"abc")
        b = self.write("sub/b.txt", b"def")
        sums = self.generate(a, b)
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{a}: OK\n{b}: OK\n")
        self.assertEqual(res.err, "")

    def test_check_detects_tampered_file(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"def")
        sums = self.generate(a, b)
        with open(b, "wb") as fh:
            fh.write(b"tampered")
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.out, f"{a}: OK\n{b}: FAILED\n")
        self.assertIn("1 computed checksum(s) did NOT match", res.err)

    def test_check_missing_listed_file(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"def")
        sums = self.generate(a, b)
        os.unlink(b)
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.out, f"{a}: OK\n{b}: FAILED open or read\n")
        self.assertIn("1 listed file(s) could not be read", res.err)

    def test_check_improperly_formatted_line(self):
        a = self.write("a.txt", b"abc")
        sums = self.generate(a)
        with open(sums, "a", encoding="utf-8") as fh:
            fh.write("this is not a checksum line\n")
            fh.write("\n")  # a blank line is skipped, not an error
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.out, f"{a}: OK\n")
        self.assertIn("improperly formatted", res.err)
        self.assertIn("WARNING: 1 line(s) improperly formatted", res.err)

    def test_check_wrong_length_digest_is_improperly_formatted(self):
        a = self.write("a.txt", b"abc")
        sums = self.generate(a)
        res = run_cli(["--check", sums, "--algo", "sha512"])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.out, "")
        self.assertIn("improperly formatted", res.err)
        self.assertIn("digest is 64 hex chars but sha512 produces 128",
                      res.err)

    def test_check_with_sha512(self):
        a = self.write("a.txt", b"abc")
        sums = self.generate(a, extra=["--algo", "sha512"])
        res = run_cli(["--check", sums, "--algo", "sha512"])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{a}: OK\n")

    def test_check_with_sha3_512(self):
        a = self.write("a.txt", b"abc")
        sums = self.generate(a, extra=["--algo", "sha3_512"])
        res = run_cli(["--check", sums, "--algo", "sha3_512"])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{a}: OK\n")

    def test_check_leading_space_and_tab_filename_roundtrip(self):
        # A filename starting with a space or a tab used to fail
        # --check: the separator regex "[ \t]+" ate the name's own
        # leading blank, so the tool looked for "foo.txt" instead of
        # " foo.txt" and reported "FAILED open or read" — while GNU
        # sha256sum --check accepted the very same lines.
        spacey = self.write(" foo.txt", b"abc")
        tabby = self.write("\tbar.txt", b"def")
        sums = self.generate(spacey, tabby)
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        # "\t" (0x09) sorts before " " (0x20), so the tab file is first.
        self.assertEqual(res.out, f"{tabby}: OK\n{spacey}: OK\n")
        # GNU agrees with our output for these sha256 lines too.
        if shutil.which("sha256sum"):
            check = subprocess.run(
                ["sha256sum", "--check", sums],
                capture_output=True, cwd=self.dir,
            )
            self.assertEqual(check.returncode, 0, check.stderr.decode())

    def test_check_accepts_binary_marker_and_one_space(self):
        a = self.write("a.txt", b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        sums = os.path.join(self.dir, "sums.txt")
        # GNU binary mode ("*" marker) and one-space separator.
        Path(sums).write_text(f"{digest} *{a}\n", encoding="utf-8")
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{a}: OK\n")

    def test_check_escaped_filename_roundtrip(self):
        # A filename with a newline is escaped with a "\" prefix by
        # --generate; --check must unescape it to find the file.
        weird = self.write("a\nb.txt", b"abc")
        sums = self.generate(weird)
        raw = Path(sums).read_text(encoding="utf-8")
        self.assertTrue(raw.startswith("\\"), raw)
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{weird}: OK\n")

    def test_check_hmac(self):
        a = self.write("a.txt", RFC4231_TC2_DATA)
        sums = self.generate(a, extra=["--hmac", "--key", "Jefe"])
        res = run_cli(["--check", sums, "--hmac", "--key", "Jefe"])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{a}: OK\n")
        # The same file with the wrong key must fail, not match.
        res = run_cli(["--check", sums, "--hmac", "--key", "wrong"])
        self.assertEqual(res.code, 1)
        self.assertIn(f"{a}: FAILED", res.out)

    def test_check_empty_file_is_ok(self):
        sums = os.path.join(self.dir, "empty.txt")
        Path(sums).write_text("", encoding="utf-8")
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "")

    def test_check_rejects_combos_and_missing_file(self):
        a = self.write("a.txt", b"abc")
        res = run_cli(["--check", "nope.txt"])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot read", res.err)
        res = run_cli(["--check", "x.txt", "--verify", "0" * 64, a])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        res = run_cli(["--check", "x.txt", a])
        self.assertEqual(res.code, 2)
        self.assertIn("takes no PATH arguments", res.err)

    def test_no_paths_is_usage_error(self):
        res = run_cli([])
        self.assertEqual(res.code, 2)
        self.assertIn("expected at least one PATH", res.err)


class ShakeTest(unittest.TestCase):
    """shake_128 / shake_256: variable-length digests via --digest-length."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_plain_shake_matches_hashlib_default_length(self):
        path = self.write("a.txt", b"abc")
        for algo in ("shake_128", "shake_256"):
            res = run_cli(["--algo", algo, path])
            self.assertEqual(res.code, 0, algo)
            digest = hashlib.new(algo, b"abc").hexdigest(32)
            self.assertEqual(len(digest), 64, algo)  # default 32 bytes
            self.assertEqual(res.out.split()[0], digest, algo)

    def test_shake_digest_length(self):
        path = self.write("a.txt", b"abc")
        for algo in ("shake_128", "shake_256"):
            for n in (1, 16, 48, 64, 128, 1024):
                res = run_cli(
                    ["--algo", algo, "--digest-length", str(n), path]
                )
                self.assertEqual(res.code, 0, (algo, n))
                digest = hashlib.new(algo, b"abc").hexdigest(n)
                self.assertEqual(len(res.out.split()[0]), 2 * n, (algo, n))
                self.assertEqual(res.out.split()[0], digest, (algo, n))

    def test_shake_digest_length_validation(self):
        path = self.write("a.txt", b"abc")
        for bad in ("0", "-1", "1025"):
            res = run_cli(["--algo", "shake_128", "--digest-length", bad, path])
            self.assertEqual(res.code, 2, bad)
            self.assertIn("--digest-length must be between 1 and 1024",
                          res.err, bad)
        # A non-integer length is an argparse usage error.
        with self.assertRaises(SystemExit):
            run_cli(["--algo", "shake_128", "--digest-length", "abc", path])
        # --digest-length with a fixed-size algorithm is an error,
        # not something silently ignored.
        res = run_cli(["--algo", "sha256", "--digest-length", "32", path])
        self.assertEqual(res.code, 2)
        self.assertIn("--digest-length only applies to", res.err)

    def test_verify_shake(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.shake_256(b"abc").hexdigest(48)
        self.assertEqual(
            run_cli(["--algo", "shake_256", "--digest-length", "48",
                     "--verify", digest, path]).code, 0
        )
        self.assertEqual(
            run_cli(["--algo", "shake_256", "--digest-length", "48",
                     "--verify", "0" * 96, path]).code, 1
        )
        # The default-length (32-byte) digest is the wrong length
        # when --digest-length 48 was asked for.
        res = run_cli(["--algo", "shake_256", "--digest-length", "48",
                       "--verify", hashlib.shake_256(b"abc").hexdigest(32),
                       path])
        self.assertEqual(res.code, 2)
        self.assertIn("wrong length", res.err)

    def test_check_shake_roundtrip(self):
        path = self.write("a.txt", b"abc")
        out = os.path.join(self.dir, "checksums.txt")
        res = run_cli(["--generate", out, "--algo", "shake_256",
                       "--digest-length", "48", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("shake_256-48", res.out)
        res = run_cli(["--check", out, "--algo", "shake_256",
                       "--digest-length", "48"])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{path}: OK\n")
        # Checked with the default length, the 48-byte digest is an
        # improperly formatted line.
        res = run_cli(["--check", out, "--algo", "shake_256"])
        self.assertEqual(res.code, 1)
        self.assertIn("improperly formatted", res.err)
        self.assertIn("with --digest-length 32", res.err)

    def test_hmac_shake_matches_reference(self):
        # No published vector exists for HMAC-SHAKE, so the reference
        # here is RFC 2104 written out by hand with hashlib (not the
        # tool's own helper): key hashed to the output length when
        # longer than the block size, padded, ipad/opad, inner then
        # outer hash read out at the chosen length.
        def ref_hmac_shake(key: bytes, data: bytes, algo: str, n: int) -> str:
            block_size = hashlib.new(algo).block_size
            if len(key) > block_size:
                key = hashlib.new(algo, key).digest(n)
            key = key.ljust(block_size, b"\x00")
            inner = hashlib.new(algo)
            inner.update(bytes(b ^ 0x36 for b in key))
            inner.update(data)
            outer = hashlib.new(algo)
            outer.update(bytes(b ^ 0x5C for b in key))
            outer.update(inner.digest(n))
            return outer.hexdigest(n)

        data = self.write("data.bin", RFC4231_TC2_DATA)
        for algo in ("shake_128", "shake_256"):
            for key, n in ((b"Jefe", 32), (b"k" * 200, 48)):
                # The 200-byte key exceeds both block sizes (168 for
                # shake_128, 136 for shake_256), exercising the
                # hash-the-key reduction path.
                res = run_cli(["--hmac", "--algo", algo,
                               "--digest-length", str(n),
                               "--key", key.decode(), data])
                self.assertEqual(res.code, 0, (algo, n))
                self.assertEqual(
                    res.out.split()[0],
                    ref_hmac_shake(key, RFC4231_TC2_DATA, algo, n),
                    (algo, n),
                )
                # And --verify accepts the same digest back.
                ok = run_cli(["--hmac", "--algo", algo,
                              "--digest-length", str(n),
                              "--key", key.decode(),
                              "--verify", res.out.split()[0], data])
                self.assertEqual(ok.code, 0, (algo, n))
                self.assertIn(f"hmac-{algo}-{n}", ok.out, (algo, n))


class NonUtf8FilenameTest(unittest.TestCase):
    """Filenames holding bytes that are not valid UTF-8.

    --generate used to die on these with an uncaught
    UnicodeEncodeError traceback (exit code 1): write_checksum_file
    opened the file with strict UTF-8. The checksum file is now
    written and read back with surrogateescape, so the name
    round-trips byte-for-byte through --generate / --check, and
    stdout prints it byte-for-byte too.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_generate_and_check_roundtrip_non_utf8_filename(self):
        raw_dir = os.fsencode(self.dir)
        fd = os.open(
            os.path.join(raw_dir, b"bad\xffname.txt"),
            os.O_CREAT | os.O_WRONLY,
        )
        os.write(fd, b"abc")
        os.close(fd)
        path = os.fsdecode(os.path.join(raw_dir, b"bad\xffname.txt"))
        out = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--generate", out, path])
        self.assertEqual(res.code, 0, res.err)
        self.assertNotIn("Traceback", res.err)
        res = run_cli(["--check", out])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(": OK", res.out)

    def test_stdout_prints_non_utf8_filename_byte_for_byte(self):
        raw_dir = os.fsencode(self.dir)
        fd = os.open(
            os.path.join(raw_dir, b"bad\xffname.txt"),
            os.O_CREAT | os.O_WRONLY,
        )
        os.write(fd, b"abc")
        os.close(fd)
        proc = subprocess.run(
            [os.fsencode(sys.executable),
             os.fsencode(hash_checker.__file__),
             b"bad\xffname.txt"],
            capture_output=True,
            cwd=raw_dir,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # The raw 0xff byte is in the output, not the U+FFFD
        # replacement character (EF BF BD) a lossy print would give.
        self.assertIn(b"\xff", proc.stdout)
        self.assertNotIn(b"\xef\xbf\xbd", proc.stdout)
        self.assertTrue(
            proc.stdout.startswith(
                hashlib.sha256(b"abc").hexdigest().encode() + b"  "
            )
        )


class ExcludeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_exclude_by_file_name_glob(self):
        a = self.write("a.txt", b"a")
        self.write("b.log", b"b")
        c = self.write("c.txt", b"c")
        res = run_cli(["--exclude", "*.log", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(a, res.out)
        self.assertIn(c, res.out)
        self.assertNotIn("b.log", res.out)
        self.assertNotIn("skipped", res.err)  # silent, not a problem

    def test_exclude_by_relative_path(self):
        keep = self.write("sub/keep.txt", b"k")
        self.write("sub/drop.tmp", b"d")
        top = self.write("top.tmp", b"t")
        res = run_cli(["--exclude", "sub/*.tmp", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(keep, res.out)
        self.assertIn(top, res.out)  # only sub/*.tmp is excluded
        self.assertNotIn("drop.tmp", res.out)

    def test_exclude_is_repeatable(self):
        a = self.write("a.txt", b"a")
        self.write("b.log", b"b")
        self.write("c.tmp", b"c")
        res = run_cli(
            ["--exclude", "*.log", "--exclude", "*.tmp", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(a, res.out)
        self.assertNotIn("b.log", res.out)
        self.assertNotIn("c.tmp", res.out)

    def test_exclude_applies_to_explicit_files_too(self):
        a = self.write("a.txt", b"a")
        b = self.write("b.log", b"b")
        res = run_cli(["--exclude", "*.log", a, b])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(a, res.out)
        self.assertNotIn("b.log", res.out)

    def test_exclude_everything_is_an_error(self):
        self.write("a.log", b"a")
        self.write("b.log", b"b")
        res = run_cli(["--exclude", "*.log", self.dir])
        self.assertEqual(res.code, 2)
        self.assertIn("excluded every file", res.err)

    def test_exclude_composes_with_generate(self):
        a = self.write("a.txt", b"a")
        self.write("b.log", b"b")
        out = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--generate", out, "--exclude", "*.log", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("Wrote 1 checksum(s)", res.out)
        lines = Path(out).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith("  " + a))
        res = run_cli(["--check", out])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(": OK", res.out)

    def test_exclude_rejected_with_check_and_verify(self):
        a = self.write("a.txt", b"a")
        res = run_cli(["--check", "sums.txt", "--exclude", "*.log"])
        self.assertEqual(res.code, 2)
        self.assertIn("--exclude cannot be combined with --check", res.err)
        digest = hashlib.sha256(b"a").hexdigest()
        res = run_cli(["--verify", digest, "--exclude", "*.log", a])
        self.assertEqual(res.code, 2)
        self.assertIn("--exclude cannot be combined with --verify", res.err)


class SizeFilterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, size: int) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(b"x" * size)
        return path

    def test_parse_size(self):
        parse = hash_checker.parse_size
        self.assertEqual(parse("0"), 0)
        self.assertEqual(parse("1024"), 1024)
        self.assertEqual(parse("512B"), 512)
        self.assertEqual(parse("1KB"), 1000)
        self.assertEqual(parse("1KiB"), 1024)
        self.assertEqual(parse("1.5MB"), 1_500_000)
        self.assertEqual(parse("2GiB"), 2 * 1024 ** 3)
        self.assertEqual(parse(" 3 kb "), 3000)
        self.assertEqual(parse("0.1KB"), 100)
        for bad in ("", "-5", "abc", "5XB", "1.5", "1,000", "inf",
                    "1e3", "KB"):
            with self.assertRaises(ValueError, msg=bad):
                parse(bad)

    def test_min_and_max_size_recursive_inclusive(self):
        small = self.write("small.txt", 10)
        mid = self.write("sub/mid.bin", 1000)
        big = self.write("big.bin", 5000)
        res = run_cli(["--min-size", "1000", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertNotIn(small, res.out)
        self.assertIn(mid, res.out)   # bound is inclusive
        self.assertIn(big, res.out)
        self.assertIn("1 file(s) skipped by size filter", res.err)
        res = run_cli(["--max-size", "1KB", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(small, res.out)
        self.assertIn(mid, res.out)   # 1000 bytes == 1KB, inclusive
        self.assertNotIn(big, res.out)
        self.assertIn("1 file(s) skipped by size filter", res.err)
        res = run_cli(["--min-size", "100", "--max-size", "2KiB",
                       self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(mid, res.out)
        self.assertNotIn(small, res.out)
        self.assertNotIn(big, res.out)
        self.assertIn("2 file(s) skipped by size filter", res.err)

    def test_size_filter_applies_to_explicit_files_too(self):
        # Same rule as --exclude, documented in the README: naming a
        # file explicitly does not exempt it from the filter, but
        # the skip is reported, never silent.
        small = self.write("small.txt", 10)
        big = self.write("big.bin", 5000)
        res = run_cli(["--min-size", "1KB", small, big])
        self.assertEqual(res.code, 0, res.err)
        self.assertNotIn(small, res.out)
        self.assertIn(big, res.out)
        self.assertIn("1 file(s) skipped by size filter", res.err)

    def test_size_filter_everything_is_an_error(self):
        self.write("a.txt", 10)
        res = run_cli(["--min-size", "1MB", self.dir])
        self.assertEqual(res.code, 2)
        self.assertIn("filtered out every file", res.err)
        self.assertEqual(res.out, "")

    def test_size_filter_validation(self):
        a = self.write("a.txt", 10)
        for argv in (["--min-size", "-5", a],
                     ["--min-size", "5XB", a],
                     ["--max-size", "abc", a],
                     ["--min-size", "2KB", "--max-size", "1KB", a]):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn("error:", res.err)
            self.assertEqual(res.out, "")
        res = run_cli(["--min-size", "2KB", "--max-size", "1KB", a])
        self.assertIn("larger than --max-size", res.err)

    def test_size_filter_composes_with_generate_and_exclude(self):
        keep = self.write("keep.bin", 2000)
        self.write("small.txt", 10)
        self.write("skip.log", 3000)
        out = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--generate", out, "--min-size", "1KB",
                       "--exclude", "*.log", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("Wrote 1 checksum(s)", res.out)
        self.assertIn("1 file(s) skipped by size filter", res.err)
        lines = Path(out).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith("  " + keep))

    def test_size_filter_rejected_with_named_file_modes(self):
        a = self.write("a.txt", 10)
        b = self.write("b.txt", 10)
        digest = hashlib.sha256(b"x" * 10).hexdigest()
        for argv in (["--check", "sums.txt", "--min-size", "1"],
                     ["--verify", digest, "--min-size", "1", a],
                     ["--verify-all", f"sha256:{digest}",
                      "--max-size", "1MB", a],
                     ["--compare", "--min-size", "1", a, b]):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn("cannot be combined", res.err)

    def test_missing_file_is_not_swallowed_by_size_filter(self):
        missing = os.path.join(self.dir, "nope.txt")
        res = run_cli(["--min-size", "1KB", missing])
        self.assertEqual(res.code, 2)
        self.assertIn("No such file", res.err)


class VerifyAllTest(unittest.TestCase):
    """--verify-all: one file against several algorithms at once."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def digests(self, data: bytes) -> dict[str, str]:
        return {
            algo: hashlib.new(algo, data).hexdigest()
            for algo in ("sha256", "md5", "sha1", "sha512", "blake2b")
        }

    def test_all_match(self):
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        res = run_cli(["--verify-all", f"sha256:{d['sha256']}",
                       "--verify-all", f"md5:{d['md5']}",
                       "--verify-all", f"sha1:{d['sha1']}", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(
            res.out,
            "sha256: MATCH\nmd5: MATCH\nsha1: MATCH\n",
        )

    def test_one_mismatch_fails_the_run(self):
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        res = run_cli(["--verify-all", f"sha256:{d['sha256']}",
                       "--verify-all", f"md5:{'0' * 32}", path])
        self.assertEqual(res.code, 1)
        self.assertEqual(
            res.out,
            "sha256: MATCH\n"
            "md5: MISMATCH\n"
            f"  expected: {'0' * 32}\n"
            f"  actual:   {d['md5']}\n",
        )

    def test_flag_is_repeatable(self):
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        res = run_cli(["--verify-all", f"sha256:{d['sha256']}",
                       "--verify-all", f"sha512:{d['sha512']}", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "sha256: MATCH\nsha512: MATCH\n")

    def test_algorithm_names_are_case_insensitive(self):
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        res = run_cli(["--verify-all", f"SHA256:{d['sha256'].upper()}", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "sha256: MATCH\n")

    def test_bad_specs_are_usage_errors(self):
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        bad = [
            # No colon at all.
            d["sha256"],
            # Unknown algorithm.
            f"sha999:{d['sha256']}",
            # Empty hash.
            "sha256:",
            # Not hex.
            f"sha256:{'z' * 64}",
            # Odd length.
            f"sha256:{'0' * 63}",
            # Wrong length for the algorithm (md5 is 32 hex chars).
            f"md5:{d['sha256']}",
        ]
        for spec in bad:
            res = run_cli(["--verify-all", spec, path])
            self.assertEqual(res.code, 2, spec)
            self.assertIn("--verify-all", res.err, spec)
            self.assertEqual(res.out, "", spec)

    def test_requires_exactly_one_file(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"def")
        d = self.digests(b"abc")
        spec = f"sha256:{d['sha256']}"
        res = run_cli(["--verify-all", spec])
        self.assertEqual(res.code, 2)
        self.assertIn("exactly one FILE", res.err)
        res = run_cli(["--verify-all", spec, a, b])
        self.assertEqual(res.code, 2)
        self.assertIn("exactly one FILE", res.err)
        res = run_cli(["--verify-all", spec, self.dir])
        self.assertEqual(res.code, 2)
        self.assertIn("not a directory", res.err)

    def test_rejected_combinations(self):
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        spec = f"sha256:{d['sha256']}"
        out = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--verify-all", spec, "--verify", d["sha256"], path])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        res = run_cli(["--verify-all", spec, "--generate", out, path])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        res = run_cli(["--verify-all", spec, "--exclude", "*.log", path])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined with --verify-all", res.err)
        res = run_cli(["--check", "sums.txt", "--verify-all", spec])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)

    def test_missing_file_is_error_not_partial_output(self):
        # A read failure reports cleanly on stderr with no MATCH /
        # MISMATCH lines printed first.
        d = self.digests(b"abc")
        res = run_cli(["--verify-all", f"sha256:{d['sha256']}",
                       "--verify-all", f"md5:{d['md5']}",
                       os.path.join(self.dir, "nope.txt")])
        self.assertEqual(res.code, 2)
        self.assertEqual(res.out, "")
        self.assertIn("No such file", res.err)

    def test_hmac_mode(self):
        data = self.write("data.bin", RFC4231_TC2_DATA)
        sha256 = hmac.new(
            b"Jefe", RFC4231_TC2_DATA, "sha256").hexdigest()
        sha1 = hmac.new(b"Jefe", RFC4231_TC2_DATA, "sha1").hexdigest()
        res = run_cli(["--hmac", "--key", "Jefe", "--verify-all",
                       f"sha256:{sha256}", "--verify-all", f"sha1:{sha1}",
                       data])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "hmac-sha256: MATCH\nhmac-sha1: MATCH\n")
        # The wrong key must fail, not match.
        res = run_cli(["--hmac", "--key", "wrong", "--verify-all",
                       f"sha256:{sha256}", data])
        self.assertEqual(res.code, 1)
        self.assertIn("hmac-sha256: MISMATCH", res.out)

    def test_shake_pairs_use_digest_length(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.shake_256(b"abc").hexdigest(48)
        res = run_cli(["--algo", "shake_256", "--digest-length", "48",
                       "--verify-all", f"shake_256:{digest}", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "shake_256-48: MATCH\n")
        # The default-length digest is the wrong length at 48 bytes.
        res = run_cli(["--algo", "shake_256", "--digest-length", "48",
                       "--verify-all",
                       f"shake_256:{hashlib.shake_256(b'abc').hexdigest(32)}",
                       path])
        self.assertEqual(res.code, 2)
        self.assertIn("wrong length", res.err)

    def test_digest_length_applies_to_shake_pair_without_algo(self):
        # REGRESSION: --digest-length used to be gated on --algo,
        # which is meaningless in --verify-all mode (each pair names
        # its own algorithm), so a shake pair with --digest-length 48
        # and no --algo failed with "--digest-length only applies to
        # --algo shake_128 / shake_256" — even though the pair itself
        # was shake. The length now applies to the shake pair.
        path = self.write("a.txt", b"abc")
        digest = hashlib.shake_256(b"abc").hexdigest(48)
        res = run_cli(["--verify-all", f"shake_256:{digest}",
                       "--digest-length", "48", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "shake_256-48: MATCH\n")

    def test_digest_length_rejected_without_shake_pair(self):
        # --digest-length in --verify-all mode is only meaningful
        # when at least one pair is a shake algorithm; with no shake
        # pair it is a usage error, not something silently ignored.
        path = self.write("a.txt", b"abc")
        d = self.digests(b"abc")
        res = run_cli(["--verify-all", f"sha256:{d['sha256']}",
                       "--digest-length", "48", path])
        self.assertEqual(res.code, 2)
        self.assertIn("--digest-length only applies to", res.err)
        self.assertEqual(res.out, "")

    def test_digest_length_range_checked_in_verify_all_mode(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.shake_256(b"abc").hexdigest(48)
        res = run_cli(["--verify-all", f"shake_256:{digest}",
                       "--digest-length", "0", path])
        self.assertEqual(res.code, 2)
        self.assertIn("--digest-length must be between 1 and 1024",
                      res.err)


class CompareTest(unittest.TestCase):
    """--compare: two files by hash, IDENTICAL or DIFFERENT."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_identical_files(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"abc")
        res = run_cli(["--compare", a, b])
        self.assertEqual(res.code, 0, res.err)
        digest = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(
            res.out, f"IDENTICAL: {a} {b} (sha256)\n  {digest}\n"
        )

    def test_different_files(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"abd")
        res = run_cli(["--compare", a, b])
        self.assertEqual(res.code, 1, res.err)
        self.assertEqual(
            res.out,
            f"DIFFERENT: {a} {b} (sha256)\n"
            f"  {a}: {hashlib.sha256(b'abc').hexdigest()}\n"
            f"  {b}: {hashlib.sha256(b'abd').hexdigest()}\n",
        )

    def test_same_file_twice_is_identical(self):
        a = self.write("a.txt", b"abc")
        res = run_cli(["--compare", a, a])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("IDENTICAL", res.out)
        # The same file by two spellings is the same file too.
        res = run_cli(["--compare", a,
                       os.path.join(self.dir, "sub", "..", "a.txt")])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("IDENTICAL", res.out)

    def test_algo_and_hmac(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"abc")
        res = run_cli(["--compare", "--algo", "md5", a, b])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("(md5)", res.out)
        self.assertIn(hashlib.md5(b"abc").hexdigest(), res.out)
        # HMAC mode compares HMAC digests; the label says so.
        res = run_cli(["--compare", "--hmac", "--key", "Jefe", a, b])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("(hmac-sha256)", res.out)
        self.assertIn(
            hmac.new(b"Jefe", b"abc", "sha256").hexdigest(), res.out
        )

    def test_shake_compare_uses_digest_length(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"abc")
        res = run_cli(["--compare", "--algo", "shake_256",
                       "--digest-length", "48", a, b])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("(shake_256-48)", res.out)
        self.assertIn(hashlib.shake_256(b"abc").hexdigest(48), res.out)

    def test_missing_file_and_directory(self):
        a = self.write("a.txt", b"abc")
        res = run_cli(["--compare", a, os.path.join(self.dir, "nope.txt")])
        self.assertEqual(res.code, 2)
        self.assertIn("No such file", res.err)
        self.assertNotIn("IDENTICAL", res.out)
        self.assertNotIn("DIFFERENT", res.out)
        res = run_cli(["--compare", a, self.dir])
        self.assertEqual(res.code, 2)
        self.assertIn("Is a directory", res.err)

    def test_rejected_combinations(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        out = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--compare", a, b, "--verify", digest])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        res = run_cli(["--compare", a, b, "--verify-all",
                       f"sha256:{digest}"])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        res = run_cli(["--compare", a, b, "--generate", out])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        res = run_cli(["--compare", a, b, "--exclude", "*.log"])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined with --compare", res.err)
        res = run_cli(["--check", "sums.txt", "--compare", a, b])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot be combined", res.err)
        # Three PATH arguments is not two files to compare, and one
        # PATH is not two either.
        res = run_cli(["--compare", a, b, a])
        self.assertEqual(res.code, 2)
        self.assertIn("requires exactly two PATH files", res.err)
        res = run_cli(["--compare", a])
        self.assertEqual(res.code, 2)
        self.assertIn("requires exactly two PATH files", res.err)


class CheckNonRegularFileTest(unittest.TestCase):
    """--check must refuse non-regular files instead of hanging.

    REGRESSION: --check used to open its argument with no regularity
    check, so --check /dev/zero read forever (readlines() growing
    without bound) and --check on a FIFO blocked until a writer
    appeared — the same hang the hashed-file checks refuse outright.
    """

    def test_check_dev_zero_is_refused_fast(self):
        proc = subprocess.run(
            [sys.executable, hash_checker.__file__, "--check", "/dev/zero"],
            capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"Not a regular file", proc.stderr)

    def test_check_fifo_is_refused_fast(self):
        fifo = os.path.join(
            tempfile.mkdtemp(), "pipe")
        os.mkfifo(fifo)
        try:
            proc = subprocess.run(
                [sys.executable, hash_checker.__file__, "--check", fifo],
                capture_output=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(b"Not a regular file", proc.stderr)
        finally:
            os.unlink(fifo)
            os.rmdir(os.path.dirname(fifo))

    def test_check_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_cli(["--check", tmp])
        self.assertEqual(res.code, 2)
        self.assertIn("Is a directory", res.err)


class VersionTest(unittest.TestCase):
    def test_version_flag(self):
        proc = subprocess.run(
            [sys.executable, hash_checker.__file__, "--version"],
            capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.decode().strip(),
            f"hash_checker {hash_checker.__version__}",
        )


class ProgressTest(HashCheckerTest):
    def test_progress_bar_on_stderr_stdout_clean(self):
        path = self.write("big.bin", b"x" * 1000)
        res = run_cli(["--progress", path])
        self.assertEqual(res.code, 0)
        self.assertEqual(
            res.out,
            hashlib.sha256(b"x" * 1000).hexdigest() + "  " + path + "\n")
        self.assertIn("[##############################] 100.0%", res.err)
        self.assertIn("(1000/1000 bytes)", res.err)
        self.assertTrue(res.err.endswith("\n"))

    def test_progress_intermediate_updates_and_empty_file(self):
        path = self.write("big.bin", b"y" * 250)
        stream = io.StringIO()
        old = hash_checker.CHUNK_SIZE
        hash_checker.CHUNK_SIZE = 100
        try:
            digest = hash_checker.compute_hash(
                path, "sha256", progress=True, progress_stream=stream)
        finally:
            hash_checker.CHUNK_SIZE = old
        self.assertEqual(digest, hashlib.sha256(b"y" * 250).hexdigest())
        out = stream.getvalue()
        self.assertIn("40.0% (100/250 bytes)", out)
        self.assertIn("80.0% (200/250 bytes)", out)
        self.assertIn("100.0% (250/250 bytes)", out)
        empty = self.write("empty.bin", b"")
        stream = io.StringIO()
        hash_checker.compute_hash(empty, "sha256", progress=True,
                                  progress_stream=stream)
        self.assertIn("100.0% (0/0 bytes)", stream.getvalue())

    def test_progress_in_verify_and_check_modes(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        res = run_cli(["--progress", "--verify", digest, path])
        self.assertEqual(res.code, 0)
        self.assertIn("MATCH", res.out)
        self.assertIn("100.0%", res.err)
        sums = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--progress", "--generate", sums, path])
        self.assertEqual(res.code, 0)
        self.assertIn("100.0%", res.err)
        res = run_cli(["--progress", "--check", sums])
        self.assertEqual(res.code, 0)
        self.assertIn(": OK", res.out)
        self.assertIn("100.0%", res.err)

    def test_no_progress_by_default(self):
        path = self.write("a.txt", b"abc")
        res = run_cli([path])
        self.assertEqual(res.err, "")

    def test_empty_exclude_pattern_refused(self):
        # REGRESSION: --exclude '' matched nothing and was silently
        # ignored while the user believed files were being skipped.
        path = self.write("a.txt", b"abc")
        res = run_cli(["--exclude", "", path])
        self.assertEqual(res.code, 2)
        self.assertIn("--exclude pattern must not be empty", res.err)
        self.assertEqual(res.out, "")



class FollowSymlinksTest(unittest.TestCase):
    """--follow-symlinks: follow symlinks inside a walked tree.

    Without the flag, symlinks inside a walked tree (to files and to
    directories) are skipped and reported; a path named explicitly
    is always followed. With it, a symlinked file is hashed under
    the symlink's own path and a symlinked directory is descended,
    with ancestor loops pruned and non-regular targets refused.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def make_tree(self):
        tree = os.path.join(self.dir, "tree")
        os.makedirs(os.path.join(tree, "sub"))
        outside = os.path.join(self.dir, "outside")
        os.makedirs(outside)
        with open(os.path.join(tree, "a.txt"), "wb") as fh:
            fh.write(b"abc")
        with open(os.path.join(tree, "sub", "b.txt"), "wb") as fh:
            fh.write(b"q")
        with open(os.path.join(outside, "ext.txt"), "wb") as fh:
            fh.write(b"xyz")
        return tree, outside

    def test_symlinked_file_skipped_by_default_hashed_with_flag(self):
        tree, outside = self.make_tree()
        link = os.path.join(tree, "linkfile.txt")
        os.symlink(os.path.join(outside, "ext.txt"), link)
        # A symlink to a file inside the tree gets its own line too:
        # both paths are covered, with the same digest.
        alink = os.path.join(tree, "alink.txt")
        os.symlink("a.txt", alink)

        res = run_cli([tree])
        self.assertEqual(res.code, 2)
        self.assertIn("Symlinked file (not followed)", res.err)
        self.assertNotIn("linkfile.txt", res.out)
        self.assertNotIn("alink.txt", res.out)

        res = run_cli(["--follow-symlinks", tree])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(
            hashlib.sha256(b"xyz").hexdigest() + "  " + link, res.out)
        self.assertIn(
            hashlib.sha256(b"abc").hexdigest() + "  " + alink, res.out)
        self.assertIn(
            hashlib.sha256(b"abc").hexdigest() + "  "
            + os.path.join(tree, "a.txt"), res.out)

    def test_explicit_symlink_is_followed_without_flag(self):
        tree, outside = self.make_tree()
        link = os.path.join(tree, "linkfile.txt")
        os.symlink(os.path.join(outside, "ext.txt"), link)
        res = run_cli([link])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(hashlib.sha256(b"xyz").hexdigest(), res.out)

    def test_symlinked_directory_descended_only_with_flag(self):
        tree, outside = self.make_tree()
        os.symlink(outside, os.path.join(tree, "linkdir"))
        res = run_cli([tree])
        self.assertEqual(res.code, 2)
        self.assertIn("Symlinked directory (not followed)", res.err)
        self.assertNotIn("ext.txt", res.out)

        res = run_cli(["--follow-symlinks", tree])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(
            hashlib.sha256(b"xyz").hexdigest() + "  "
            + os.path.join(tree, "linkdir", "ext.txt"), res.out)

    def test_directory_loop_is_pruned_not_walked_forever(self):
        tree, _outside = self.make_tree()
        # sub/loop -> tree: an ancestor of itself.
        os.symlink("..", os.path.join(tree, "sub", "loop"))
        proc = subprocess.run(
            [sys.executable, hash_checker.__file__,
             "--follow-symlinks", tree],
            capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"Symlinked directory loop (not followed)",
                      proc.stderr)
        self.assertIn(b"a.txt", proc.stdout)
        # The tree is hashed once, not once per trip around the loop.
        self.assertEqual(proc.stdout.count(b"a.txt"), 1)

    def test_broken_and_self_looping_symlinks_are_clean_problems(self):
        tree, _outside = self.make_tree()
        os.symlink("/nonexistent", os.path.join(tree, "broken.txt"))
        os.symlink("selfloop", os.path.join(tree, "selfloop"))
        for argv in ([tree], ["--follow-symlinks", tree]):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn("Broken symlink", res.err)
            self.assertIn("Symlink loop", res.err)
            self.assertIn("a.txt", res.out)

    def test_symlink_to_fifo_is_refused_fast_with_flag(self):
        tree, outside = self.make_tree()
        fifo = os.path.join(outside, "pipe")
        os.mkfifo(fifo)
        os.symlink(fifo, os.path.join(tree, "pipelink"))
        proc = subprocess.run(
            [sys.executable, hash_checker.__file__,
             "--follow-symlinks", tree],
            capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"Not a regular file", proc.stderr)
        self.assertIn(b"a.txt", proc.stdout)

    def test_composes_with_generate_and_exclude(self):
        tree, outside = self.make_tree()
        os.symlink(os.path.join(outside, "ext.txt"),
                   os.path.join(tree, "linkfile.txt"))
        os.symlink("a.txt", os.path.join(tree, "alink.txt"))
        os.symlink(outside, os.path.join(tree, "linkdir"))
        sums = os.path.join(self.dir, "sums.txt")
        res = run_cli(["--follow-symlinks", "--generate", sums,
                       "--exclude", "linkfile.txt",
                       "--exclude", "linkdir", tree])
        self.assertEqual(res.code, 0, res.err)
        with open(sums, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("alink.txt", content)
        self.assertNotIn("linkfile.txt", content)
        self.assertNotIn("ext.txt", content)
        # And the generated file verifies, symlink path included.
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("alink.txt: OK", res.out)

    def test_composes_with_size_filter_by_target_size(self):
        tree, outside = self.make_tree()
        big = os.path.join(outside, "big.bin")
        with open(big, "wb") as fh:
            fh.write(b"x" * 100)
        os.symlink(big, os.path.join(tree, "biglink.bin"))
        res = run_cli(["--follow-symlinks", "--max-size", "10", tree])
        self.assertEqual(res.code, 0, res.err)
        self.assertNotIn("biglink.bin", res.out)
        self.assertIn("1 file(s) skipped by size filter", res.err)

    def test_rejected_with_named_file_modes(self):
        tree, _outside = self.make_tree()
        path = os.path.join(tree, "a.txt")
        digest = hashlib.sha256(b"abc").hexdigest()
        for argv in (
            ["--follow-symlinks", "--verify", digest, path],
            ["--follow-symlinks", "--verify-all",
             f"sha256:{digest}", path],
            ["--follow-symlinks", "--compare", path, path],
            ["--follow-symlinks", "--check", path],
        ):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn("--follow-symlinks cannot be combined",
                          res.err)

    def test_version_is_1_15_0(self):
        self.assertEqual(hash_checker.__version__, "1.15.0")


class OverlappingRootsFixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_problems_and_filter_counts_reported_once(self):
        # REGRESSION: overlapping roots (a directory and its own
        # subdirectory, or the same directory twice) hashed each
        # file once, but reported each skipped entry and counted
        # each size-filtered file once per root — a broken symlink
        # under both roots was reported twice, and the size-filter
        # message claimed 2 files skipped for a single file.
        sub = os.path.join(self.dir, "sub")
        os.makedirs(sub)
        self.write("sub/b.txt", b"q")
        self.write("a.log", b"abc")
        os.symlink("/nonexistent", os.path.join(sub, "broken.txt"))

        res = run_cli(["--min-size", "100", sub, sub])
        self.assertEqual(res.code, 2)
        self.assertIn("1 file(s) skipped by size filter", res.err)
        self.assertEqual(res.err.count("Broken symlink"), 1)

        files, problems, excluded, size_filtered = \
            hash_checker.collect_files(
                [self.dir, sub], exclude=["*.log"], min_size=100)
        self.assertEqual(excluded, 1)
        self.assertEqual(size_filtered, 1)
        self.assertEqual(len(problems), 1)
        self.assertEqual(files, [])


class ManifestJsonTest(unittest.TestCase):
    """--manifest-json: JSON manifest instead of checksum lines."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def load(self, path: str) -> dict:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def test_manifest_file_recursive_sorted_entries(self):
        a = self.write("tree/a.txt", b"abc")
        b = self.write("tree/sub/b.bin", b"\x00\x01\x02\x03")
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", out,
                       os.path.join(self.dir, "tree")])
        self.assertEqual(res.code, 0, res.err)
        # Summary only on stdout; no checksum lines.
        self.assertEqual(
            res.out,
            f"Wrote 2 manifest entries to {out} (sha256)\n")
        manifest = self.load(out)
        self.assertEqual(manifest["format"], "hash-checker-manifest")
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(
            manifest["generated_by"],
            f"hash_checker {hash_checker.__version__}")
        self.assertEqual(manifest["algorithm"], "sha256")
        self.assertIs(manifest["hmac"], False)
        self.assertIsNone(manifest["digest_length"])
        self.assertEqual(manifest["count"], 2)
        self.assertEqual(manifest["total_size"], 7)
        self.assertEqual(manifest["files"], [
            {"path": a, "algorithm": "sha256",
             "digest": hashlib.sha256(b"abc").hexdigest(), "size": 3},
            {"path": b, "algorithm": "sha256",
             "digest": hashlib.sha256(b"\x00\x01\x02\x03").hexdigest(),
             "size": 4},
        ])
        # No timestamp: a re-run over the unchanged tree is identical.
        first = Path(out).read_bytes()
        res = run_cli(["--manifest-json", out,
                       os.path.join(self.dir, "tree")])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(Path(out).read_bytes(), first)

    def test_manifest_stdout_is_pure_json(self):
        path = self.write("a.txt", b"abc")
        res = run_cli(["--manifest-json", "-", path])
        self.assertEqual(res.code, 0, res.err)
        manifest = json.loads(res.out)  # nothing but JSON on stdout
        self.assertEqual(manifest["count"], 1)
        self.assertEqual(manifest["files"][0]["path"], path)
        self.assertEqual(
            manifest["files"][0]["digest"],
            hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(res.err, "")

    def test_manifest_composes_with_exclude_size_and_algo(self):
        keep = self.write("tree/keep.txt", b"keep")
        self.write("tree/skip.log", b"skip")
        self.write("tree/tiny.txt", b"x")
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", out, "--algo", "sha512",
                       "--exclude", "*.log", "--min-size", "2",
                       os.path.join(self.dir, "tree")])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("(sha512)", res.out)
        self.assertIn("1 file(s) skipped by size filter", res.err)
        manifest = self.load(out)
        self.assertEqual(manifest["algorithm"], "sha512")
        self.assertEqual(
            [entry["path"] for entry in manifest["files"]], [keep])
        self.assertEqual(
            manifest["files"][0]["digest"],
            hashlib.sha512(b"keep").hexdigest())

    def test_manifest_shake_and_hmac(self):
        path = self.write("a.txt", b"abc")
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", out, "--algo", "shake_256",
                       "--digest-length", "48", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("(shake_256-48)", res.out)
        manifest = self.load(out)
        self.assertEqual(manifest["algorithm"], "shake_256")
        self.assertEqual(manifest["digest_length"], 48)
        self.assertEqual(
            manifest["files"][0]["digest"],
            hashlib.shake_256(b"abc").hexdigest(48))

        res = run_cli(["--manifest-json", out, "--hmac",
                       "--key", "topsecret", path])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("(hmac-sha256)", res.out)
        self.assertNotIn("topsecret", res.out)
        self.assertNotIn("topsecret", Path(out).read_text("utf-8"))
        manifest = self.load(out)
        self.assertIs(manifest["hmac"], True)
        self.assertEqual(
            manifest["files"][0]["digest"],
            hmac.new(b"topsecret", b"abc", hashlib.sha256).hexdigest())

    def test_manifest_composes_with_generate(self):
        a = self.write("tree/a.txt", b"abc")
        sums = os.path.join(self.dir, "sums.txt")
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--generate", sums, "--manifest-json", out,
                       os.path.join(self.dir, "tree")])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(f"Wrote 1 checksum(s) to {sums} (sha256)", res.out)
        self.assertIn(f"Wrote 1 manifest entry to {out} (sha256)", res.out)
        self.assertEqual(self.load(out)["files"][0]["path"], a)
        res = run_cli(["--check", sums])
        self.assertEqual(res.code, 0, res.err)
        # Same file for both outputs, and '-' with --generate, refuse.
        res = run_cli(["--generate", out, "--manifest-json", out, a])
        self.assertEqual(res.code, 2)
        self.assertIn("same file", res.err)
        res = run_cli(["--generate", sums, "--manifest-json", "-", a])
        self.assertEqual(res.code, 2)
        self.assertIn("--manifest-json -", res.err)
        # A bad manifest path leaves no fresh checksum file behind.
        bad = os.path.join(self.dir, "no-such-dir", "manifest.json")
        fresh = os.path.join(self.dir, "fresh-sums.txt")
        res = run_cli(["--generate", fresh, "--manifest-json", bad, a])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot write", res.err)
        self.assertFalse(os.path.exists(fresh))

    def test_manifest_inside_walked_dir_and_only_input(self):
        a = self.write("tree/a.txt", b"abc")
        out = os.path.join(self.dir, "tree", "manifest.json")
        self.write("tree/manifest.json", b"stale")
        res = run_cli(["--manifest-json", out,
                       os.path.join(self.dir, "tree")])
        self.assertEqual(res.code, 0, res.err)
        # The manifest itself is never hashed, even inside the tree.
        self.assertEqual(
            [entry["path"] for entry in self.load(out)["files"]], [a])
        # As the only input it must refuse, not wipe the file.
        res = run_cli(["--manifest-json", a, a])
        self.assertEqual(res.code, 2)
        self.assertIn("only file to hash", res.err)
        self.assertEqual(Path(a).read_bytes(), b"abc")

    def test_manifest_error_writes_nothing(self):
        out = os.path.join(self.dir, "manifest.json")
        Path(out).write_text("previous manifest\n", encoding="utf-8")
        res = run_cli(["--manifest-json", out,
                       os.path.join(self.dir, "nope.txt")])
        self.assertEqual(res.code, 2)
        self.assertIn("No such file", res.err)
        self.assertEqual(
            Path(out).read_text(encoding="utf-8"), "previous manifest\n")
        # '-' prints no partial JSON on error either.
        res = run_cli(["--manifest-json", "-",
                       os.path.join(self.dir, "nope.txt")])
        self.assertEqual(res.code, 2)
        self.assertEqual(res.out, "")
        # Empty path and missing parent are clean errors.
        path = self.write("a.txt", b"abc")
        res = run_cli(["--manifest-json", "", path])
        self.assertEqual(res.code, 2)
        self.assertIn("must not be empty", res.err)
        res = run_cli(["--manifest-json",
                       os.path.join(self.dir, "no-dir", "m.json"), path])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot write", res.err)

    def test_manifest_empty_directory(self):
        empty = os.path.join(self.dir, "empty")
        os.makedirs(empty)
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", out, empty])
        self.assertEqual(res.code, 0, res.err)
        manifest = self.load(out)
        self.assertEqual(manifest["count"], 0)
        self.assertEqual(manifest["total_size"], 0)
        self.assertEqual(manifest["files"], [])

    def test_manifest_rejected_combinations(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        out = os.path.join(self.dir, "manifest.json")
        for argv in (
            ["--manifest-json", out, "--verify", digest, path],
            ["--manifest-json", out, "--verify-all",
             f"sha256:{digest}", path],
            ["--manifest-json", out, "--compare", path, path],
            ["--manifest-json", out, "--check", out],
        ):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn("--manifest-json cannot be combined", res.err)
            self.assertFalse(os.path.exists(out), argv)

    def test_manifest_non_utf8_filename_roundtrips(self):
        raw_dir = os.fsencode(self.dir)
        fd = os.open(os.path.join(raw_dir, b"bad\xffname.txt"),
                     os.O_CREAT | os.O_WRONLY)
        os.write(fd, b"abc")
        os.close(fd)
        path = os.fsdecode(os.path.join(raw_dir, b"bad\xffname.txt"))
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", out, path])
        self.assertEqual(res.code, 0, res.err)
        # Pure-ASCII JSON text, and json.loads restores the exact
        # surrogateescape path, hence the original filename bytes.
        raw = Path(out).read_bytes()
        raw.decode("ascii")
        self.assertEqual(self.load(out)["files"][0]["path"], path)


class ExcludeSegmentGlobFixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_star_does_not_cross_slash(self):
        # REGRESSION: _matches_exclude handed the whole relative
        # path to fnmatch.fnmatch, whose "*" DOES cross "/" — so
        # --exclude 'sub/*.tmp' also excluded sub/deep/b.tmp,
        # contradicting the documented per-segment rule. Only
        # sub/a.tmp may be excluded here.
        self.write("sub/a.tmp", b"a")
        deep = self.write("sub/deep/b.tmp", b"b")
        top = self.write("top.tmp", b"t")
        res = run_cli(["--exclude", "sub/*.tmp", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(deep, res.out)
        self.assertIn(top, res.out)
        self.assertNotIn("a.tmp", res.out)

    def test_double_star_crosses_segments(self):
        self.write("build/x.o", b"x")
        self.write("build/sub/y.o", b"y")
        keep = self.write("src/z.o", b"z")
        self.write("src/deep/w.tmp", b"w")
        top_tmp = self.write("top.tmp", b"t")
        # build/** excludes at any depth under build/.
        res = run_cli(["--exclude", "build/**", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(keep, res.out)
        self.assertNotIn("x.o", res.out)
        self.assertNotIn("y.o", res.out)
        # **/*.tmp excludes .tmp at any depth, top level included
        # ("**" matches zero segments there).
        res = run_cli(["--exclude", "**/*.tmp", self.dir])
        self.assertEqual(res.code, 0, res.err)
        self.assertNotIn("w.tmp", res.out)
        self.assertNotIn(top_tmp, res.out)
        # Unit-level: '?' and character classes stay in-segment too.
        self.assertTrue(hash_checker._glob_match("sub/?.tmp", "sub/a.tmp"))
        self.assertFalse(
            hash_checker._glob_match("sub/?.tmp", "sub/deep/a.tmp"))
        self.assertTrue(
            hash_checker._glob_match("a/**/b.txt", "a/b.txt"))
        self.assertTrue(
            hash_checker._glob_match("a/**/b.txt", "a/x/y/b.txt"))
        self.assertFalse(
            hash_checker._glob_match("a/*/b.txt", "a/x/y/b.txt"))


class VerifyManifestTest(unittest.TestCase):
    """--verify-manifest: verify files against a --manifest-json file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def make_manifest(self, *paths: str,
                      extra: list[str] | None = None) -> str:
        out = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", out, *(extra or []), *paths])
        self.assertEqual(res.code, 0, res.err)
        return out

    def edit_manifest(self, path: str, mutate) -> str:
        with open(path, encoding="utf-8") as fh:
            document = json.load(fh)
        mutate(document)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(document, fh)
        return path

    def test_roundtrip_all_ok(self):
        a = self.write("tree/a.txt", b"abc")
        b = self.write("tree/sub/b.txt", b"defg")
        manifest = self.make_manifest(os.path.join(self.dir, "tree"))
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{a}: OK\n{b}: OK\n")
        self.assertEqual(res.err, "")
        # --progress composes, on stderr only.
        res = run_cli(["--progress", "--verify-manifest", manifest])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(": OK", res.out)
        self.assertIn("100.0%", res.err)

    def test_tampered_and_missing_exit_1(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"def")
        manifest = self.make_manifest(a, b)
        with open(b, "wb") as fh:
            fh.write(b"tampered")
        os.unlink(a)
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 1)
        self.assertEqual(
            res.out, f"{a}: FAILED open or read\n{b}: FAILED\n")
        self.assertIn("1 computed checksum(s) did NOT match", res.err)
        self.assertIn("1 listed file(s) could not be read", res.err)

    def test_stdin_manifest(self):
        path = self.write("a.txt", b"abc")
        res = run_cli(["--manifest-json", "-", path])
        self.assertEqual(res.code, 0, res.err)
        fake_stdin = mock.Mock()
        fake_stdin.buffer = io.BytesIO(res.out.encode("utf-8"))
        with mock.patch.object(sys, "stdin", fake_stdin):
            res = run_cli(["--verify-manifest", "-"])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{path}: OK\n")
        # Malformed stdin is named as stdin, not as a file "-".
        fake_stdin.buffer = io.BytesIO(b"not json")
        with mock.patch.object(sys, "stdin", fake_stdin):
            res = run_cli(["--verify-manifest", "-"])
        self.assertEqual(res.code, 2)
        self.assertIn("stdin: malformed manifest", res.err)

    def test_manifest_decides_algo_and_digest_length(self):
        path = self.write("a.txt", b"abc")
        # Shake: neither --algo nor --digest-length needs repeating,
        # because the manifest records both.
        manifest = self.make_manifest(
            path, extra=["--algo", "shake_256", "--digest-length", "48"])
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{path}: OK\n")
        # Repeating the manifest's own values is accepted...
        res = run_cli(["--verify-manifest", manifest,
                       "--algo", "shake_256", "--digest-length", "48"])
        self.assertEqual(res.code, 0, res.err)
        # ...but disagreeing with the manifest is a usage error,
        # never a silent re-hash with the wrong parameters.
        for argv in (
            ["--verify-manifest", manifest, "--algo", "sha256"],
            ["--verify-manifest", manifest, "--digest-length", "32"],
            ["--verify-manifest", manifest, "--digest-length", "0"],
        ):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertEqual(res.out, "", argv)
        # --digest-length against a fixed-output manifest too.
        manifest = self.make_manifest(path)
        res = run_cli(["--verify-manifest", manifest,
                       "--digest-length", "32"])
        self.assertEqual(res.code, 2)
        self.assertIn("--digest-length only applies", res.err)

    def test_hmac_manifest_needs_its_key(self):
        secret = "s3cr3t-UNIQUE-KEY-9f27"
        path = self.write("a.txt", b"abc")
        manifest = self.make_manifest(
            path, extra=["--hmac", "--key", secret])
        # No key: usage error naming the key sources, not a FAILED.
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 2)
        self.assertIn('"hmac": true', res.err)
        self.assertEqual(res.out, "")
        # The right key verifies; the wrong key is a FAILED (exit 1).
        res = run_cli(["--verify-manifest", manifest, "--key", secret])
        self.assertEqual(res.code, 0, res.err)
        self.assertNotIn(secret, res.out + res.err)
        res = run_cli(["--verify-manifest", manifest, "--key", "wrong"])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.out, f"{path}: FAILED\n")
        # A key given for a plain manifest is a usage error, not a
        # misleading all-FAILED run.
        manifest = self.make_manifest(path)
        res = run_cli(["--verify-manifest", manifest, "--key", secret])
        self.assertEqual(res.code, 2)
        self.assertIn('"hmac": false', res.err)
        self.assertNotIn(secret, res.out + res.err)

    def test_malformed_manifests_exit_2(self):
        path = self.write("a.txt", b"abc")
        cases = []

        def case(name, mutate):
            manifest = self.make_manifest(path)
            self.edit_manifest(manifest, mutate)
            cases.append((name, manifest))

        case("wrong format",
             lambda d: d.update(format="something-else"))
        case("unsupported version", lambda d: d.update(version=2))
        case("unknown algorithm",
             lambda d: (d.update(algorithm="sha999"),
                        d["files"][0].update(algorithm="sha999")))
        case("hmac not bool", lambda d: d.update(hmac="yes"))
        case("digest_length on fixed algo",
             lambda d: d.update(digest_length=32))
        case("files not a list", lambda d: d.update(files={}))
        case("count disagrees", lambda d: d.update(count=5))
        case("total_size disagrees", lambda d: d.update(total_size=99))
        case("entry algorithm disagrees",
             lambda d: d["files"][0].update(algorithm="md5"))
        case("entry without path",
             lambda d: d["files"][0].pop("path"))
        case("entry digest wrong length",
             lambda d: d["files"][0].update(digest="ab12"))
        case("entry digest not hex",
             lambda d: d["files"][0].update(digest="z" * 64))
        case("entry size negative",
             lambda d: (d["files"][0].update(size=-1),
                        d.update(total_size=-1)))
        for name, manifest in cases:
            res = run_cli(["--verify-manifest", manifest])
            self.assertEqual(res.code, 2, name)
            self.assertIn("malformed manifest", res.err, name)
            self.assertEqual(res.out, "", name)
        # Not JSON at all, and JSON that is not an object.
        for name, text in (("invalid json", "not json"),
                           ("top-level list", "[]")):
            manifest = self.write("bad.json", text.encode())
            res = run_cli(["--verify-manifest", manifest])
            self.assertEqual(res.code, 2, name)
            self.assertIn("malformed manifest", res.err, name)

    def test_size_mismatch_is_failed_and_uppercase_digest_ok(self):
        path = self.write("a.txt", b"abc")
        manifest = self.make_manifest(path)
        # Digest correct but recorded size wrong: the file is not
        # what the manifest describes, so FAILED, exit 1.
        self.edit_manifest(
            manifest, lambda d: (d["files"][0].update(size=4),
                                 d.update(total_size=4)))
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.out, f"{path}: FAILED\n")
        # An uppercase digest (hand-edited manifest) still verifies,
        # like --check's case-insensitive hex.
        manifest = self.make_manifest(path)
        self.edit_manifest(
            manifest,
            lambda d: d["files"][0].update(
                digest=d["files"][0]["digest"].upper()))
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{path}: OK\n")

    def test_empty_manifest_and_missing_manifest(self):
        empty = os.path.join(self.dir, "empty")
        os.makedirs(empty)
        manifest = self.make_manifest(empty)
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, "")
        res = run_cli(["--verify-manifest",
                       os.path.join(self.dir, "nope.json")])
        self.assertEqual(res.code, 2)
        self.assertIn("cannot read", res.err)
        res = run_cli(["--verify-manifest", ""])
        self.assertEqual(res.code, 2)
        self.assertIn("must not be empty", res.err)
        res = run_cli(["--verify-manifest", self.dir])
        self.assertEqual(res.code, 2)
        self.assertIn("Is a directory", res.err)

    def test_manifest_fifo_is_refused_fast(self):
        fifo = os.path.join(self.dir, "pipe")
        os.mkfifo(fifo)
        proc = subprocess.run(
            [sys.executable, hash_checker.__file__,
             "--verify-manifest", fifo],
            capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"Not a regular file", proc.stderr)

    def test_rejected_combinations(self):
        path = self.write("a.txt", b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        manifest = self.make_manifest(path)
        out = os.path.join(self.dir, "out.txt")
        for argv in (
            ["--verify-manifest", manifest, "--check", manifest],
            ["--verify-manifest", manifest, "--verify", digest],
            ["--verify-manifest", manifest,
             "--verify-all", f"sha256:{digest}"],
            ["--verify-manifest", manifest, "--compare"],
            ["--verify-manifest", manifest, "--generate", out],
            ["--verify-manifest", manifest, "--manifest-json", out],
            ["--verify-manifest", manifest, "--exclude", "*.log"],
            ["--verify-manifest", manifest, "--min-size", "1"],
            ["--verify-manifest", manifest, "--follow-symlinks"],
        ):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn(
                "--verify-manifest cannot be combined", res.err, argv)
            self.assertEqual(res.out, "", argv)
        self.assertFalse(os.path.exists(out))
        res = run_cli(["--verify-manifest", manifest, path])
        self.assertEqual(res.code, 2)
        self.assertIn("takes no PATH arguments", res.err)

    def test_non_utf8_filename_roundtrips(self):
        raw_dir = os.fsencode(self.dir)
        fd = os.open(os.path.join(raw_dir, b"bad\xffname.txt"),
                     os.O_CREAT | os.O_WRONLY)
        os.write(fd, b"abc")
        os.close(fd)
        path = os.fsdecode(os.path.join(raw_dir, b"bad\xffname.txt"))
        manifest = self.make_manifest(path)
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 0, res.err)
        self.assertEqual(res.out, f"{path}: OK\n")


class NonRegularOutputFixTest(unittest.TestCase):
    """--generate / --manifest-json must not replace a non-regular file.

    REGRESSION: both outputs are written by atomic temp-file +
    os.replace with no regularity check on the target, so naming
    an existing FIFO, socket, or device node replaced that node
    with a regular file and reported success ("--generate
    /dev/null FILE" destroyed /dev/null where permissions
    allowed). The target is now refused up front, like every
    other non-regular path this tool is handed.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_generate_and_manifest_refuse_fifo_target(self):
        path = os.path.join(self.dir, "a.txt")
        Path(path).write_bytes(b"abc")
        fifo = os.path.join(self.dir, "pipe")
        os.mkfifo(fifo)
        for argv in (["--generate", fifo, path],
                     ["--manifest-json", fifo, path]):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertIn("Not a regular file", res.err, argv)
            self.assertEqual(res.out, "", argv)
            # The FIFO is still a FIFO, not a replaced regular file.
            self.assertTrue(stat.S_ISFIFO(os.stat(fifo).st_mode), argv)


class DiffManifestTest(unittest.TestCase):
    """--diff-manifest: compare two --manifest-json documents."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def make_manifest(self, name: str, *paths: str,
                      extra: list[str] | None = None) -> str:
        out = os.path.join(self.dir, name)
        res = run_cli(["--manifest-json", out, *(extra or []), *paths])
        self.assertEqual(res.code, 0, res.err)
        return out

    def edit_manifest(self, path: str, mutate) -> str:
        with open(path, encoding="utf-8") as fh:
            document = json.load(fh)
        mutate(document)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(document, fh)
        return path

    def test_added_removed_changed_unchanged(self):
        a = self.write("a.txt", b"abc")
        b = self.write("b.txt", b"def")
        c = self.write("c.txt", b"ghi")
        old = self.make_manifest("old.json", a, b, c)
        self.write("b.txt", b"defg")
        d = self.write("d.txt", b"new")
        new = self.make_manifest("new.json", a, b, d)
        res = run_cli(["--diff-manifest", old, new])
        self.assertEqual(res.code, 1)
        self.assertEqual(res.err, "")
        lines = res.out.splitlines()
        self.assertEqual(lines[0], f"added: {d} (3 bytes)")
        self.assertEqual(lines[1], f"removed: {c} (3 bytes)")
        self.assertEqual(lines[2], f"changed: {b}")
        self.assertIn("old: sha256:", lines[3])
        self.assertIn("(3 bytes)", lines[3])
        self.assertIn("new: sha256:", lines[4])
        self.assertIn("(4 bytes)", lines[4])
        self.assertEqual(lines[5], f"unchanged: {a}")
        self.assertEqual(
            lines[6],
            "summary: 1 added, 1 removed, 1 changed, 1 unchanged")
        # The reverse diff swaps added/removed.
        res = run_cli(["--diff-manifest", new, old])
        self.assertEqual(res.code, 1)
        self.assertIn(f"added: {c} (3 bytes)", res.out)
        self.assertIn(f"removed: {d} (3 bytes)", res.out)

    def test_identical_manifests_exit_0(self):
        a = self.write("a.txt", b"abc")
        old = self.make_manifest("old.json", a)
        new = self.make_manifest("new.json", a)
        # generated_by is not compared: a manifest from another
        # version of the tool still diffs clean.
        self.edit_manifest(
            new, lambda doc: doc.update(
                generated_by="hash_checker 0.0.1"))
        res = run_cli(["--diff-manifest", old, new])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn(f"unchanged: {a}", res.out)
        self.assertIn(
            "summary: 0 added, 0 removed, 0 changed, 1 unchanged",
            res.out)
        self.assertIn("manifests are identical", res.out)
        # Empty manifests are identical too.
        empty_dir = os.path.join(self.dir, "empty")
        os.makedirs(empty_dir)
        empty_old = self.make_manifest("empty-old.json", empty_dir)
        empty_new = self.make_manifest("empty-new.json", empty_dir)
        res = run_cli(["--diff-manifest", empty_old, empty_new])
        self.assertEqual(res.code, 0, res.err)
        self.assertIn("manifests are identical", res.out)

    def test_stdin_for_one_side_only(self):
        a = self.write("a.txt", b"abc")
        old = self.make_manifest("old.json", a)
        res = run_cli(["--manifest-json", "-", a])
        self.assertEqual(res.code, 0, res.err)
        for argv in (["--diff-manifest", old, "-"],
                     ["--diff-manifest", "-", old]):
            fake_stdin = mock.Mock()
            fake_stdin.buffer = io.BytesIO(res.out.encode("utf-8"))
            with mock.patch.object(sys, "stdin", fake_stdin):
                diff = run_cli(argv)
            self.assertEqual(diff.code, 0, argv)
            self.assertIn("manifests are identical", diff.out)
        # Both sides from stdin cannot work: exit 2, not a
        # malformed-manifest error from the second (empty) read.
        diff = run_cli(["--diff-manifest", "-", "-"])
        self.assertEqual(diff.code, 2)
        self.assertIn("both", diff.err)
        self.assertEqual(diff.out, "")

    def test_malformed_or_missing_manifest_exit_2(self):
        a = self.write("a.txt", b"abc")
        old = self.make_manifest("old.json", a)
        bad = self.write("bad.json", b"not json")
        for argv in (["--diff-manifest", old, bad],
                     ["--diff-manifest", bad, old],
                     ["--diff-manifest", old,
                      os.path.join(self.dir, "missing.json")],
                     ["--diff-manifest", "", old],
                     ["--diff-manifest", old, ""]):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertEqual(res.out, "", argv)
        # A schema violation (wrong digest length) is rejected
        # whole, exactly as --verify-manifest rejects it.
        wrong = self.make_manifest("wrong.json", a)
        self.edit_manifest(
            wrong,
            lambda doc: doc["files"][0].update(digest="abcd"))
        res = run_cli(["--diff-manifest", old, wrong])
        self.assertEqual(res.code, 2)
        self.assertIn("malformed manifest", res.err)

    def test_algorithm_hmac_and_shake_length_differences(self):
        a = self.write("a.txt", b"abc")
        sha = self.make_manifest("sha.json", a)
        # Different algorithm: reported, shared path changed,
        # exit 1 — even though the file itself never changed.
        md5 = self.make_manifest("md5.json", a, extra=["--algo", "md5"])
        res = run_cli(["--diff-manifest", sha, md5])
        self.assertEqual(res.code, 1)
        self.assertIn("algorithm: sha256 -> md5", res.out)
        self.assertIn(f"changed: {a}", res.out)
        self.assertIn("old: sha256:", res.out)
        self.assertIn("new: md5:", res.out)
        self.assertNotIn("unchanged:", res.out)
        # HMAC vs plain, same algorithm: the digests are not
        # comparable, so the shared path counts as changed.
        hmac_manifest = self.make_manifest(
            "hmac.json", a, extra=["--hmac", "--key", "secret"])
        res = run_cli(["--diff-manifest", sha, hmac_manifest])
        self.assertEqual(res.code, 1)
        self.assertIn("hmac: false -> true", res.out)
        self.assertIn(f"changed: {a}", res.out)
        self.assertIn("new: hmac-sha256:", res.out)
        self.assertNotIn("secret", res.out + res.err)
        # Two HMAC manifests of the same tree diff clean with no
        # key given — diffing never needs the key.
        hmac_again = self.make_manifest(
            "hmac2.json", a, extra=["--hmac", "--key", "secret"])
        res = run_cli(["--diff-manifest", hmac_manifest, hmac_again])
        self.assertEqual(res.code, 0, res.err)
        # Shake digest_length difference.
        shake32 = self.make_manifest(
            "shake32.json", a,
            extra=["--algo", "shake_256", "--digest-length", "32"])
        shake48 = self.make_manifest(
            "shake48.json", a,
            extra=["--algo", "shake_256", "--digest-length", "48"])
        res = run_cli(["--diff-manifest", shake32, shake48])
        self.assertEqual(res.code, 1)
        self.assertIn("digest_length: 32 -> 48", res.out)
        self.assertIn("old: shake_256-32:", res.out)
        self.assertIn("new: shake_256-48:", res.out)

    def test_size_only_difference_counts_as_changed(self):
        a = self.write("a.txt", b"abc")
        old = self.make_manifest("old.json", a)
        new = self.make_manifest("new.json", a)
        # Same digest, different recorded size (and total_size
        # kept consistent so the manifest itself stays valid).
        def grow(doc):
            doc["files"][0]["size"] = 4
            doc["total_size"] = 4
        self.edit_manifest(new, grow)
        res = run_cli(["--diff-manifest", old, new])
        self.assertEqual(res.code, 1)
        self.assertIn(f"changed: {a}", res.out)
        self.assertIn("(3 bytes)", res.out)
        self.assertIn("(4 bytes)", res.out)
        # A size recorded on one side only is also a difference.
        new = self.make_manifest("new.json", a)
        def drop_size(doc):
            del doc["files"][0]["size"]
            del doc["total_size"]
        self.edit_manifest(new, drop_size)
        res = run_cli(["--diff-manifest", old, new])
        self.assertEqual(res.code, 1)
        self.assertIn("size not recorded", res.out)

    def test_cannot_be_combined_with_other_modes(self):
        a = self.write("a.txt", b"abc")
        old = self.make_manifest("old.json", a)
        new = self.make_manifest("new.json", a)
        for argv in (
            ["--diff-manifest", old, new, a],
            ["--diff-manifest", old, new, "--algo", "sha256"],
            ["--diff-manifest", old, new, "--digest-length", "32"],
            ["--diff-manifest", old, new, "--progress"],
            ["--diff-manifest", old, new, "--compare"],
            ["--diff-manifest", old, new, "--check", "x.txt"],
            ["--diff-manifest", old, new, "--verify-manifest", old],
            ["--diff-manifest", old, new, "--manifest-json", "x.json"],
            ["--diff-manifest", old, new, "--generate", "x.txt"],
            ["--diff-manifest", old, new, "--exclude", "*.log"],
            ["--diff-manifest", old, new, "--min-size", "1"],
            ["--diff-manifest", old, new, "--follow-symlinks"],
            ["--diff-manifest", old, new, "--key", "secret"],
            ["--diff-manifest", old, new, "--hmac", "--key", "secret"],
        ):
            res = run_cli(argv)
            self.assertEqual(res.code, 2, argv)
            self.assertEqual(res.out, "", argv)
            self.assertNotIn("secret", res.err, argv)


class DuplicateManifestPathFixTest(unittest.TestCase):
    """A manifest listing one path twice is malformed.

    REGRESSION: load_manifest accepted duplicate "path" entries,
    so a hand-written manifest listing a.txt twice with two
    different digests made --verify-manifest print both
    "a.txt: OK" and "a.txt: FAILED" for the same file (and an
    identical duplicate verified twice, exit 0). --manifest-json
    never writes duplicates (collect_files dedupes), so a
    duplicate is malformed, rejected whole with exit 2 — which
    also keeps --diff-manifest from having to guess which of two
    entries for one path is the real one.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_duplicate_path_rejected(self):
        path = os.path.join(self.dir, "a.txt")
        Path(path).write_bytes(b"abc")
        manifest = os.path.join(self.dir, "manifest.json")
        res = run_cli(["--manifest-json", manifest, path])
        self.assertEqual(res.code, 0, res.err)
        with open(manifest, encoding="utf-8") as fh:
            document = json.load(fh)
        # Conflicting duplicate: same path, different digest.
        conflicting = dict(document["files"][0], digest="0" * 64)
        document["files"].append(conflicting)
        document["count"] = 2
        document["total_size"] *= 2
        with open(manifest, "w", encoding="utf-8") as fh:
            json.dump(document, fh)
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 2)
        self.assertIn("duplicates the path", res.err)
        self.assertEqual(res.out, "")
        res = run_cli(["--diff-manifest", manifest, manifest])
        self.assertEqual(res.code, 2)
        self.assertIn("duplicates the path", res.err)
        # An identical duplicate is malformed too, not verified
        # twice with exit 0.
        document["files"][1] = dict(document["files"][0])
        with open(manifest, "w", encoding="utf-8") as fh:
            json.dump(document, fh)
        res = run_cli(["--verify-manifest", manifest])
        self.assertEqual(res.code, 2)
        self.assertIn("duplicates the path", res.err)


if __name__ == "__main__":
    unittest.main()
