# hash-checker

A tiny, dependency-free CLI to compute and verify file checksums
(`sha256`, `sha512`, `blake2b`, `md5`, `sha1`, `sha3_256`, `sha3_512`) — and, with `--hmac`, keyed HMAC digests using
the same algorithms. Python 3.10+, standard library only, works offline.

## Install

No dependencies. Just Python 3.10 or newer:

```bash
git clone https://github.com/shrullxander/hash-checker.git
cd hash-checker
python3 hash_checker.py --help
```

## Usage

Hash one or more files (default algorithm is `sha256`):

```bash
python3 hash_checker.py file.iso
python3 hash_checker.py --algo md5 file.zip
python3 hash_checker.py --algo sha1 a.txt b.txt c.txt
python3 hash_checker.py --algo sha512 file.iso
python3 hash_checker.py --algo blake2b file.iso
python3 hash_checker.py --algo sha3_256 file.iso
python3 hash_checker.py --algo sha3_512 file.iso
```

`sha512`, `blake2b`, and `sha3_512` produce 128-hex-character digests (64-byte
digests); `sha3_256` produces a 64-hex-character digest like `sha256`.
`--verify` checks the length and rejects a hash of the wrong size, so
passing a sha256 hash with `--algo sha512` fails loudly instead of
reporting a mismatch.

Hash a whole directory tree, recursively — one line per file, sorted by
path (directories passed as symlinks are followed, like symlinked files):

```bash
python3 hash_checker.py photos/
python3 hash_checker.py --algo md5 src/ docs/
```

Files and directories can be mixed; all output lines are sorted by path,
so repeated runs are identical. A file given twice — directly and inside
a walked directory, or twice on the command line — is hashed once, not
twice:

```bash
python3 hash_checker.py README.md src/
```

Verify a file against a published hash. Exit code `0` on match,
`1` on mismatch — the words `MATCH` / `MISMATCH` are printed either way:

```bash
python3 hash_checker.py --verify e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 empty.txt
# MATCH: empty.txt (sha256)
#   e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

python3 hash_checker.py --verify 0000... file.iso; echo $?
# MISMATCH: file.iso (sha256)
#   expected: 0000...
#   actual:   ab12...
# 1
```

Output format for plain hashing is `sha256sum`-compatible
(`<hex digest>  <path>`), so results can be compared directly:

```bash
python3 hash_checker.py file.iso | sha256sum --check -
```

Write the same lines to a checksum file instead of printing them with
`--generate` (same format, same escaping; works with `--algo` and
`--hmac` too). The output file itself is never hashed, even when it
sits inside a walked directory, and on any hashing error nothing is
written — a partial checksum file would look complete to whoever
checks against it:

```bash
python3 hash_checker.py --generate checksums.txt photos/
python3 hash_checker.py --generate checksums.txt --algo sha512 src/
sha256sum --check checksums.txt
```

Filenames containing a backslash or a newline are escaped the way GNU
`sha256sum` does it (backslash becomes `\\`, newline becomes `\n`, and
the line is prefixed with `\`), so the output stays one line per file
and `--check` keeps working for those names too.

## Checking a checksum file

`--check` reads a checksum file back — one `--generate` wrote, or any
`sha256sum`-style file — and verifies every listed file:

```bash
python3 hash_checker.py --check checksums.txt
# photos/a.jpg: OK
# photos/b.jpg: FAILED
# hash_checker: WARNING: 1 computed checksum(s) did NOT match

python3 hash_checker.py --check checksums.txt --algo sha512
python3 hash_checker.py --check sums.txt --hmac --key mysecret
```

Exit code `0` when every listed file matches, `1` when any file fails,
cannot be read, or any line is improperly formatted. Blank lines are
skipped. It accepts the two-space and one-space separators, the `*`
binary-mode marker, and `\`-prefixed escaped names. A filename that
starts with a space or a tab round-trips correctly — the separator is
read character-by-character, so the name's own leading blank is never
mistaken for part of the separator. Paths in the file
are resolved relative to the current directory, like GNU `sha256sum
--check`. `--check` cannot be combined with `--verify`, `--generate`,
or file arguments — the checksum file is its argument.

## HMAC mode

With `--hmac` the tool computes a keyed HMAC instead of a plain hash,
using `--algo` (default `sha256`; `sha512`, `blake2b`, `md5`, `sha1`,
`sha3_256`, and `sha3_512` also work). The key
comes from exactly one source:

```bash
python3 hash_checker.py --hmac --key mysecret file.iso
python3 hash_checker.py --hmac --key-file key.bin file.iso
python3 hash_checker.py --hmac --key-env MY_HMAC_KEY file.iso
```

Giving any `--key`, `--key-file`, or `--key-env` already enables HMAC
mode; `--hmac` just states the intent explicitly, and `--hmac` on its
own (without a key source) is an error. `--verify` works the same way
in HMAC mode — the expected value is the HMAC hex digest, and the
`MATCH` line reports `(hmac-sha256)` instead of `(sha256)`:

```bash
python3 hash_checker.py --hmac --key mysecret \
  --verify 4f7c9a... file.iso
# MATCH: file.iso (hmac-sha256)
```

Key handling rules:

- **The key is never printed, logged, or written to any file.** Error
  messages name only the key *source* (e.g. the environment variable
  name or the key-file path), never the key itself.
- **Prefer `--key-file` or `--key-env` over `--key`.** A `--key` value
  shows up in shell history and process lists; the other two do not.
- `--key-file` is read as raw bytes from a regular file, byte-for-byte
  (no trailing-newline stripping) — create it with
  `printf 'secret' > key.bin`, not `echo`. A FIFO, socket, or device
  node is refused as a key file, same as for hashed files.
- `--key-env` reads the named environment variable (UTF-8). An unset
  or empty variable is an error.
- An empty key is rejected, and giving more than one key source is an
  error.
- HMAC proves a file was produced by someone holding the key — but
  only while the key stays secret. If the key leaks, anyone can forge
  a matching HMAC. An HMAC is not a public-key signature: it cannot
  prove *who* signed, only that the signer held the shared key.

Exit codes:

| Code | Meaning |
| ---- | ------- |
| `0`  | success, or hash **MATCH** in `--verify` mode, or all checksums **OK** in `--check` mode |
| `1`  | hash **MISMATCH** in `--verify` mode, or a checksum **FAILED**, a listed file unreadable, or an improperly formatted line in `--check` mode |
| `2`  | usage error, missing/unreadable file, invalid `--verify` value, or a skipped entry while walking a directory |

## Honest limits

- **A matching hash proves the file is unchanged, not that it is safe.**
  A malicious file can be distributed together with a matching hash if the
  publisher (or the page listing the hash) is compromised. Only trust hashes
  from a source you trust, fetched over a channel you trust.
- **md5 and sha1 are broken for collision resistance.** They are offered
  only because publishers still ship md5/sha1 checksums. For any security
  purpose, use `sha256`, `sha512`, or `blake2b` (the default is sha256).
  md5/sha1 can still catch accidental corruption (truncated downloads, bit rot), but not a deliberate forgery.
- **No integrity of the hash itself.** If the hash you verify against was
  tampered with, `--verify` will happily report MATCH for a tampered file.
  This tool does not do signatures (GPG, Sigstore, etc.) and does not
  download anything.
- **Filename handling.** Output follows the `sha256sum` plain format,
  including its escaping: a filename containing a backslash or a
  newline is escaped (`\` becomes `\\`, newline becomes `\n`) and the
  line is prefixed with `\`, so `sha256sum --check` accepts the output
  for those names too.
- **Generated checksum files keep normal permissions.** `--generate`
  writes atomically (temp file + rename) and the finished file keeps
  the mode of a file it overwrites, or honours the umask for a new
  file — it is not left owner-only (0600).
- **Directories are walked recursively.** A directory argument hashes
  every regular file under it, sorted by path. Symlinked directories
  *inside* the tree are not followed (to avoid loops), and non-regular
  files (FIFOs, sockets, device nodes) and broken symlinks are skipped —
  each skipped entry is reported on stderr and makes the exit code `2`,
  so nothing is ever skipped silently. Only regular files are hashed at
  all: passing a FIFO, socket, or device node directly (e.g. `/dev/zero`)
  is refused with "Not a regular file" instead of hanging forever.
  `--verify` accepts a single file only, never a directory.

## License

MIT — see [LICENSE](LICENSE).
