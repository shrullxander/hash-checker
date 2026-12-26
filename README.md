# hash-checker

A tiny, dependency-free CLI to compute and verify file checksums
(`sha256`, `sha512`, `blake2b`, `md5`, `sha1`, `sha3_256`, `sha3_512`,
`shake_128`, `shake_256`) — and, with `--hmac`, keyed HMAC digests using
the same algorithms. Python 3.10+, standard library only, works offline.
Current version: v1.15.0.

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
python3 hash_checker.py --algo shake_128 file.iso
python3 hash_checker.py --algo shake_256 --digest-length 64 file.iso
```

`sha512`, `blake2b`, and `sha3_512` produce 128-hex-character digests (64-byte
digests); `sha3_256` produces a 64-hex-character digest like `sha256`.
`--verify` checks the length and rejects a hash of the wrong size, so
passing a sha256 hash with `--algo sha512` fails loudly instead of
reporting a mismatch.

## SHAKE: variable-length digests

`shake_128` and `shake_256` are extendable-output functions — the digest
length is yours to choose with `--digest-length` (bytes, default `32`,
allowed `1`–`1024`):

```bash
python3 hash_checker.py --algo shake_128 file.iso
# 64 hex chars, like sha256 (the default 32 bytes)

python3 hash_checker.py --algo shake_256 --digest-length 64 file.iso
# 128 hex chars

python3 hash_checker.py --algo shake_128 --digest-length 16 file.iso
# 32 hex chars
```

`--digest-length` only applies to the shake algorithms — giving it with
any other `--algo` is an error, not something silently ignored. The
length is part of the digest's identity: `--verify` and `--check` expect
the same `--digest-length` the digest was made with, and reject a digest
of any other length, exactly like a wrong-length sha256 hash is rejected
for `--algo sha512`. `--generate` and `--check` round-trip with shake
too, as long as both ends use the same length. The `MATCH` line and the
`--generate` summary name the length (`shake_128-32`, `shake_256-64`),
so a bare hex string is never ambiguous about how long it is. In HMAC
mode the shake HMAC is RFC 2104 HMAC over shake read out at the chosen
length (the key is hashed to that length when it exceeds the block
size: 168 bytes for shake_128, 136 for shake_256).

Hash a whole directory tree, recursively — one line per file, sorted by
path (a directory or file passed explicitly as a symlink is followed):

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

Verify one file against several published hashes at once with
`--verify-all` — one `ALGO:<hex>` pair per algorithm, repeatable.
Each pair is length-checked for its own algorithm (shake pairs use
`--digest-length`), one `<algo>: MATCH` / `<algo>: MISMATCH` line is
printed per algorithm, and the exit code is `0` only when every
algorithm matches, `1` when any mismatches. It works in HMAC mode
too, where each expected value is that algorithm's HMAC hex digest:

```bash
python3 hash_checker.py --verify-all sha256:<hex> --verify-all md5:<hex> --verify-all sha1:<hex> file.iso
# sha256: MATCH
# md5: MATCH
# sha1: MISMATCH
#   expected: ...
#   actual:   ...

python3 hash_checker.py --verify-all sha256:<hex> \
  --verify-all sha512:<hex> file.iso
python3 hash_checker.py --hmac --key mysecret \
  --verify-all sha256:<hex> --verify-all sha512:<hex> file.iso
# hmac-sha256: MATCH
# hmac-sha512: MATCH
```

`--verify-all` takes exactly one file (never a directory) and cannot
be combined with `--verify`, `--generate`, `--check`, or `--exclude`.

Hashing a large file? `--progress` shows a per-file progress bar on
stderr while hashing — stdout stays clean, so checksum lines remain
pipeable. It works in every mode that hashes (plain, `--verify`,
`--verify-all`, `--compare`, `--generate`, `--manifest-json`,
`--verify-manifest`, `--check`):

```bash
python3 hash_checker.py --progress big.iso
# stderr: big.iso: [###############---------------]  50.0% (536870912/1073741824 bytes)
```

Compare two files by hash with `--compare` — both files are hashed
with `--algo` (and the same key in HMAC mode) and the digests are
compared, so the files are never both loaded into memory and files of
any size work. Exit code `0` when the digests match, `1` when they
differ, `2` when a file cannot be read:

```bash
python3 hash_checker.py --compare backup.iso original.iso
# IDENTICAL: backup.iso original.iso (sha256)
#   ab12...

python3 hash_checker.py --compare a.txt b.txt; echo $?
# DIFFERENT: a.txt b.txt (sha256)
#   a.txt: ab12...
#   b.txt: cd34...
# 1

python3 hash_checker.py --compare --algo sha512 a.iso b.iso
python3 hash_checker.py --compare --hmac --key mysecret a.bin b.bin
python3 hash_checker.py --compare --algo shake_256 --digest-length 48 a.bin b.bin
```

The same file given twice (by any spelling) is hashed once and
reported `IDENTICAL`. `--compare` takes exactly two `PATH` files (never
directories) and cannot be combined with `--verify`, `--verify-all`,
`--generate`, `--check`, or `--exclude`.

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
checks against it. If the output file is the *only* file to hash
(`--generate a.txt a.txt`), the run refuses with exit code `2`
instead of overwriting it with an empty checksum file:

```bash
python3 hash_checker.py --generate checksums.txt photos/
python3 hash_checker.py --generate checksums.txt --algo sha512 src/
sha256sum --check checksums.txt
```

Filenames containing a backslash, a newline, or a carriage return are
escaped the way GNU `sha256sum` does it (backslash becomes `\\`, newline
becomes `\n`, and the line is prefixed with `\`), plus a carriage return
becomes `\r` — GNU does not escape that one, but a raw CR split the line
on read here, so a filename containing one could never round-trip
through `--generate`/`--check`. The output stays one line per file
and `--check` keeps working for those names too.

## JSON manifest

`--manifest-json PATH` writes a JSON manifest of the hashed files
instead of printing checksum lines — for scripts and other tools that
would rather parse JSON than `sha256sum` output:

```bash
python3 hash_checker.py --manifest-json manifest.json photos/
# Wrote 128 manifest entries to manifest.json (sha256)

python3 hash_checker.py --manifest-json - photos/ | jq '.files[] | select(.size > 1000000)'
python3 hash_checker.py --generate checksums.txt --manifest-json manifest.json photos/
python3 hash_checker.py --manifest-json manifest.json --algo shake_256 --digest-length 48 src/
python3 hash_checker.py --manifest-json manifest.json --hmac --key-file key.bin src/
```

The document names the format, algorithm, HMAC mode, and shake digest
length, then one entry per file in the same sorted order as the
checksum lines:

```json
{
  "format": "hash-checker-manifest",
  "version": 1,
  "generated_by": "hash_checker 1.15.0",
  "algorithm": "sha256",
  "hmac": false,
  "digest_length": null,
  "count": 1,
  "total_size": 3,
  "files": [
    {
      "path": "photos/a.txt",
      "algorithm": "sha256",
      "digest": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      "size": 3
    }
  ]
}
```

Rules, mirroring `--generate`:

- `--manifest-json -` prints the JSON on stdout and **nothing else
  there** (no summary line), so it pipes straight into a parser.
- It composes with recursive hashing, `--exclude`,
  `--min-size`/`--max-size`, `--follow-symlinks`, `--algo` /
  `--digest-length`, HMAC mode, and `--generate PATH` (both files are
  written from the same hashing pass). The one exception is
  `--manifest-json -` with `--generate`, whose summary line would
  corrupt the JSON — give the manifest a file path instead. Naming
  the same file for both outputs is an error.
- The manifest file itself is never hashed, even inside a walked
  directory, and if it is the *only* input the run refuses (exit `2`)
  instead of overwriting it with an empty manifest. An empty
  directory produces a manifest with `"count": 0`.
- An existing manifest is overwritten atomically (temp file + rename,
  keeping its permissions; a new file honours the umask), and naming
  an existing FIFO, socket, or device node as the target (for
  `--manifest-json` or `--generate`) is refused instead of replacing
  that node with a regular file. On any hashing error nothing is
  written or printed — a partial manifest
  would look complete to whoever reads it. Both output paths are
  checked before either is written, so a bad manifest path cannot
  leave a fresh checksum file behind from a failed run.
- There is deliberately **no timestamp**: re-running over an unchanged
  tree produces a byte-identical manifest, so manifests can be diffed
  and committed.
- In HMAC mode only `"hmac": true` is recorded — the key is never
  written. For shake algorithms `"digest_length"` records the chosen
  length (`null` for fixed-output algorithms).
- The JSON text is pure ASCII, hence valid for any parser. A filename
  holding bytes that are not valid UTF-8 is written as a `\udcXX`
  escape, which Python's `json.loads` reads back as the exact original
  filename; other parsers still see valid JSON.
- It cannot be combined with `--verify`, `--verify-all`, `--compare`,
  `--verify-manifest`, `--diff-manifest`, or `--check`, which hash
  exactly the files they name.

Verify a manifest back with `--verify-manifest PATH` — every listed
file is re-hashed and reported exactly like `--check`, with paths
resolved relative to the current directory. `-` reads the manifest
from stdin, so a manifest pipes straight from producer to verifier:

```bash
python3 hash_checker.py --verify-manifest manifest.json
# photos/a.jpg: OK
# photos/b.jpg: FAILED
# hash_checker: WARNING: 1 computed checksum(s) did NOT match

python3 hash_checker.py --manifest-json - photos/ | python3 hash_checker.py --verify-manifest -
python3 hash_checker.py --verify-manifest manifest.json --key-file key.bin   # HMAC manifest
```

Rules:

- **The manifest is authoritative.** Its `algorithm`, shake
  `digest_length`, and `hmac` flag decide how files are re-hashed,
  so `--algo` and `--digest-length` do not need repeating. Giving
  one that disagrees with the manifest is a usage error (exit `2`),
  never a silent re-hash with the wrong parameters.
- An `"hmac": true` manifest needs its key (`--key`, `--key-file`,
  or `--key-env`; the key itself is never in the manifest) — no key
  is a usage error, the wrong key is a `FAILED` per file. Giving a
  key for a plain (`"hmac": false`) manifest is a usage error too.
- Exit code `0` when every entry matches, `1` when any entry is
  `FAILED` or `FAILED open or read`. A recorded `size` that no
  longer matches also counts as `FAILED`. An empty `files` list
  verifies nothing and exits `0`, like an empty checksum file.
- A **malformed manifest is rejected whole** with exit `2` before
  anything is verified — invalid JSON, a wrong `format`, an
  unsupported `version`, an unknown algorithm, a digest of the
  wrong length, `count`/`total_size` disagreeing with the
  entries, or the same `path` listed twice. (Unlike `--check`, which tolerates a bad line and
  verifies the rest: a JSON document either is the manifest it
  claims to be or it is not.) Unknown extra keys are ignored, so a
  newer manifest stays readable, and an uppercase digest still
  verifies. The manifest file itself must be a regular file — a
  FIFO or device node is refused instead of hanging; pipe it via
  `-` instead.
- It cannot be combined with `--verify`, `--verify-all`,
  `--compare`, `--generate`, `--manifest-json`, `--check`,
  `--exclude`, `--min-size`/`--max-size`, `--follow-symlinks`,
  `--diff-manifest`, or file arguments — the manifest is its
  argument. `--progress` composes, as in every hashing mode.

Compare two manifests with `--diff-manifest OLD NEW` — nothing is
hashed, the recorded entries are compared as recorded:

```bash
python3 hash_checker.py --diff-manifest old.json new.json
# added: photos/d.jpg (3 bytes)
# removed: photos/c.jpg (3 bytes)
# changed: photos/b.jpg
#   old: sha256:cb8379... (3 bytes)
#   new: sha256:4c8a43... (4 bytes)
# unchanged: photos/a.jpg
# summary: 1 added, 1 removed, 1 changed, 1 unchanged

python3 hash_checker.py --manifest-json - photos/ | python3 hash_checker.py --diff-manifest old.json -
```

Rules:

- Entries only in `NEW` are `added`, only in `OLD` are `removed`,
  entries in both whose digest (or recorded `size`) differs are
  `changed`, and the rest are `unchanged` — each group sorted by
  path, with a `summary:` line. Exit code `0` when there are no
  differences, `1` when there are, `2` on a malformed/unreadable
  manifest or a usage error.
- One side may be `-` to read that manifest from stdin, so a fresh
  `--manifest-json -` pipes straight in; `-` for both sides is a
  usage error.
- Both manifests are validated as strictly as `--verify-manifest`
  validates one — a malformed manifest on either side is rejected
  whole (exit `2`) before anything is compared.
- A difference in the manifests themselves — `algorithm`, shake
  `digest_length`, or the `hmac` flag — is reported first and
  counts as a difference, and every shared path then counts as
  `changed` even if its digest text happens to match: digests from
  different algorithms, keys, or lengths are not comparable.
  `generated_by` is ignored, so re-generating an unchanged tree
  with a newer version diffs clean. Diffing an HMAC manifest needs
  no key.
- It cannot be combined with any other mode or hashing option
  (`--verify`, `--verify-all`, `--compare`, `--generate`,
  `--manifest-json`, `--verify-manifest`, `--check`, `--exclude`,
  `--min-size`/`--max-size`, `--follow-symlinks`, `--algo`,
  `--digest-length`, HMAC key options, `--progress`, or file
  arguments) — the two manifests are its arguments.

Skip files while walking a directory with `--exclude PATTERN`
(repeatable): the pattern matches the file name (`*.log`) or the path
relative to the walked directory (`sub/*.tmp`). Matching is per path
segment: `*` and `?` never cross `/`, so `sub/*.tmp` matches
`sub/a.tmp` but not `sub/deep/b.tmp`; a whole `**` segment matches
zero or more segments, so `build/**` excludes everything under
`build/` at any depth and `**/*.tmp` excludes `.tmp` files at any
depth (top level included). Excluded files are
skipped silently — they are not reported as problems — and the option
also applies to files named explicitly. It composes with `--generate`
and `--manifest-json` (the excluded files are simply not written)
but cannot be combined with `--check` or `--verify`, which do not walk
directories. If every file is excluded, the run fails with a clean
error instead of exiting 0 with no output:

```bash
python3 hash_checker.py --exclude "*.log" --exclude "build/**" photos/
python3 hash_checker.py --generate checksums.txt --exclude "*.tmp" src/
```

Keep only files within a size range with `--min-size SIZE` /
`--max-size SIZE` (both bounds inclusive) while walking a directory.
`SIZE` is a byte count, plain (`1024`) or with a suffix — `B`,
`KB`/`MB`/`GB`/`TB`/`PB` (decimal, powers of 1000) or
`KiB`/`MiB`/`GiB`/`TiB`/`PiB` (binary, powers of 1024) — and a
fraction like `1.5MB` is allowed when it lands on a whole number of
bytes. Like `--exclude`, the filter also applies to files named
explicitly (naming a file does not exempt it) and composes with
`--generate`, `--manifest-json`, and `--exclude`; unlike `--exclude`, filtered-out
files are **not** silent — the run reports how many were skipped on
stderr, and if the filter removes every file the run fails with
exit code `2` instead of printing nothing. `--min-size` larger than
`--max-size`, a negative size, or an unknown suffix is a usage
error. The filters cannot be combined with `--check`, `--verify`,
`--verify-all`, or `--compare`, which hash exactly the files they
name:

```bash
python3 hash_checker.py --min-size 1KB --max-size 10MB photos/
# hash_checker: 3 file(s) skipped by size filter (--min-size/--max-size)   (stderr)
python3 hash_checker.py --generate checksums.txt --max-size 2GiB backups/
```

Symlinks *inside* a walked tree are not followed by default — a
symlinked file and a symlinked directory are both skipped, reported on
stderr, and make the exit code `2`, so a tree cannot silently pull in
files from outside itself. (A path named explicitly on the command
line is always followed, flag or no flag.) `--follow-symlinks` follows
them instead: a symlinked file is hashed under the symlink's own path
— listed even when its target is also in the tree, so a checksum file
covers both paths — and a symlinked directory is descended into. A
symlinked directory pointing at one of its own ancestors is reported
as a loop and pruned instead of walked forever; a symlink to a FIFO,
socket, or device node is reported and never opened; a broken or
self-looping symlink is reported cleanly. Following symlinks never
hangs. The flag composes with `--generate`, `--manifest-json`,
`--exclude` (which can
also prune a symlinked directory by name), and
`--min-size`/`--max-size` (a followed symlink is judged by its
target's size); it cannot be combined with `--check`, `--verify`,
`--verify-all`, or `--compare`, which hash exactly the files they name:

```bash
python3 hash_checker.py --follow-symlinks photos/
python3 hash_checker.py --follow-symlinks --generate checksums.txt --exclude "*.tmp" src/
```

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
`--exclude`, or file arguments — the checksum file is its argument. For the shake
algorithms, `--check` expects the `--digest-length` the file was
generated with (default 32 bytes); a line whose digest has any other
length is reported as improperly formatted.

## HMAC mode

With `--hmac` the tool computes a keyed HMAC instead of a plain hash,
using `--algo` (default `sha256`; `sha512`, `blake2b`, `md5`, `sha1`,
`sha3_256`, `sha3_512`, `shake_128`, and `shake_256` also work). The key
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
| `0`  | success, or hash **MATCH** in `--verify` mode, or every algorithm **MATCH** in `--verify-all` mode, or all checksums **OK** in `--check` mode, or every manifest entry **OK** in `--verify-manifest` mode, or files **IDENTICAL** in `--compare` mode, or manifests **identical** in `--diff-manifest` mode |
| `1`  | hash **MISMATCH** in `--verify` mode, or any algorithm **MISMATCH** in `--verify-all` mode, or a checksum **FAILED**, a listed file unreadable, or an improperly formatted line in `--check` mode, or a manifest entry **FAILED** or unreadable in `--verify-manifest` mode, or files **DIFFERENT** in `--compare` mode, or manifests **differ** in `--diff-manifest` mode |
| `2`  | usage error, missing/unreadable file, invalid `--verify` value, a skipped entry while walking a directory, or a malformed/unreadable manifest in `--verify-manifest` or `--diff-manifest` mode |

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
  for those names too. Filenames holding bytes that are not valid
  UTF-8 round-trip through `--generate` / `--check` byte-for-byte
  (and are printed byte-for-byte on stdout), so `--generate` no
  longer fails on them.
- **Generated checksum files keep normal permissions.** `--generate`
  writes atomically (temp file + rename) and the finished file keeps
  the mode of a file it overwrites, or honours the umask for a new
  file — it is not left owner-only (0600).
- **`--compare` compares digests, not bytes.** Two files are
  `IDENTICAL` when their digests match — the same guarantee a matching
  `--verify` hash gives, and with the same caveat: a matching digest
  proves the files are unchanged relative to each other, not that
  either one is safe.
- **Directories are walked recursively.** A directory argument hashes
  every regular file under it, sorted by path. Symlinks *inside* the
  tree (to files and to directories) are not followed unless
  `--follow-symlinks` is given, and non-regular files (FIFOs, sockets,
  device nodes) and broken symlinks are skipped — each skipped entry
  is reported on stderr and makes the exit code `2`, so nothing is
  ever skipped silently. With `--follow-symlinks`, a symlinked
  directory that points at an ancestor is still pruned as a loop, so
  the walk always terminates. Only regular files are hashed at
  all: passing a FIFO, socket, or device node directly (e.g. `/dev/zero`)
  is refused with "Not a regular file" instead of hanging forever.
  `--verify` accepts a single file only, never a directory.

## License

MIT — see [LICENSE](LICENSE).
