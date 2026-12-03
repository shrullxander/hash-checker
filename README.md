# hash-checker

A tiny, dependency-free CLI to compute and verify file checksums
(`sha256`, `md5`, `sha1`). Python 3.10+, standard library only, works offline.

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
```

Hash a whole directory tree, recursively — one line per file, sorted by
path (directories passed as symlinks are followed, like symlinked files):

```bash
python3 hash_checker.py photos/
python3 hash_checker.py --algo md5 src/ docs/
```

Files and directories can be mixed; all output lines are sorted by path,
so repeated runs are identical:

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

Exit codes:

| Code | Meaning |
| ---- | ------- |
| `0`  | success, or hash **MATCH** in `--verify` mode |
| `1`  | hash **MISMATCH** in `--verify` mode |
| `2`  | usage error, missing/unreadable file, invalid `--verify` value, or a skipped entry while walking a directory |

## Honest limits

- **A matching hash proves the file is unchanged, not that it is safe.**
  A malicious file can be distributed together with a matching hash if the
  publisher (or the page listing the hash) is compromised. Only trust hashes
  from a source you trust, fetched over a channel you trust.
- **md5 and sha1 are broken for collision resistance.** They are offered
  only because publishers still ship md5/sha1 checksums. For any security
  purpose, use `sha256` (the default). md5/sha1 can still catch accidental
  corruption (truncated downloads, bit rot), but not a deliberate forgery.
- **No integrity of the hash itself.** If the hash you verify against was
  tampered with, `--verify` will happily report MATCH for a tampered file.
  This tool does not do signatures (GPG, Sigstore, etc.) and does not
  download anything.
- **Filename handling.** Output follows the `sha256sum` plain format, which
  does not escape filenames containing backslashes or newlines.
- **Directories are walked recursively.** A directory argument hashes
  every regular file under it, sorted by path. Symlinked directories
  *inside* the tree are not followed (to avoid loops), and non-regular
  files (FIFOs, sockets, device nodes) and broken symlinks are skipped —
  each skipped entry is reported on stderr and makes the exit code `2`,
  so nothing is ever skipped silently. Only regular files are hashed at
  all: passing a FIFO, socket, or device node directly (e.g. `/dev/zero`)
  is refused with "Not a regular file" instead of hanging forever.
  `--verify` accepts a single file only, never a directory.
- **No checksum files.** It does not read `.sha256` checksum files.

## License

MIT — see [LICENSE](LICENSE).
