# sealwrap

[![PyPI](https://img.shields.io/pypi/v/sealwrap)](https://pypi.org/project/sealwrap/)
[![tests](https://github.com/mdovale/sealwrap/actions/workflows/ci.yml/badge.svg)](https://github.com/mdovale/sealwrap/actions/workflows/ci.yml)

sealwrap packs files and directories into one encrypted container and
opens it again. Packing and encryption are a single step: member names,
modes, and contents all go inside the encrypted stream. The same code is
available as a Python library, which also exposes the streaming encryption
underneath for tools that want to seal a byte stream without the archive.

It runs on Linux, macOS, and Windows with Python 3.11 or later.

## Install

```
pip install sealwrap
```

For development, with the test and lint tools:

```
pip install -e . --group dev
pytest
ruff check && ruff format --check
mypy
```

## Example

```
sealwrap pack photos notes.txt -o backup.swp
sealwrap list backup.swp
sealwrap unpack backup.swp -d restored
```

Each command asks for the passphrase on the terminal, twice for `pack`.
Use `--passphrase-file PATH` or `--key-file PATH` (exactly 32 raw bytes)
in scripts. Secrets are never accepted on the command line, and sealwrap
refuses to read one from a stdin that is not a terminal.

From Python:

```python
import sealwrap

sealwrap.pack(["photos", "notes.txt"], "backup.swp", passphrase="...")
for member in sealwrap.list_members("backup.swp", passphrase="..."):
    print(member.path, member.size)
sealwrap.unpack("backup.swp", "restored", passphrase="...")
```

## Streaming

Data is encrypted in 1 MiB chunks, so memory use stays flat for inputs of
any size. Every chunk is authenticated before any of its plaintext is
released, and the last chunk is marked, so truncated or extended files are
detected. `pack`, `unpack`, and `list` never expose a partial result:
`unpack` extracts into a hidden staging directory and moves it into place
only after the whole container has checked out, and `list` returns nothing
until then. Some mounts, such as Docker Desktop bind mounts on WSL2, NFS,
and FUSE, reject that exclusive move. There the output name is claimed
first and then filled, so a process killed at that moment can leave a
partial output; any other failure still removes it. `seal_stream` and `open_stream` work on raw byte streams.
`open_stream` is the exception: it writes each chunk as soon as that chunk
verifies. If it raises, everything it already wrote is untrusted and must
be discarded. Do not point it at a pipe, a socket, or any output you
cannot throw away.

## Defaults

Every container gets a fresh random file key, wrapped with AES key wrap
under a key derived from the passphrase with Argon2id (64 MiB, 3 passes,
4 lanes) or under a 32-byte raw key. The payload is encrypted with
AES-256-GCM; pass `--cipher chacha20-poly1305` for ChaCha20-Poly1305.
`pack` and `unpack` refuse to overwrite anything. `pack` does not follow a
symlink at a source or anywhere below it, and rejects symlinks and special
files. Both reject unsafe paths and names that collide under Unicode
normalization or case folding. Unpacked files
keep at most their owner read and write bits; directories are 0700. On
Windows the access list names the owner and administrators, and a file
with no owner write bit is marked read-only.

## What the format does not hide

Anyone can see that a file is a sealwrap container, how large it is, and
roughly how much data it holds. sealwrap does not prove who made a
container: anyone with the passphrase or key can make one. It cannot
protect a weak passphrase from offline guessing, and it cannot protect
data on a compromised machine.

The byte layout, limits, and threat model are in
[docs/format.md](docs/format.md).

## License

Apache-2.0
