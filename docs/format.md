# sealwrap container format, version 1

A sealwrap container is one header followed by a sequence of encrypted
chunks. The chunks carry a plaintext stream. For `pack`, `unpack`, and
`list`, that plaintext is an archive of members. For `seal_stream` and
`open_stream`, it is the caller's bytes as they are.

All integers are unsigned and big-endian.

## Decisions

- Python only. Runtime dependencies are `cryptography` and `argon2-cffi`.
  Bulk encryption runs in OpenSSL through `cryptography`. Python 3.11 or
  later on Linux, macOS, and Windows.
- Every container gets a new 32-byte file key from
  `secrets.token_bytes(32)`. The payload is only ever encrypted under that
  key. Reusing a passphrase or a raw key repeats the key-encryption key
  (KEK), never the file key.
- The file key is wrapped with AES-256 key wrap (RFC 3394) under a 32-byte
  KEK. The KEK is the caller's raw 32-byte key, or Argon2id of the
  passphrase.
- Passphrases are normalized to Unicode NFC and encoded as UTF-8. An empty
  passphrase is rejected.
- Production Argon2id parameters are memory_cost 65536 KiB (64 MiB), t = 3,
  p = 4, the lower-memory option recommended by RFC 9106. The only way to
  write weaker parameters is the `kdf_params_for_tests` argument, and the
  values must still lie inside the limits below. The command-line tool has
  no way to pass it.
- Modern AEAD only: AES-256-GCM and ChaCha20-Poly1305, each with a 16-byte
  tag.

## Header

The header has a fixed length of 83 bytes.

| Offset | Size | Field                                    |
| -----: | ---: | ---------------------------------------- |
|      0 |    8 | magic, ASCII `SEALWRAP`                  |
|      8 |    1 | format version, `1`                      |
|      9 |    1 | suite id                                 |
|     10 |    1 | KDF id                                   |
|     11 |    4 | chunk size in bytes                      |
|     15 |   16 | salt                                     |
|     31 |    4 | Argon2id memory_cost, in KiB             |
|     35 |    4 | Argon2id t (iterations)                  |
|     39 |    4 | Argon2id p (lanes)                       |
|     43 |   40 | file key, wrapped with RFC 3394 key wrap |

No byte is ignored and there are no reserved bytes. An unknown magic,
version, suite id, or KDF id is rejected.

Suite ids:

| Id | Suite                                          |
| -: | ---------------------------------------------- |
|  1 | AES-256-GCM (default)                          |
|  2 | ChaCha20-Poly1305, IETF variant, 12-byte nonce |

KDF ids:

| Id | KDF                                           |
| -: | --------------------------------------------- |
|  0 | raw key: the KEK is the caller's key          |
|  1 | Argon2id(passphrase, salt, memory_cost, t, p) |

With KDF id 1 the salt is 16 random bytes, new for every container. With
KDF id 0 the salt, memory_cost, t, and p fields are all zero. Any other
value in them is a format error, and Argon2 is not run.

Other ids are unassigned. They are left for later formats such as
public-key recipients. Version 1 rejects them.

## Chunks

The plaintext stream is cut into chunks of exactly `chunk_size` bytes,
except the last one. The last chunk, called the final chunk, holds 1 to
`chunk_size` bytes. It holds 0 bytes only when the whole stream is empty.
Every stream, an empty one included, ends with exactly one final chunk.

Each chunk is stored as the AEAD ciphertext followed by its 16-byte tag.
There are no length fields. A non-final chunk is always
`chunk_size + 16` bytes on disk. A final chunk is 16 to `chunk_size + 16`
bytes.

Chunk `i` (counting from 0) is encrypted under the file key with:

- nonce: `i` as a 96-bit big-endian integer. Chunk 0 uses twelve zero
  bytes.
- associated data: the complete 83-byte header, then `i` as a u64, then
  one byte that is 1 for the final chunk and 0 otherwise.

The decoder reads `chunk_size + 16` bytes, then reads one byte more. If the
chunk was short, or the extra byte is not there, the chunk is final.
Otherwise the extra byte starts the next chunk. A short read from the
underlying stream is never taken to mean end of input. Readers loop until
they have the requested count or the input is at its end, and writers loop
until every byte is written.

A chunk's tag is verified before any of its plaintext is released. A chunk
shorter than 16 bytes has no complete tag and fails authentication.

Because the final flag is authenticated, truncation at a chunk boundary
fails: the last remaining chunk was sealed as non-final. Bytes appended
after the final chunk fail the same way, because the final chunk is then
read as non-final or with extra bytes. Swapping or dropping chunks changes
the nonce and associated data each one is checked under.

A final chunk that authenticates but holds 0 bytes at an index above 0 is
not something sealwrap writes. It is rejected as a format error.

## Archive plaintext

For `pack`, `unpack`, and `list`, the plaintext stream is a sequence of
member records followed by an end marker.

| Offset | Size | Field                                          |
| -----: | ---: | ---------------------------------------------- |
|      0 |    1 | kind: 1 regular file, 2 directory              |
|      1 |    2 | mode, permission bits only (at most `0o7777`)  |
|      3 |    2 | path length in bytes, 1 to 4096                |
|      5 |    8 | payload length in bytes, 0 for a directory     |
|     13 |    n | path, UTF-8                                    |
| 13 + n |    m | payload                                        |

The end marker is a single byte, 0. Any plaintext after the end marker is
an error. Any other kind is an error.

Paths are relative, separated by `/`, and encrypted with the payload. A
path is rejected if it is not valid UTF-8, contains NUL, starts with `/`,
has an empty component, or has a `.` or `..` component. Each component is
at most 255 bytes.

A directory must appear before its children. A member whose parent was not
declared as a directory is rejected.

The identity of a path is its components after Unicode NFC and Unicode
casefold. Two members with the same identity are rejected, even when their
bytes differ (`File` and `file`, or a name in NFC and in NFD). A parent
must be named with the same spelling as the directory that declared it: a
child of `foo` is rejected when the directory was declared as `Foo`. These
checks run on every platform and volume, case-sensitive ones included, and
they run on pack as well as on unpack.

Timestamps, owners, and extended attributes are not stored.

## Limits

These limits apply to values read from a container. A value outside them
raises `FormatError`, and it is checked before anything is sized from it.

| Value              | Limit                                                |
| ------------------ | ---------------------------------------------------- |
| chunk size         | a power of two from 4 KiB to 4 MiB                   |
| Argon2id p         | 1 to 8                                               |
| Argon2id t         | 1 to 10                                              |
| Argon2id memory    | 8 × p KiB to 2^20 KiB (1 GiB)                        |
| member path        | 4096 bytes, each component 255 bytes                 |
| members            | 2^20 per container                                   |
| plaintext          | 2^48 bytes per file key, member records included     |
| chunks             | 2^32 per file key, index 0 through 2^32 − 1          |

The chunk size is checked before a chunk buffer is allocated, so a chunk
buffer is never larger than 4 MiB + 16 bytes. The Argon2id parameters are
checked only with KDF id 1, before Argon2 allocates memory or runs.
`memory_cost` is passed to Argon2 as a KiB count without scaling.

A declared path length above 4096 is rejected before the path is read. A
declared payload length that would take the plaintext past 2^48 bytes is
rejected before the payload is read. Members are counted as they are read,
and member 2^20 + 1 is rejected before it is created. Payloads are streamed
in pieces of at most `chunk_size` bytes. Nothing is allocated from a
declared length or count.

Before each AEAD call, under one file key, the operation is rejected if the
chunk index is 2^32 or more, or if the plaintext already accepted plus this
chunk would pass 2^48 bytes. AES-256-GCM allows 2^32 messages per key and
2^36 − 32 bytes per message. ChaCha20-Poly1305 allows (2^32 − 1) × 64 bytes
per message. A 4 MiB chunk is far below both per-message limits.

`KdfParams` only accepts values inside the Argon2id limits, so sealwrap
never writes a container it would refuse to open.

## Errors

All errors derive from `SealwrapError`.

- `FormatError`: the header or archive is outside the limits or is not
  well formed. A header outside the limits is reported before the KDF runs,
  so this is distinguishable from a wrong secret.
- `AuthenticationError`: once the header is inside the limits, a wrong
  passphrase, a wrong raw key, a secret of the wrong kind, a failed unwrap,
  a failed tag, ciphertext that ends before the final chunk, and ciphertext
  after the final chunk all raise this one type with one fixed message. No
  library exception is attached as `__cause__` or `__context__`.
- `UnsafePathError`: a member or source path breaks the path rules, or a
  source is a symlink or special file.

An archive error found in plaintext that has already authenticated, such
as data after the end marker, is a `FormatError` or `UnsafePathError`, not
an `AuthenticationError`.

A memory allocation failure in Argon2 is raised as `SealwrapError`.

Neither the passphrase, the key bytes, the KEK, nor the file key appears in
an exception, a warning, or output.

## Pack

`pack` refuses an output path that exists, a symlink included, and an
output path inside any source directory. On Windows that check compares
file indexes while walking parents of the output directory's final path.

The container is written to a new 0600 temporary file in the output's
parent directory. Its name comes from `secrets`, and it is created with
`O_CREAT | O_EXCL | O_NOFOLLOW`. On success the temporary file is installed
with a rename that fails if the output exists: `renameat2` with
`RENAME_NOREPLACE` on Linux, `renameatx_np` with `RENAME_EXCL` on macOS,
and `NtSetInformationFile` of `FileRenameInformationEx` with the replace
flag clear on Windows. `SetFileInformationByHandle` turns a relative name
into a full path and then rejects the directory handle, so the rename is
the native call, which stays relative to that handle. Windows opens are relative to a directory handle
and use `FILE_OPEN_REPARSE_POINT`, so a symlink or junction is opened as
itself and refused.
On any failure the temporary file is removed and the output path is left
as it was.

Some filesystems reject the flag: Docker Desktop's 9p and virtiofs bind
mounts on WSL2, NFS, FUSE, and similar mounts. The rename then fails with
`EINVAL`, `ENOSYS`, `EOPNOTSUPP`, or `ENOTSUP`, and `EINVAL` cannot be told
apart from a bad flag, so sealwrap installs the file another way. It first
hard-links the temporary file at the output name with `linkat`, without
following symlinks, and removes the temporary name. `linkat` fails if the
output exists, a symlink included. If the filesystem has no hard links
(`EPERM`, `EINVAL`, `ENOSYS`, `EOPNOTSUPP`, or `ENOTSUP`), sealwrap creates
the output with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode 0600, which also
fails if it exists, sets 0600 through its descriptor, copies the temporary
file into it with `read` and `write`, calls `fsync`, and removes the
temporary file. If the copy fails or is interrupted, the output is removed
before the temporary file. Any other error fails the pack. A plain rename
is never used, because it would replace an output created in the meantime.
The copy claims the output name before the container is in it, so a
process killed during the copy can leave a partial container at the output
path. Where the flag works, and where the hard link does, the output
appears only once it is complete.

Sources are walked with directory file descriptors. Every entry is opened
with `O_NOFOLLOW | O_NONBLOCK` relative to its parent's descriptor, and its
type is taken from `fstat` on that descriptor. Anything other than a
regular file or a directory is rejected. A top-level source has its
trailing slashes removed before it is opened, because a trailing slash
makes `open` follow a final symlink despite `O_NOFOLLOW`. Several sources
become several top-level members, under their base names.

A file's size, mtime, and ctime come from `fstat` before it is read.
sealwrap reads exactly that many bytes, then checks for end of file and
calls `fstat` again. If the file is shorter or longer, or if size, mtime,
or ctime changed, the whole pack fails and leaves no output.

## Unpack

The destination must not exist. sealwrap extracts into a new 0700 staging
directory in the destination's parent, named `.sealwrap-partial-` followed
by a random suffix from `secrets`. Creating it fails if the name exists.
Every later create goes through the staging directory's descriptor with
`O_NOFOLLOW`. Files are created with `O_CREAT | O_EXCL` and mode 0600,
directories with mode 0700.

After the final chunk authenticates, the end marker is read, and the
archive checks pass, each file gets its recorded mode masked with `0o600`,
deepest entries first. Setuid, setgid, sticky, execute, group, and other
bits are never restored. Directories, the destination included, stay 0700.
On Windows the access list names the owner and administrators, which is
as close as that platform comes to 0700, and a file whose masked mode has
no owner write bit is marked read-only. A stored mode of 0 stays readable
by the owner: clearing the owner's access would also stop a failed unpack
from deleting the file. The mode stored in the container is unchanged.
The staging directory is then renamed onto the destination with
`RENAME_NOREPLACE` (Linux), `RENAME_EXCL` (macOS), or
`FileRenameInformationEx` with the replace flag clear (Windows). If the destination
appeared in the meantime, the install fails and the destination is left
as it was.

Where the filesystem rejects the flag, as described under Pack, a
directory cannot be hard-linked. sealwrap instead creates the destination
with `mkdir` at mode 0700, which fails if the name exists, a symlink
included, opens it with `O_DIRECTORY | O_NOFOLLOW`, and sets 0700 through
that descriptor. Each entry of the staging directory is then renamed into
it, from one directory descriptor to the other. That moves whole subtrees
without rewriting file bytes, and keeps the modes already applied. The
empty staging directory is then removed. If a move fails or is
interrupted, the entries that moved go back to the staging directory and
the destination is removed before the staging directory is deleted. The
destination name is claimed before it holds every member, so a process
killed during the moves can leave a partial tree at the destination. Where
the flag works, the destination appears only once it is complete.

On any failure or interruption the staging directory is deleted, through
its descriptor rather than its name. Directories keep mode 0700 at every
stage, so applied file modes cannot block that cleanup.

Pack and unpack hold one directory descriptor per level of nesting. A tree
nested deeper than the process's open-file limit fails with an OS error
and leaves no output. The command-line tool raises its soft limit to 4096
descriptors where the hard limit allows, which covers the deepest path the
format permits. On Windows that limit is the C runtime's, whose default
of 512 would not.

## Streaming and the open_stream rule

`seal_stream` and `open_stream` use the same chunk layer without the
archive.

`open_stream` is the only function that writes plaintext before the final
chunk has authenticated. It writes each chunk to its destination once that
chunk's tag has verified. If it raises, every byte it wrote is untrusted:
the caller must discard all of it and must not act on it. A caller that
cannot discard bytes it has already passed on, such as a pipe, a socket, or
an append-only file, must not use `open_stream`.

`pack`, `unpack`, and `list_members` never write partial plaintext to their
destination or return a partial member list. `list_members` returns nothing
until the whole container has authenticated. The one exception is a process
killed during the install fallback described under Pack and Unpack.

## Threat model

The container hides member names and bytes from anyone without the
passphrase or raw key. It detects modification of any authenticated header
byte or ciphertext chunk, and any truncation, reordering, or appended
ciphertext, under that file key, for a container inside the chunk and
plaintext limits. Past those limits the operation is rejected before the
AEAD call. Declared lengths and KDF parameters outside their limits are
rejected before the matching allocation or the KDF. Once the header is
inside the limits, a wrong secret, a failed unwrap, a failed tag, truncated
ciphertext, and ciphertext after the final chunk are one
`AuthenticationError` at the library and command-line boundary, with no
library exception attached. A header outside the limits is a `FormatError`
before the KDF, and that rejection can be told apart from an
authentication failure.

It does not hide that a file is a sealwrap container, its size, or its
chunk count, which together reveal the approximate payload size. It does
not authenticate the author: anyone who knows the secret can create a
container, so unpack treats contents as untrusted. It does not restore
setuid, setgid, sticky, the execute bit on a regular file, or any group or
other permission. Directories are 0700. It does not protect a weak
passphrase against offline guessing. A container written with
`kdf_params_for_tests` may be below the production Argon2id floor;
production `pack`, `seal_stream`, and the command-line tool do not write
those parameters. It does not resist a compromised host. Python cannot
reliably erase secrets from memory.

`open_stream` may write plaintext of earlier chunks to the caller's stream
after those chunks verify and before the final chunk authenticates. That
prefix is not a successful open. If `open_stream` raises, the caller must
discard every byte it wrote and must not act on it. A caller that cannot
discard bytes already written must not use `open_stream`. `pack`,
`unpack`, and `list_members` do not return or install a partial result.

A killed process or power loss can leave plaintext in a
`.sealwrap-partial-` staging directory, which the user should delete. On a
filesystem that rejects the exclusive rename, it can also leave a partial
container at the `pack` output or a partial tree at the `unpack`
destination, and the user should delete that too. The
destination's parent must not be writable by untrusted users. The tools
still refuse to follow that directory's symlinks and refuse to replace an
existing destination. `pack` does not follow a symlink at a source or
below it. It does resolve the directories that lead to a top-level source
as the caller named them, so that path must not run through a directory an
untrusted user can write.

## Not in version 1

Public-key recipients, age compatibility, post-quantum algorithms,
signatures, compression, random access to one member, multi-recipient
wrap, key commitment, and deterministic archives. Suite and KDF
ids are left free for them.

## Chunk size

The default chunk size is 1 MiB. Any power of two from 4 KiB to 4 MiB can
be read.

The default comes from `benchmarks/stream_bench.py --size-mib 1024
--repeat 5`, which seals a 1 GiB file of random bytes to a file and opens
it again, best of five runs. Machine: Apple M1 Pro, macOS 27.0.1,
Python 3.12.15, cryptography 51.0.1 with OpenSSL 4.1.1.

| Suite             | Chunk   | Seal MiB/s | Open MiB/s |
| ----------------- | ------: | ---------: | ---------: |
| AES-256-GCM       | 256 KiB |       1765 |       2290 |
| AES-256-GCM       |   1 MiB |       2011 |       2589 |
| AES-256-GCM       |   4 MiB |       1906 |       2279 |
| ChaCha20-Poly1305 | 256 KiB |       1017 |       1178 |
| ChaCha20-Poly1305 |   1 MiB |       1088 |       1237 |
| ChaCha20-Poly1305 |   4 MiB |       1077 |       1160 |

1 MiB was fastest for both suites in both directions.
