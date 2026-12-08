"""The container header and the chunked stream that follows it."""

import secrets
import struct
from dataclasses import dataclass
from typing import BinaryIO

from sealwrap.crypto import (
    KEY_SIZE,
    TAG_SIZE,
    ChunkCipher,
    Suite,
    new_file_key,
    suite_from_name,
    unwrap_key,
    wrap_key,
)
from sealwrap.errors import AuthenticationError, FormatError, SealwrapError
from sealwrap.kdf import (
    SALT_SIZE,
    KdfParams,
    derive_kek,
    encode_passphrase,
    limits_problem,
)

MAGIC = b"SEALWRAP"
VERSION = 1

KDF_RAW_KEY = 0
KDF_ARGON2ID = 1

MIN_CHUNK_SIZE = 4 * 1024
MAX_CHUNK_SIZE = 4 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 1024 * 1024

# magic, version, suite, KDF, chunk size, salt, memory_cost, t, p, wrapped key
_HEADER = struct.Struct(">8sBBBI16sIII40s")
HEADER_SIZE = _HEADER.size

_SUITE_IDS = {int(suite) for suite in Suite}


def chunk_size_problem(chunk_size: int) -> str | None:
    """Return why a chunk size is outside the format limits, or None."""
    is_power_of_two = chunk_size > 0 and chunk_size & (chunk_size - 1) == 0
    if not is_power_of_two or not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        return "chunk size must be a power of two from 4 KiB to 4 MiB"
    return None


@dataclass(frozen=True)
class Header:
    """The fixed-length header at the start of every container.

    kdf_params is None for a container sealed with a raw key.
    """

    suite: Suite
    chunk_size: int
    kdf_params: KdfParams | None
    salt: bytes
    wrapped_key: bytes

    def to_bytes(self) -> bytes:
        if self.kdf_params is None:
            kdf_id, memory_cost, time_cost, parallelism = KDF_RAW_KEY, 0, 0, 0
        else:
            kdf_id = KDF_ARGON2ID
            memory_cost = self.kdf_params.memory_cost
            time_cost = self.kdf_params.time_cost
            parallelism = self.kdf_params.parallelism
        return _HEADER.pack(
            MAGIC,
            VERSION,
            self.suite,
            kdf_id,
            self.chunk_size,
            self.salt,
            memory_cost,
            time_cost,
            parallelism,
            self.wrapped_key,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Header":
        """Parse and check a header. Anything outside the limits is FormatError."""
        if len(data) != HEADER_SIZE:
            raise FormatError("not a sealwrap container: the header is truncated")
        (
            magic,
            version,
            suite_id,
            kdf_id,
            chunk_size,
            salt,
            memory_cost,
            time_cost,
            parallelism,
            wrapped_key,
        ) = _HEADER.unpack(data)
        if magic != MAGIC:
            raise FormatError("not a sealwrap container")
        if version != VERSION:
            raise FormatError(f"unsupported container version {version}")
        if suite_id not in _SUITE_IDS:
            raise FormatError(f"unknown cipher suite id {suite_id}")
        problem = chunk_size_problem(chunk_size)
        if problem is not None:
            raise FormatError(problem)

        kdf_params: KdfParams | None
        if kdf_id == KDF_RAW_KEY:
            kdf_fields = (salt, memory_cost, time_cost, parallelism)
            if kdf_fields != (bytes(SALT_SIZE), 0, 0, 0):
                raise FormatError("raw-key container has non-zero KDF fields")
            kdf_params = None
        elif kdf_id == KDF_ARGON2ID:
            problem = limits_problem(memory_cost, time_cost, parallelism)
            if problem is not None:
                raise FormatError(problem)
            kdf_params = KdfParams(memory_cost, time_cost, parallelism)
        else:
            raise FormatError(f"unknown KDF id {kdf_id}")

        return cls(Suite(suite_id), chunk_size, kdf_params, salt, wrapped_key)


def check_secret(passphrase: str | None, key: bytes | None) -> None:
    """Check that the caller passed exactly one usable secret."""
    if (passphrase is None) == (key is None):
        raise TypeError("pass exactly one of passphrase or key")
    if passphrase is not None:
        encode_passphrase(passphrase)
    elif not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes")


def new_header(
    *,
    passphrase: str | None,
    key: bytes | None,
    suite: Suite,
    chunk_size: int,
    kdf_params_for_tests: KdfParams | None,
) -> tuple[Header, bytes]:
    """Create the header for a new container and return it with the file key."""
    check_secret(passphrase, key)
    if kdf_params_for_tests is not None:
        if key is not None:
            raise TypeError("kdf_params_for_tests only applies to a passphrase")
        if not isinstance(kdf_params_for_tests, KdfParams):
            raise TypeError("kdf_params_for_tests must be a KdfParams")
    problem = chunk_size_problem(chunk_size)
    if problem is not None:
        raise ValueError(problem)

    file_key = new_file_key()
    if key is not None:
        wrapped_key = wrap_key(key, file_key)
        return Header(suite, chunk_size, None, bytes(SALT_SIZE), wrapped_key), file_key

    assert passphrase is not None
    params = KdfParams() if kdf_params_for_tests is None else kdf_params_for_tests
    salt = secrets.token_bytes(SALT_SIZE)
    kek = derive_kek(encode_passphrase(passphrase), salt, params)
    wrapped_key = wrap_key(kek, file_key)
    return Header(suite, chunk_size, params, salt, wrapped_key), file_key


def unlock(header: Header, *, passphrase: str | None, key: bytes | None) -> bytes:
    """Return the file key, or raise AuthenticationError.

    A secret of the wrong kind for this container is a wrong secret.
    """
    if header.kdf_params is None:
        if key is None:
            raise AuthenticationError
        kek = key
    else:
        if passphrase is None:
            raise AuthenticationError
        kek = derive_kek(encode_passphrase(passphrase), header.salt, header.kdf_params)
    return unwrap_key(kek, header.wrapped_key)


def read_exact(src: BinaryIO, size: int) -> bytes:
    """Read size bytes, looping over short reads. Fewer means end of input."""
    data = src.read(size)
    if len(data) == size or not data:
        return data
    pieces = [data]
    remaining = size - len(data)
    while remaining:
        piece = src.read(remaining)
        if not piece:
            break
        pieces.append(piece)
        remaining -= len(piece)
    return b"".join(pieces)


def write_all(dst: BinaryIO, data: bytes) -> None:
    """Write every byte of data, looping over partial writes."""
    view = memoryview(data)
    while view:
        written = dst.write(view)
        if not written:
            raise SealwrapError("the output stopped accepting data")
        view = view[written:]


class StreamWriter:
    """Cuts plaintext into chunks, seals them, and writes them out.

    Every chunk but the last holds exactly chunk_size bytes. A full chunk is
    held back until more data arrives, because only close() knows which
    chunk is final.
    """

    def __init__(self, dst: BinaryIO, cipher: ChunkCipher, chunk_size: int) -> None:
        self._dst = dst
        self._cipher = cipher
        self._chunk_size = chunk_size
        self._pending = bytearray()

    def write(self, data: bytes) -> None:
        self._pending += data
        while len(self._pending) > self._chunk_size:
            chunk = bytes(self._pending[: self._chunk_size])
            del self._pending[: self._chunk_size]
            write_all(self._dst, self._cipher.seal(chunk, final=False))

    def close(self) -> None:
        """Seal what is left as the final chunk."""
        write_all(self._dst, self._cipher.seal(bytes(self._pending), final=True))
        self._pending.clear()


class StreamReader:
    """Reads the plaintext of a container, one authenticated chunk at a time.

    No byte of a chunk is returned before that chunk's tag has verified.
    """

    def __init__(self, src: BinaryIO, cipher: ChunkCipher, chunk_size: int) -> None:
        self._src = src
        self._cipher = cipher
        self._chunk_size = chunk_size
        self._lookahead = b""
        self._finished = False
        self._plaintext = b""
        self._offset = 0

    @property
    def position(self) -> int:
        """Plaintext bytes returned so far."""
        unread = len(self._plaintext) - self._offset
        return self._cipher.plaintext_bytes - unread

    def read_chunk(self) -> bytes:
        """Return the rest of the current chunk, or the next one.

        Returns b"" only after the final chunk has authenticated.
        """
        if self._offset < len(self._plaintext):
            rest = self._plaintext[self._offset :]
            self._plaintext, self._offset = b"", 0
            return rest
        if self._finished:
            return b""
        return self._open_next_chunk()

    def read(self, size: int) -> bytes:
        """Return size bytes, or fewer only at the end of the plaintext."""
        pieces = []
        remaining = size
        while remaining:
            if self._offset == len(self._plaintext):
                if self._finished:
                    break
                self._plaintext, self._offset = self._open_next_chunk(), 0
                continue
            piece = self._plaintext[self._offset : self._offset + remaining]
            self._offset += len(piece)
            remaining -= len(piece)
            pieces.append(piece)
        return b"".join(pieces)

    def _open_next_chunk(self) -> bytes:
        stored_size = self._chunk_size + TAG_SIZE
        ciphertext = self._lookahead + read_exact(
            self._src, stored_size - len(self._lookahead)
        )
        final = len(ciphertext) < stored_size
        if not final:
            self._lookahead = read_exact(self._src, 1)
            final = not self._lookahead
        plaintext = self._cipher.open(ciphertext, final=final)
        if final:
            self._finished = True
            if not plaintext and self._cipher.next_index > 1:
                raise FormatError("the final chunk is empty")
        return plaintext


def start_container(
    dst: BinaryIO,
    *,
    passphrase: str | None,
    key: bytes | None,
    suite: Suite,
    chunk_size: int,
    kdf_params_for_tests: KdfParams | None,
) -> StreamWriter:
    """Write a new header to dst and return a writer for the plaintext."""
    header, file_key = new_header(
        passphrase=passphrase,
        key=key,
        suite=suite,
        chunk_size=chunk_size,
        kdf_params_for_tests=kdf_params_for_tests,
    )
    header_bytes = header.to_bytes()
    write_all(dst, header_bytes)
    cipher = ChunkCipher(suite, file_key, header_bytes)
    return StreamWriter(dst, cipher, chunk_size)


def open_container(
    src: BinaryIO, *, passphrase: str | None, key: bytes | None
) -> StreamReader:
    """Read and check the header of src and return a reader for the plaintext."""
    check_secret(passphrase, key)
    header_bytes = read_exact(src, HEADER_SIZE)
    header = Header.from_bytes(header_bytes)
    file_key = unlock(header, passphrase=passphrase, key=key)
    cipher = ChunkCipher(header.suite, file_key, header_bytes)
    return StreamReader(src, cipher, header.chunk_size)


def seal_stream(
    src: BinaryIO,
    dst: BinaryIO,
    *,
    passphrase: str | None = None,
    key: bytes | None = None,
    cipher: str = "aes-256-gcm",
    kdf_params_for_tests: KdfParams | None = None,
) -> None:
    """Encrypt everything read from src into a container written to dst.

    Pass exactly one of passphrase or key. key is 32 raw bytes.
    kdf_params_for_tests is for test suites only: it is the one way to write
    Argon2id parameters below the production floor.
    """
    suite = suite_from_name(cipher)
    writer = start_container(
        dst,
        passphrase=passphrase,
        key=key,
        suite=suite,
        chunk_size=DEFAULT_CHUNK_SIZE,
        kdf_params_for_tests=kdf_params_for_tests,
    )
    while piece := read_exact(src, DEFAULT_CHUNK_SIZE):
        writer.write(piece)
    writer.close()


def open_stream(
    src: BinaryIO,
    dst: BinaryIO,
    *,
    passphrase: str | None = None,
    key: bytes | None = None,
) -> None:
    """Decrypt a container read from src and write the plaintext to dst.

    Each chunk is written to dst as soon as its own tag verifies, before the
    rest of the container has been checked. If this function raises, every
    byte it wrote to dst is untrusted: discard all of it and do not act on
    it. A caller that cannot discard bytes already written, such as a pipe,
    a socket, or an append-only file, must not use open_stream.
    """
    reader = open_container(src, passphrase=passphrase, key=key)
    while chunk := reader.read_chunk():
        write_all(dst, chunk)
