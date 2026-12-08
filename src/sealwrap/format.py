"""The container header and the chunked stream that follows it."""

import secrets
import struct
from dataclasses import dataclass

from sealwrap.crypto import (
    KEY_SIZE,
    Suite,
    new_file_key,
    unwrap_key,
    wrap_key,
)
from sealwrap.errors import AuthenticationError, FormatError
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
