"""Cipher suites, chunk encryption, and file key wrapping.

This is the only module that imports cryptography.
"""

import enum
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

from sealwrap.errors import AuthenticationError, FormatError, SealwrapError

KEY_SIZE = 32
WRAPPED_KEY_SIZE = KEY_SIZE + 8
NONCE_SIZE = 12
TAG_SIZE = 16

# Caps under one file key: AES-GCM allows 2**32 messages per key.
MAX_CHUNKS = 2**32
MAX_PLAINTEXT = 2**48

_CHUNK_POSITION = struct.Struct(">QB")


class Suite(enum.IntEnum):
    """AEAD suites by the id stored in the header."""

    AES_256_GCM = 1
    CHACHA20_POLY1305 = 2


SUITE_NAMES = {
    "aes-256-gcm": Suite.AES_256_GCM,
    "chacha20-poly1305": Suite.CHACHA20_POLY1305,
}


def suite_from_name(name: str) -> Suite:
    """Return the suite for a cipher name such as "aes-256-gcm"."""
    suite = SUITE_NAMES.get(name)
    if suite is None:
        choices = ", ".join(SUITE_NAMES)
        raise ValueError(f"unknown cipher {name!r}; choose one of {choices}")
    return suite


def new_file_key() -> bytes:
    """Return a new random key for one container's payload."""
    return secrets.token_bytes(KEY_SIZE)


def wrap_key(kek: bytes, file_key: bytes) -> bytes:
    """Wrap the file key under the KEK with AES key wrap (RFC 3394)."""
    return aes_key_wrap(kek, file_key)


def unwrap_key(kek: bytes, wrapped_key: bytes) -> bytes:
    """Recover the file key. A wrong KEK raises AuthenticationError."""
    try:
        file_key: bytes | None = aes_key_unwrap(kek, wrapped_key)
    except InvalidUnwrap:
        file_key = None
    if file_key is None:
        raise AuthenticationError
    return file_key


class ChunkCipher:
    """Seals or opens the chunks of one container, in order.

    next_index is the index the next chunk uses, which is also its nonce.
    plaintext_bytes counts the plaintext accepted so far under the file key.
    """

    def __init__(self, suite: Suite, file_key: bytes, header: bytes) -> None:
        if suite is Suite.AES_256_GCM:
            self._aead: AESGCM | ChaCha20Poly1305 = AESGCM(file_key)
        else:
            self._aead = ChaCha20Poly1305(file_key)
        self._header = header
        self.next_index = 0
        self.plaintext_bytes = 0

    def seal(self, plaintext: bytes, *, final: bool) -> bytes:
        """Encrypt the next chunk and return its ciphertext and tag."""
        if self._past_caps(len(plaintext)):
            raise SealwrapError("input is larger than one container can hold")
        ciphertext = self._aead.encrypt(
            self._nonce(), plaintext, self._associated_data(final)
        )
        self._advance(len(plaintext))
        return ciphertext

    def open(self, ciphertext: bytes, *, final: bool) -> bytes:
        """Verify and decrypt the next chunk.

        No plaintext is returned unless the tag verifies.
        """
        if len(ciphertext) < TAG_SIZE:
            raise AuthenticationError
        if self._past_caps(len(ciphertext) - TAG_SIZE):
            raise FormatError("container holds more chunks or bytes than allowed")
        try:
            plaintext: bytes | None = self._aead.decrypt(
                self._nonce(), ciphertext, self._associated_data(final)
            )
        except InvalidTag:
            plaintext = None
        if plaintext is None:
            raise AuthenticationError
        self._advance(len(plaintext))
        return plaintext

    def _past_caps(self, length: int) -> bool:
        return (
            self.next_index >= MAX_CHUNKS
            or self.plaintext_bytes + length > MAX_PLAINTEXT
        )

    def _nonce(self) -> bytes:
        return self.next_index.to_bytes(NONCE_SIZE, "big")

    def _associated_data(self, final: bool) -> bytes:
        return self._header + _CHUNK_POSITION.pack(self.next_index, final)

    def _advance(self, length: int) -> None:
        self.next_index += 1
        self.plaintext_bytes += length
