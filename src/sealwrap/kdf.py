"""Argon2id key derivation for passphrase containers."""

import unicodedata
from dataclasses import dataclass

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw

from sealwrap.errors import SealwrapError

KEK_SIZE = 32
SALT_SIZE = 16

MAX_PARALLELISM = 8
MAX_TIME_COST = 10
MAX_MEMORY_COST = 2**20  # KiB, which is 1 GiB

PRODUCTION_MEMORY_COST = 65536  # KiB, which is 64 MiB
PRODUCTION_TIME_COST = 3
PRODUCTION_PARALLELISM = 4


def limits_problem(memory_cost: int, time_cost: int, parallelism: int) -> str | None:
    """Return why Argon2id parameters are outside the format limits, or None."""
    if not 1 <= parallelism <= MAX_PARALLELISM:
        return f"Argon2id parallelism must be 1 to {MAX_PARALLELISM}"
    if not 1 <= time_cost <= MAX_TIME_COST:
        return f"Argon2id time cost must be 1 to {MAX_TIME_COST}"
    if not 8 * parallelism <= memory_cost <= MAX_MEMORY_COST:
        return f"Argon2id memory cost must be 8 * parallelism to {MAX_MEMORY_COST} KiB"
    return None


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters. memory_cost is a count of KiB.

    The defaults are the production parameters. Only values inside the
    limits sealwrap accepts when opening a container are allowed.
    """

    memory_cost: int = PRODUCTION_MEMORY_COST
    time_cost: int = PRODUCTION_TIME_COST
    parallelism: int = PRODUCTION_PARALLELISM

    def __post_init__(self) -> None:
        for value in (self.memory_cost, self.time_cost, self.parallelism):
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError("KdfParams values must be integers")
        problem = limits_problem(self.memory_cost, self.time_cost, self.parallelism)
        if problem is not None:
            raise ValueError(problem)


def encode_passphrase(passphrase: str) -> bytes:
    """Return the passphrase normalized to NFC and encoded as UTF-8."""
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be a str")
    if not passphrase:
        raise ValueError("passphrase must not be empty")
    try:
        encoded: bytes | None = unicodedata.normalize("NFC", passphrase).encode()
    except UnicodeEncodeError:
        encoded = None
    if encoded is None:
        raise ValueError("passphrase is not valid Unicode text")
    return encoded


def derive_kek(secret: bytes, salt: bytes, params: KdfParams) -> bytes:
    """Stretch an encoded passphrase into a key-encryption key."""
    try:
        kek: bytes | None = hash_secret_raw(
            secret,
            salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=KEK_SIZE,
            type=Type.ID,
        )
    except (HashingError, MemoryError):
        kek = None
    if kek is None:
        raise SealwrapError("Argon2id failed; it may need more memory than is free")
    return kek
