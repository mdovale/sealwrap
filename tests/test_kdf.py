import unicodedata

import pytest
from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw

import sealwrap
from sealwrap import kdf
from sealwrap.kdf import KdfParams

FAST = KdfParams(memory_cost=8, time_cost=1, parallelism=1)
SALT = bytes(range(16))


def test_defaults_are_the_production_parameters() -> None:
    params = KdfParams()
    assert (params.memory_cost, params.time_cost, params.parallelism) == (65536, 3, 4)


@pytest.mark.parametrize(
    ("memory_cost", "time_cost", "parallelism"),
    [
        (2**20 + 1, 3, 4),
        (31, 1, 4),
        (64, 0, 1),
        (64, 11, 1),
        (64, 1, 0),
        (128, 1, 9),
    ],
)
def test_params_outside_the_open_limits_are_refused(
    memory_cost: int, time_cost: int, parallelism: int
) -> None:
    with pytest.raises(ValueError):
        KdfParams(memory_cost, time_cost, parallelism)


def test_params_at_the_limits_are_accepted() -> None:
    KdfParams(memory_cost=8, time_cost=1, parallelism=1)
    KdfParams(memory_cost=2**20, time_cost=10, parallelism=8)


def test_kek_is_argon2id_with_memory_cost_in_kib() -> None:
    expected = hash_secret_raw(
        b"correct horse",
        SALT,
        time_cost=1,
        memory_cost=8,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )
    assert kdf.derive_kek(kdf.encode_passphrase("correct horse"), SALT, FAST) == (
        expected
    )


def test_passphrase_is_normalized_to_nfc() -> None:
    composed = unicodedata.normalize("NFC", "café")
    decomposed = unicodedata.normalize("NFD", "café")
    assert composed != decomposed
    assert kdf.encode_passphrase(composed) == kdf.encode_passphrase(decomposed)
    assert kdf.encode_passphrase(decomposed) == "café".encode()


def test_empty_passphrase_is_refused() -> None:
    with pytest.raises(ValueError):
        kdf.encode_passphrase("")


def test_unencodable_passphrase_is_refused_without_echoing_it() -> None:
    with pytest.raises(ValueError) as caught:
        kdf.encode_passphrase("secret\udc80")
    assert "secret" not in str(caught.value)
    assert caught.value.__context__ is None


def test_allocation_failure_becomes_sealwrap_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: object, **kwargs: object) -> bytes:
        raise HashingError("Memory allocation error")

    monkeypatch.setattr(kdf, "hash_secret_raw", fail)
    with pytest.raises(sealwrap.SealwrapError) as caught:
        kdf.derive_kek(b"pw", SALT, FAST)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
