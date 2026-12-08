import struct

import pytest

import sealwrap
from sealwrap import format, kdf
from sealwrap.crypto import Suite
from sealwrap.format import Header
from sealwrap.kdf import KdfParams

FAST = KdfParams(memory_cost=8, time_cost=1, parallelism=1)
KEY = bytes(range(32))


def raw_header(**overrides: object) -> bytes:
    """Return a raw-key header with any field replaced."""
    fields: dict[str, object] = {
        "magic": b"SEALWRAP",
        "version": 1,
        "suite": 1,
        "kdf": 0,
        "chunk_size": 1 << 20,
        "salt": bytes(16),
        "memory_cost": 0,
        "time_cost": 0,
        "parallelism": 0,
        "wrapped_key": bytes(40),
    }
    fields.update(overrides)
    return struct.pack(">8sBBBI16sIII40s", *fields.values())


def argon2_header(**overrides: object) -> bytes:
    fields: dict[str, object] = {
        "kdf": 1,
        "salt": bytes(range(16)),
        "memory_cost": 8,
        "time_cost": 1,
        "parallelism": 1,
    }
    fields.update(overrides)
    return raw_header(**fields)


def test_header_layout_matches_the_spec() -> None:
    header, _ = format.new_header(
        passphrase="pw",
        key=None,
        suite=Suite.CHACHA20_POLY1305,
        chunk_size=65536,
        kdf_params_for_tests=FAST,
    )
    data = header.to_bytes()
    assert len(data) == format.HEADER_SIZE == 83
    assert data[0:8] == b"SEALWRAP"
    assert data[8:11] == bytes([1, 2, 1])
    assert data[11:15] == (65536).to_bytes(4, "big")
    assert data[15:31] == header.salt
    assert data[31:43] == bytes.fromhex("00000008 00000001 00000001")
    assert data[43:83] == header.wrapped_key
    assert Header.from_bytes(data) == header


def test_raw_key_header_has_zero_salt_and_kdf_fields() -> None:
    header, _ = format.new_header(
        passphrase=None,
        key=KEY,
        suite=Suite.AES_256_GCM,
        chunk_size=format.DEFAULT_CHUNK_SIZE,
        kdf_params_for_tests=None,
    )
    assert header.to_bytes()[10:43] == bytes([0]) + (1 << 20).to_bytes(
        4, "big"
    ) + bytes(28)
    assert Header.from_bytes(header.to_bytes()) == header


def test_passphrase_header_uses_production_params_by_default() -> None:
    header, _ = format.new_header(
        passphrase="pw",
        key=None,
        suite=Suite.AES_256_GCM,
        chunk_size=format.DEFAULT_CHUNK_SIZE,
        kdf_params_for_tests=None,
    )
    assert header.kdf_params == KdfParams(65536, 3, 4)


def test_salt_is_new_for_every_container() -> None:
    salts = {
        format.new_header(
            passphrase="pw",
            key=None,
            suite=Suite.AES_256_GCM,
            chunk_size=format.DEFAULT_CHUNK_SIZE,
            kdf_params_for_tests=FAST,
        )[0].salt
        for _ in range(5)
    }
    assert len(salts) == 5


@pytest.mark.parametrize(
    "data",
    [
        raw_header(magic=b"SEALWRAQ"),
        raw_header(version=0),
        raw_header(version=2),
        raw_header(suite=0),
        raw_header(suite=3),
        raw_header(kdf=2),
        raw_header(chunk_size=0),
        raw_header(chunk_size=2048),
        raw_header(chunk_size=3 * 4096),
        raw_header(chunk_size=8 << 20),
        raw_header(salt=bytes([1]) + bytes(15)),
        raw_header(memory_cost=8),
        raw_header(time_cost=1),
        raw_header(parallelism=1),
        argon2_header(memory_cost=2**20 + 1),
        argon2_header(memory_cost=2**32 - 1),
        argon2_header(memory_cost=15, parallelism=2),
        argon2_header(time_cost=0),
        argon2_header(time_cost=11),
        argon2_header(parallelism=0),
        argon2_header(parallelism=9, memory_cost=1024),
        raw_header()[:-1],
    ],
)
def test_header_outside_the_limits_is_a_format_error(data: bytes) -> None:
    with pytest.raises(sealwrap.FormatError):
        Header.from_bytes(data)


def test_headers_at_the_limits_are_accepted() -> None:
    Header.from_bytes(raw_header(chunk_size=4096))
    Header.from_bytes(raw_header(chunk_size=4 << 20, suite=2))
    Header.from_bytes(argon2_header(memory_cost=2**20, time_cost=10, parallelism=8))


def test_unlock_returns_the_file_key_for_the_right_secret() -> None:
    header, file_key = format.new_header(
        passphrase="pw",
        key=None,
        suite=Suite.AES_256_GCM,
        chunk_size=4096,
        kdf_params_for_tests=FAST,
    )
    assert format.unlock(header, passphrase="pw", key=None) == file_key


@pytest.mark.parametrize(
    ("passphrase", "key", "wrong_passphrase", "wrong_key"),
    [
        ("pw", None, "other", None),
        ("pw", None, None, KEY),
        (None, KEY, None, bytes(32)),
        (None, KEY, "pw", None),
    ],
)
def test_wrong_secret_raises_authentication_error(
    passphrase: str | None,
    key: bytes | None,
    wrong_passphrase: str | None,
    wrong_key: bytes | None,
) -> None:
    header, _ = format.new_header(
        passphrase=passphrase,
        key=key,
        suite=Suite.AES_256_GCM,
        chunk_size=4096,
        kdf_params_for_tests=FAST if passphrase else None,
    )
    with pytest.raises(sealwrap.AuthenticationError) as caught:
        format.unlock(header, passphrase=wrong_passphrase, key=wrong_key)
    assert str(caught.value) == sealwrap.AuthenticationError.MESSAGE
    assert caught.value.__context__ is None


def test_passphrase_for_a_raw_key_container_does_not_run_argon2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    header, _ = format.new_header(
        passphrase=None,
        key=KEY,
        suite=Suite.AES_256_GCM,
        chunk_size=4096,
        kdf_params_for_tests=None,
    )

    def fail(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("Argon2 must not run")

    monkeypatch.setattr(kdf, "hash_secret_raw", fail)
    with pytest.raises(sealwrap.AuthenticationError):
        format.unlock(header, passphrase="pw", key=None)


@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ({}, TypeError),
        ({"passphrase": "pw", "key": KEY}, TypeError),
        ({"key": KEY, "kdf_params_for_tests": FAST}, TypeError),
        ({"passphrase": "pw", "kdf_params_for_tests": (8, 1, 1)}, TypeError),
        ({"passphrase": ""}, ValueError),
        ({"key": KEY[:31]}, ValueError),
        ({"key": "x" * 32}, ValueError),
        ({"key": KEY, "chunk_size": 1000}, ValueError),
    ],
)
def test_bad_arguments_are_refused(
    arguments: dict[str, object], error: type[Exception]
) -> None:
    call: dict[str, object] = {
        "passphrase": None,
        "key": None,
        "suite": Suite.AES_256_GCM,
        "chunk_size": 4096,
        "kdf_params_for_tests": None,
    }
    call.update(arguments)
    with pytest.raises(error) as caught:
        format.new_header(**call)  # type: ignore[arg-type]
    assert KEY.hex() not in str(caught.value)
