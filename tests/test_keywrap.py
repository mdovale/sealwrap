import pytest

import sealwrap
from sealwrap import crypto


def test_wrap_matches_the_rfc_3394_vector() -> None:
    kek = bytes(range(32))
    key = bytes.fromhex(
        "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f"
    )
    wrapped = bytes.fromhex(
        "28c9f404c4b810f4cbccb35cfb87f826"
        "3f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"
    )
    assert crypto.wrap_key(kek, key) == wrapped
    assert crypto.unwrap_key(kek, wrapped) == key
    assert len(wrapped) == crypto.WRAPPED_KEY_SIZE


def test_wrong_kek_raises_authentication_error_with_no_chained_exception() -> None:
    wrapped = crypto.wrap_key(bytes(32), crypto.new_file_key())
    with pytest.raises(sealwrap.AuthenticationError) as caught:
        crypto.unwrap_key(bytes([1]) * 32, wrapped)
    assert str(caught.value) == sealwrap.AuthenticationError.MESSAGE
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_every_file_key_is_new() -> None:
    keys = {crypto.new_file_key() for _ in range(100)}
    assert len(keys) == 100
    assert all(len(key) == 32 for key in keys)
