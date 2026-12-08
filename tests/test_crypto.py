import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

import sealwrap
from sealwrap import crypto
from sealwrap.crypto import ChunkCipher, Suite

KEY = bytes(range(32))
HEADER = b"header bytes"


class SpyAead:
    """Stands in for an AEAD and counts the calls that reach it."""

    calls = 0

    def __init__(self, key: bytes) -> None:
        pass

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes) -> bytes:
        SpyAead.calls += 1
        return data + bytes(16)

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes) -> bytes:
        SpyAead.calls += 1
        return data[:-16]


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> type[SpyAead]:
    SpyAead.calls = 0
    monkeypatch.setattr(crypto, "AESGCM", SpyAead)
    return SpyAead


@pytest.mark.parametrize(
    ("suite", "reference"),
    [(Suite.AES_256_GCM, AESGCM), (Suite.CHACHA20_POLY1305, ChaCha20Poly1305)],
)
def test_chunk_i_uses_big_endian_nonce_i_and_a_16_byte_tag(
    suite: Suite, reference: type[AESGCM] | type[ChaCha20Poly1305]
) -> None:
    cipher = ChunkCipher(suite, KEY, HEADER)
    chunks = [cipher.seal(b"chunk %d" % i, final=i == 2) for i in range(3)]
    for index, ciphertext in enumerate(chunks):
        assert len(ciphertext) == len(b"chunk 0") + 16
        nonce = index.to_bytes(12, "big")
        associated_data = HEADER + index.to_bytes(8, "big") + bytes([index == 2])
        plaintext = reference(KEY).decrypt(nonce, ciphertext, associated_data)
        assert plaintext == b"chunk %d" % index
    assert (0).to_bytes(12, "big") == bytes(12)


def test_chunks_open_in_order() -> None:
    sealer = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    first = sealer.seal(b"one", final=False)
    last = sealer.seal(b"two", final=True)
    opener = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    assert opener.open(first, final=False) == b"one"
    assert opener.open(last, final=True) == b"two"
    assert opener.plaintext_bytes == 6


def test_final_flag_is_authenticated() -> None:
    ciphertext = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER).seal(b"x", final=False)
    with pytest.raises(sealwrap.AuthenticationError) as caught:
        ChunkCipher(Suite.AES_256_GCM, KEY, HEADER).open(ciphertext, final=True)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_header_is_authenticated() -> None:
    ciphertext = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER).seal(b"x", final=True)
    with pytest.raises(sealwrap.AuthenticationError):
        ChunkCipher(Suite.AES_256_GCM, KEY, b"other").open(ciphertext, final=True)


def test_short_tag_is_refused_before_the_aead(spy: type[SpyAead]) -> None:
    cipher = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    with pytest.raises(sealwrap.AuthenticationError):
        cipher.open(bytes(15), final=True)
    assert spy.calls == 0


def test_chunk_index_2_to_the_32_is_refused_before_the_aead(
    spy: type[SpyAead],
) -> None:
    sealer = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    sealer.next_index = 2**32 - 1
    sealer.seal(b"last allowed", final=False)
    with pytest.raises(sealwrap.SealwrapError):
        sealer.seal(b"one too many", final=True)
    opener = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    opener.next_index = 2**32
    with pytest.raises(sealwrap.FormatError):
        opener.open(bytes(32), final=True)
    assert spy.calls == 1


def test_plaintext_past_2_to_the_48_is_refused_before_the_aead(
    spy: type[SpyAead],
) -> None:
    sealer = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    sealer.plaintext_bytes = 2**48 - 3
    with pytest.raises(sealwrap.SealwrapError):
        sealer.seal(b"four", final=True)
    sealer.seal(b"thr", final=True)
    opener = ChunkCipher(Suite.AES_256_GCM, KEY, HEADER)
    opener.plaintext_bytes = 2**48 - 3
    with pytest.raises(sealwrap.FormatError):
        opener.open(b"four" + bytes(16), final=True)
    assert spy.calls == 1


def test_unknown_cipher_name_is_refused() -> None:
    assert crypto.suite_from_name("chacha20-poly1305") is Suite.CHACHA20_POLY1305
    with pytest.raises(ValueError):
        crypto.suite_from_name("aes-128-cbc")
