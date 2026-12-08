import hashlib
import inspect
import io
from collections.abc import Iterator

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

import sealwrap
from sealwrap import format, kdf
from sealwrap.crypto import ChunkCipher, Suite
from sealwrap.format import DEFAULT_CHUNK_SIZE, HEADER_SIZE
from sealwrap.kdf import KdfParams

FAST = KdfParams(memory_cost=8, time_cost=1, parallelism=1)
KEY = bytes(range(32))
PASSPHRASE = "tr0ub4dor&3"
SMALL_CHUNK = 4096
STORED_CHUNK = SMALL_CHUNK + 16


def seal_small(data: bytes, *, key: bytes = KEY) -> bytes:
    """Seal data with 4 KiB chunks so framing tests stay small."""
    out = io.BytesIO()
    writer = format.start_container(
        out,
        passphrase=None,
        key=key,
        suite=Suite.AES_256_GCM,
        chunk_size=SMALL_CHUNK,
        kdf_params_for_tests=None,
    )
    writer.write(data)
    writer.close()
    return out.getvalue()


def open_bytes(container: bytes, **secret: str | bytes) -> bytes:
    out = io.BytesIO()
    sealwrap.open_stream(io.BytesIO(container), out, **secret)  # type: ignore[arg-type]
    return out.getvalue()


def payload(size: int) -> bytes:
    return bytes(i * 7 % 251 for i in range(size))


@pytest.mark.parametrize(
    "size",
    [
        0,
        1,
        DEFAULT_CHUNK_SIZE - 1,
        DEFAULT_CHUNK_SIZE,
        DEFAULT_CHUNK_SIZE + 1,
        3 * DEFAULT_CHUNK_SIZE + 5,
    ],
)
@pytest.mark.parametrize("cipher", ["aes-256-gcm", "chacha20-poly1305"])
def test_round_trip_with_a_raw_key(size: int, cipher: str) -> None:
    data = payload(size)
    sealed = io.BytesIO()
    sealwrap.seal_stream(io.BytesIO(data), sealed, key=KEY, cipher=cipher)
    chunks = max(1, -(-size // DEFAULT_CHUNK_SIZE))
    assert len(sealed.getvalue()) == HEADER_SIZE + size + 16 * chunks
    assert open_bytes(sealed.getvalue(), key=KEY) == data


@pytest.mark.parametrize("cipher", ["aes-256-gcm", "chacha20-poly1305"])
def test_round_trip_with_a_passphrase(cipher: str) -> None:
    data = payload(DEFAULT_CHUNK_SIZE + 10)
    sealed = io.BytesIO()
    sealwrap.seal_stream(
        io.BytesIO(data),
        sealed,
        passphrase=PASSPHRASE,
        cipher=cipher,
        kdf_params_for_tests=FAST,
    )
    assert open_bytes(sealed.getvalue(), passphrase=PASSPHRASE) == data


def test_container_decodes_as_documented() -> None:
    data = payload(2 * SMALL_CHUNK + 100)
    container = seal_small(data)
    header = container[:HEADER_SIZE]
    file_key = aes_key_unwrap(KEY, header[43:83])
    body = container[HEADER_SIZE:]
    stored = [body[i : i + STORED_CHUNK] for i in range(0, len(body), STORED_CHUNK)]
    plaintext = b""
    for index, chunk in enumerate(stored):
        final = index == len(stored) - 1
        nonce = index.to_bytes(12, "big")
        associated_data = header + index.to_bytes(8, "big") + bytes([final])
        plaintext += AESGCM(file_key).decrypt(nonce, chunk, associated_data)
    assert plaintext == data


def test_same_key_and_plaintext_give_different_containers() -> None:
    data = payload(5000)
    first, second = io.BytesIO(), io.BytesIO()
    sealwrap.seal_stream(io.BytesIO(data), first, key=KEY)
    sealwrap.seal_stream(io.BytesIO(data), second, key=KEY)
    assert first.getvalue() != second.getvalue()
    assert first.getvalue()[HEADER_SIZE:] != second.getvalue()[HEADER_SIZE:]


def broken_containers() -> Iterator[tuple[str, bytes]]:
    """Yield containers that must fail with the one AuthenticationError."""
    container = seal_small(payload(3 * SMALL_CHUNK + 100))
    body_start = HEADER_SIZE
    yield "header only", container[:HEADER_SIZE]
    yield "inside the first tag", container[: HEADER_SIZE + 10]
    yield "inside a chunk", container[: HEADER_SIZE + STORED_CHUNK + 500]
    for boundary in (1, 2, 3):
        yield (
            f"at boundary {boundary}",
            container[: HEADER_SIZE + boundary * STORED_CHUNK],
        )
    yield "one byte short", container[:-1]
    yield "one byte appended", container + b"\x00"
    yield "a chunk appended", container + container[body_start:][:STORED_CHUNK]
    first = container[body_start : body_start + STORED_CHUNK]
    second = container[body_start + STORED_CHUNK : body_start + 2 * STORED_CHUNK]
    rest = container[body_start + 2 * STORED_CHUNK :]
    yield "chunks swapped", container[:body_start] + second + first + rest
    yield "chunk dropped", container[:body_start] + second + rest


@pytest.mark.parametrize(("name", "container"), list(broken_containers()))
def test_damaged_container_raises_authentication_error(
    name: str, container: bytes
) -> None:
    with pytest.raises(sealwrap.AuthenticationError):
        open_bytes(container, key=KEY)


def test_every_failure_looks_the_same() -> None:
    container = seal_small(payload(3 * SMALL_CHUNK))
    failures = [
        (container, bytes(32)),
        (container[:-1], KEY),
        (container + b"x", KEY),
        *((broken, KEY) for _, broken in broken_containers()),
    ]
    seen = set()
    for broken, key in failures:
        with pytest.raises(sealwrap.AuthenticationError) as caught:
            open_bytes(broken, key=key)
        error = caught.value
        assert type(error) is sealwrap.AuthenticationError
        assert error.__cause__ is None
        assert error.__context__ is None
        assert error.__suppress_context__ is False
        text = str(error) + repr(error)
        assert KEY.hex() not in text
        assert repr(KEY) not in text
        seen.add((str(error), error.args))
    assert len(seen) == 1


def test_wrong_passphrase_message_does_not_contain_it() -> None:
    sealed = io.BytesIO()
    sealwrap.seal_stream(
        io.BytesIO(b"data"), sealed, passphrase=PASSPHRASE, kdf_params_for_tests=FAST
    )
    with pytest.raises(sealwrap.AuthenticationError) as caught:
        open_bytes(sealed.getvalue(), passphrase="not it")
    assert str(caught.value) == sealwrap.AuthenticationError.MESSAGE
    assert caught.value.__context__ is None


def flipped(data: bytes, offset: int, bit: int) -> bytes:
    damaged = bytearray(data)
    damaged[offset] ^= 1 << bit
    return bytes(damaged)


def test_flipping_any_header_bit_is_detected() -> None:
    container = seal_small(payload(100))
    for offset in range(HEADER_SIZE):
        for bit in range(8):
            with pytest.raises((sealwrap.FormatError, sealwrap.AuthenticationError)):
                open_bytes(flipped(container, offset, bit), key=KEY)


def test_flipping_any_passphrase_header_bit_is_detected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def quick_kdf(secret: bytes, salt: bytes, **params: int) -> bytes:
        material = secret + salt + repr(sorted(params.items())).encode()
        return hashlib.sha256(material).digest()

    monkeypatch.setattr(kdf, "hash_secret_raw", quick_kdf)
    sealed = io.BytesIO()
    sealwrap.seal_stream(
        io.BytesIO(b"data"), sealed, passphrase=PASSPHRASE, kdf_params_for_tests=FAST
    )
    container = sealed.getvalue()
    assert open_bytes(container, passphrase=PASSPHRASE) == b"data"
    for offset in range(HEADER_SIZE):
        for bit in range(8):
            with pytest.raises((sealwrap.FormatError, sealwrap.AuthenticationError)):
                open_bytes(flipped(container, offset, bit), passphrase=PASSPHRASE)


def test_flipping_any_ciphertext_or_tag_byte_is_detected() -> None:
    container = seal_small(payload(SMALL_CHUNK + 50))
    for offset in range(HEADER_SIZE, len(container)):
        with pytest.raises(sealwrap.AuthenticationError):
            open_bytes(flipped(container, offset, offset % 8), key=KEY)


class RecordingReader(io.BytesIO):
    """Records each read size and fails on read(-1) or an oversized read."""

    def __init__(self, data: bytes, limit: int) -> None:
        super().__init__(data)
        self.limit = limit
        self.sizes: list[int] = []

    def read(self, size: int | None = -1, /) -> bytes:
        if size is None or size < 0 or size > self.limit:
            raise AssertionError(f"read({size}) is not allowed")
        self.sizes.append(size)
        return super().read(size)


@pytest.mark.parametrize(
    ("offset", "value"),
    [
        (11, (8 << 20).to_bytes(4, "big")),
        (11, (1 << 31).to_bytes(4, "big")),
        (31, (2**20 + 1).to_bytes(4, "big")),
        (31, (2**32 - 1).to_bytes(4, "big")),
        (35, (11).to_bytes(4, "big")),
        (39, (9).to_bytes(4, "big")),
    ],
)
def test_out_of_range_header_is_refused_before_argon2_or_a_chunk_read(
    monkeypatch: pytest.MonkeyPatch, offset: int, value: bytes
) -> None:
    def no_argon2(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("Argon2 must not run")

    sealed = io.BytesIO()
    sealwrap.seal_stream(
        io.BytesIO(b"x"), sealed, passphrase=PASSPHRASE, kdf_params_for_tests=FAST
    )
    container = bytearray(sealed.getvalue())
    container[offset : offset + 4] = value
    monkeypatch.setattr(kdf, "hash_secret_raw", no_argon2)
    reader = RecordingReader(bytes(container), limit=HEADER_SIZE)
    with pytest.raises(sealwrap.FormatError):
        sealwrap.open_stream(reader, io.BytesIO(), passphrase=PASSPHRASE)
    assert reader.sizes == [HEADER_SIZE]


class TrickleReader(io.BytesIO):
    """Returns at most a few bytes per read, as a pipe might."""

    def __init__(self, data: bytes, limit: int) -> None:
        super().__init__(data)
        self.limit = limit
        self.calls = 0

    def read(self, size: int | None = -1, /) -> bytes:
        if size is None or size < 0 or size > self.limit:
            raise AssertionError(f"read({size}) is not allowed")
        self.calls += 1
        return super().read(min(size, 1 + self.calls % 7))


class TrickleWriter(io.BytesIO):
    """Accepts at most a few bytes per write."""

    def write(self, data: object, /) -> int:
        view = memoryview(data)  # type: ignore[arg-type]
        return super().write(view[: 1 + len(self.getbuffer()) % 5])


def test_short_reads_and_partial_writes() -> None:
    data = payload(3 * 1000 + 7)
    sealed = TrickleWriter()
    sealwrap.seal_stream(TrickleReader(data, limit=DEFAULT_CHUNK_SIZE), sealed, key=KEY)
    container = sealed.getvalue()
    assert open_bytes(container, key=KEY) == data
    opened = TrickleWriter()
    sealwrap.open_stream(
        TrickleReader(container, limit=DEFAULT_CHUNK_SIZE + 16), opened, key=KEY
    )
    assert opened.getvalue() == data


def test_reads_never_ask_for_everything_or_more_than_a_chunk() -> None:
    data = payload(2 * DEFAULT_CHUNK_SIZE + 3)
    sealed = io.BytesIO()
    sealwrap.seal_stream(
        RecordingReader(data, limit=DEFAULT_CHUNK_SIZE), sealed, key=KEY
    )
    reader = RecordingReader(sealed.getvalue(), limit=DEFAULT_CHUNK_SIZE + 16)
    out = io.BytesIO()
    sealwrap.open_stream(reader, out, key=KEY)
    assert out.getvalue() == data


def test_empty_final_chunk_after_the_first_is_a_format_error() -> None:
    header, file_key = format.new_header(
        passphrase=None,
        key=KEY,
        suite=Suite.AES_256_GCM,
        chunk_size=SMALL_CHUNK,
        kdf_params_for_tests=None,
    )
    header_bytes = header.to_bytes()
    cipher = ChunkCipher(Suite.AES_256_GCM, file_key, header_bytes)
    container = (
        header_bytes
        + cipher.seal(bytes(SMALL_CHUNK), final=False)
        + cipher.seal(b"", final=True)
    )
    with pytest.raises(sealwrap.FormatError):
        open_bytes(container, key=KEY)


def test_seal_stream_writes_production_kdf_params_by_default() -> None:
    sealed = io.BytesIO()
    sealwrap.seal_stream(io.BytesIO(b"x"), sealed, passphrase=PASSPHRASE)
    header = format.Header.from_bytes(sealed.getvalue()[:HEADER_SIZE])
    assert header.kdf_params == KdfParams(65536, 3, 4)


def test_weak_kdf_params_need_kdf_params_for_tests() -> None:
    weak = KdfParams(memory_cost=1024, time_cost=1, parallelism=1)
    assert set(inspect.signature(sealwrap.seal_stream).parameters) == {
        "src",
        "dst",
        "passphrase",
        "key",
        "cipher",
        "kdf_params_for_tests",
    }
    with pytest.raises(TypeError):
        sealwrap.seal_stream(  # type: ignore[call-arg]
            io.BytesIO(b"x"), io.BytesIO(), passphrase=PASSPHRASE, kdf_params=weak
        )
    sealed = io.BytesIO()
    sealwrap.seal_stream(
        io.BytesIO(b"x"), sealed, passphrase=PASSPHRASE, kdf_params_for_tests=weak
    )
    header = format.Header.from_bytes(sealed.getvalue()[:HEADER_SIZE])
    assert header.kdf_params == weak


def test_kdf_params_for_tests_with_a_key_is_refused() -> None:
    with pytest.raises(TypeError):
        sealwrap.seal_stream(
            io.BytesIO(b"x"), io.BytesIO(), key=KEY, kdf_params_for_tests=FAST
        )


def test_bad_secret_is_refused_before_reading() -> None:
    reader = RecordingReader(b"", limit=0)
    for secret in ({}, {"passphrase": ""}, {"key": b"short"}):
        with pytest.raises((TypeError, ValueError)):
            sealwrap.open_stream(reader, io.BytesIO(), **secret)
    assert reader.sizes == []
