"""Build archive plaintext by hand and seal it with valid encryption.

Containers made here pass authentication, so they reach the archive
checks instead of stopping at a failed tag.
"""

import io
import struct
from pathlib import Path

import sealwrap

KEY = bytes(range(32))
END = b"\x00"
FILE = 1
DIRECTORY = 2


def record(
    path: bytes | str,
    payload: bytes = b"",
    *,
    kind: int = FILE,
    mode: int = 0o644,
    size: int | None = None,
) -> bytes:
    """Return one member record. size overrides the declared payload length."""
    raw_path = path.encode() if isinstance(path, str) else path
    declared = len(payload) if size is None else size
    return (
        struct.pack(">BHHQ", kind, mode, len(raw_path), declared) + raw_path + payload
    )


def directory(path: bytes | str, mode: int = 0o755) -> bytes:
    return record(path, kind=DIRECTORY, mode=mode)


def seal(plaintext: bytes, destination: Path) -> Path:
    """Seal archive plaintext into a container file under the test key."""
    with destination.open("wb") as file:
        sealwrap.seal_stream(io.BytesIO(plaintext), file, key=KEY)
    return destination
