"""Pack files and directories into one encrypted container."""

from sealwrap.errors import (
    AuthenticationError,
    FormatError,
    SealwrapError,
    UnsafePathError,
)
from sealwrap.format import open_stream, seal_stream
from sealwrap.kdf import KdfParams

__all__ = [
    "AuthenticationError",
    "FormatError",
    "KdfParams",
    "SealwrapError",
    "UnsafePathError",
    "open_stream",
    "seal_stream",
]
