"""Pack files and directories into one encrypted container."""

from sealwrap.errors import (
    AuthenticationError,
    FormatError,
    SealwrapError,
    UnsafePathError,
)

__all__ = [
    "AuthenticationError",
    "FormatError",
    "SealwrapError",
    "UnsafePathError",
]
