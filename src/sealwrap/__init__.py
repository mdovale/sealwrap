"""Pack files and directories into one encrypted container."""

from sealwrap.archive import Member, list_members, pack, unpack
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
    "Member",
    "SealwrapError",
    "UnsafePathError",
    "list_members",
    "open_stream",
    "pack",
    "seal_stream",
    "unpack",
]
