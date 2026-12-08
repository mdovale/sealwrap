"""Archive members on top of the container stream: list, pack, and unpack."""

import hashlib
import os
import struct
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from sealwrap.crypto import MAX_PLAINTEXT
from sealwrap.errors import FormatError, UnsafePathError
from sealwrap.format import StreamReader, open_container

StrPath = str | os.PathLike[str]

KIND_END = 0
KIND_FILE = 1
KIND_DIRECTORY = 2

MAX_PATH_BYTES = 4096
MAX_COMPONENT_BYTES = 255
MAX_MEMBERS = 2**20
MAX_MODE = 0o7777

# After the kind byte: mode, path length, payload length.
_RECORD = struct.Struct(">HHQ")


@dataclass(frozen=True)
class Member:
    """One archive entry. size is the payload length, 0 for a directory."""

    path: str
    is_dir: bool
    mode: int
    size: int


def _shown(path: bytes) -> str:
    return path.decode("utf-8", "backslashreplace")


def check_component(name: bytes) -> str:
    """Return one path component as text, or raise if it is not allowed."""
    if not name:
        raise UnsafePathError("path has an empty component")
    if name in (b".", b".."):
        raise UnsafePathError(f"path component {_shown(name)} is not allowed")
    if b"\0" in name:
        raise UnsafePathError(f"path component {_shown(name)} contains NUL")
    if len(name) > MAX_COMPONENT_BYTES:
        raise FormatError(f"path component is longer than {MAX_COMPONENT_BYTES} bytes")
    try:
        text: str | None = name.decode()
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise UnsafePathError(f"path component {_shown(name)} is not valid UTF-8")
    return text


def split_path(path: bytes) -> tuple[str, ...]:
    """Split a '/'-separated member path into checked components."""
    if len(path) > MAX_PATH_BYTES:
        raise FormatError(f"member path is longer than {MAX_PATH_BYTES} bytes")
    if path.startswith(b"/"):
        raise UnsafePathError(f"absolute path {_shown(path)} is not allowed")
    return tuple(check_component(part) for part in path.split(b"/"))


def _identity(component: str) -> str:
    return unicodedata.normalize(
        "NFC", unicodedata.normalize("NFC", component).casefold()
    )


def _digest(parts: Sequence[str]) -> bytes:
    return hashlib.blake2b("\0".join(parts).encode(), digest_size=16).digest()


class MemberIndex:
    """Rejects duplicate, colliding, and orphaned member paths.

    Two paths collide when their components match after Unicode NFC and
    casefold. A parent must be spelled exactly as its directory was
    declared. Only digests are kept, so a large archive stays cheap.
    """

    def __init__(self) -> None:
        self.count = 0
        # identity digest -> (exact spelling digest, is a directory)
        self._seen: dict[bytes, tuple[bytes, bool]] = {}

    def add(self, parts: tuple[str, ...], *, is_dir: bool) -> None:
        if self.count >= MAX_MEMBERS:
            raise FormatError(f"archive has more than {MAX_MEMBERS} members")
        path = "/".join(parts)
        identities = [_identity(part) for part in parts]
        if len(parts) > 1:
            parent = self._seen.get(_digest(identities[:-1]))
            if parent is None or not parent[1]:
                raise UnsafePathError(f"{path}: parent directory is not declared")
            if parent[0] != _digest(parts[:-1]):
                raise UnsafePathError(
                    f"{path}: parent is spelled differently from its directory"
                )
        identity = _digest(identities)
        if identity in self._seen:
            raise UnsafePathError(
                f"{path}: same name as an earlier member, ignoring case and "
                "Unicode normalization"
            )
        self._seen[identity] = (_digest(parts), is_dir)
        self.count += 1


def _read_exact(stream: StreamReader, size: int) -> bytes:
    data = stream.read(size)
    if len(data) < size:
        raise FormatError("archive ends in the middle of a member")
    return data


def read_member(
    stream: StreamReader, index: MemberIndex
) -> tuple[Member, tuple[str, ...]] | None:
    """Read the next member record up to its payload.

    Returns None at the end marker, after checking that nothing follows it.
    """
    kind = _read_exact(stream, 1)[0]
    if kind == KIND_END:
        if stream.read(1):
            raise FormatError("archive has data after the end marker")
        return None
    if kind not in (KIND_FILE, KIND_DIRECTORY):
        raise FormatError(f"unknown member kind {kind}")
    mode, path_length, size = _RECORD.unpack(_read_exact(stream, _RECORD.size))
    if mode > MAX_MODE:
        raise FormatError(f"member mode {mode:o} has bits beyond 0o7777")
    if path_length > MAX_PATH_BYTES:
        raise FormatError(f"member path is longer than {MAX_PATH_BYTES} bytes")
    if kind == KIND_DIRECTORY and size:
        raise FormatError("directory member has a payload")
    if stream.position + path_length + size > MAX_PLAINTEXT:
        raise FormatError("member payload is larger than one container can hold")
    parts = split_path(_read_exact(stream, path_length))
    is_dir = kind == KIND_DIRECTORY
    index.add(parts, is_dir=is_dir)
    return Member("/".join(parts), is_dir, mode, size), parts


def read_payload(stream: StreamReader, size: int) -> Iterator[bytes]:
    """Yield a member's payload in pieces of at most one chunk."""
    remaining = size
    while remaining:
        piece = _read_exact(stream, min(remaining, stream.chunk_size))
        remaining -= len(piece)
        yield piece


def list_members(
    source: StrPath, *, passphrase: str | None = None, key: bytes | None = None
) -> list[Member]:
    """Return the members of a container, in archive order.

    Nothing is returned until the whole container has authenticated.
    Pass exactly one of passphrase or key. key is 32 raw bytes.
    """
    members = []
    with open(source, "rb") as file:
        stream = open_container(file, passphrase=passphrase, key=key)
        index = MemberIndex()
        while (entry := read_member(stream, index)) is not None:
            member, _ = entry
            for _ in read_payload(stream, member.size):
                pass
            members.append(member)
    return members
