"""Archive members on top of the container stream: list, pack, and unpack."""

import errno
import hashlib
import os
import secrets
import stat
import struct
import unicodedata
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass

from sealwrap.crypto import MAX_PLAINTEXT, suite_from_name
from sealwrap.errors import FormatError, SealwrapError, UnsafePathError
from sealwrap.format import (
    DEFAULT_CHUNK_SIZE,
    StreamReader,
    StreamWriter,
    check_secret,
    open_container,
    start_container,
)
from sealwrap.kdf import KdfParams
from sealwrap.rename import rename_noreplace

StrPath = str | os.PathLike[str]

_OPEN_ENTRY = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_PARENT = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

STAGING_PREFIX = ".sealwrap-partial-"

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


def _identity(path: str) -> str:
    """Apply NFC and casefold to a whole path.

    Neither one adds, removes, or combines across '/', so this matches
    folding each component on its own.
    """
    folded = unicodedata.normalize("NFC", path).casefold()
    return unicodedata.normalize("NFC", folded)


def _digest(text: str) -> bytes:
    return hashlib.blake2b(text.encode(), digest_size=16).digest()


def _parent(path: str) -> str:
    return path.rpartition("/")[0]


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
        identity = _identity(path)
        if len(parts) > 1:
            parent = self._seen.get(_digest(_parent(identity)))
            if parent is None or not parent[1]:
                raise UnsafePathError(f"{path}: parent directory is not declared")
            if parent[0] != _digest(_parent(path)):
                raise UnsafePathError(
                    f"{path}: parent is spelled differently from its directory"
                )
        identity_digest = _digest(identity)
        if identity_digest in self._seen:
            raise UnsafePathError(
                f"{path}: same name as an earlier member, ignoring case and "
                "Unicode normalization"
            )
        self._seen[identity_digest] = (_digest(path), is_dir)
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


@dataclass
class _Directory:
    """A source directory held open while its entries are added."""

    fd: int
    parts: tuple[str, ...]
    shown: str
    names: Iterator[str]


@dataclass(frozen=True)
class _Source:
    """A top-level source, opened once and typed by fstat."""

    name: str
    fd: int
    stat: os.stat_result
    shown: str


def _open_entry(
    name: str, dir_fd: int | None, shown: str
) -> tuple[int, os.stat_result]:
    """Open a source entry without following a symlink, and fstat it.

    Anything other than a regular file or a directory is refused.
    """
    try:
        fd = os.open(name, _OPEN_ENTRY, dir_fd=dir_fd)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise UnsafePathError(f"{shown} is a symbolic link") from None
        if error.errno == errno.ENXIO:
            raise UnsafePathError(f"{shown} is not a file or directory") from None
        raise
    info = os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        os.close(fd)
        raise UnsafePathError(f"{shown} is not a regular file or directory")
    return fd, info


def _open_source(source: StrPath) -> _Source:
    shown = os.fspath(source)
    # A trailing slash makes open() follow a final symlink despite O_NOFOLLOW.
    path = shown.rstrip("/")
    if not path:
        raise UnsafePathError("cannot pack the root directory")
    name = check_component(os.fsencode(os.path.basename(path)))
    fd, info = _open_entry(path, None, shown)
    return _Source(name, fd, info, shown)


def _open_output_parent(destination: StrPath) -> tuple[int, str]:
    """Open the directory that will hold destination, and return its name."""
    head, name = os.path.split(os.fspath(destination))
    if name in ("", ".", ".."):
        raise ValueError(f"{os.fspath(destination)} does not name a file")
    return os.open(head or ".", _OPEN_PARENT), name


def _exists(name: str, dir_fd: int) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _directory_and_ancestors(dir_fd: int) -> set[tuple[int, int]]:
    """Return the (device, inode) of dir_fd and of every directory above it."""
    found: set[tuple[int, int]] = set()
    relative = "."
    while True:
        info = os.stat(relative, dir_fd=dir_fd)
        identity = (info.st_dev, info.st_ino)
        if identity in found:
            return found
        found.add(identity)
        relative = os.path.join(relative, "..")


class _ArchiveWriter:
    """Writes member records and payloads into a container stream."""

    def __init__(self, stream: StreamWriter, chunk_size: int) -> None:
        self._stream = stream
        self._chunk_size = chunk_size
        self._index = MemberIndex()

    def add_source(self, source: _Source) -> None:
        parts = (source.name,)
        if stat.S_ISREG(source.stat.st_mode):
            self._add_file(parts, source.fd, source.stat, source.shown)
            return
        self._add_record(KIND_DIRECTORY, parts, source.stat.st_mode, 0)
        self._add_tree(_Directory(source.fd, parts, source.shown, _names(source.fd)))

    def finish(self) -> None:
        self._stream.write(bytes([KIND_END]))
        self._stream.close()

    def _add_tree(self, root: _Directory) -> None:
        """Add everything below an open directory, depth first.

        Each directory stays open while its entries are added, so no parent
        can be swapped for a symlink. The stack replaces recursion, because
        a 4096-byte path can be deeper than Python's recursion limit.
        """
        stack = [root]
        try:
            while stack:
                directory = stack[-1]
                name = next(directory.names, None)
                if name is None:
                    stack.pop()
                    if directory is not root:
                        os.close(directory.fd)
                    continue
                child = self._add_entry(directory, name)
                if child is not None:
                    stack.append(child)
        finally:
            for directory in stack:
                if directory is not root:
                    os.close(directory.fd)

    def _add_entry(self, parent: _Directory, name: str) -> _Directory | None:
        """Add one entry. A directory is returned open, to be walked next."""
        parts = (*parent.parts, check_component(os.fsencode(name)))
        shown = os.path.join(parent.shown, name)
        fd, info = _open_entry(name, parent.fd, shown)
        try:
            if stat.S_ISDIR(info.st_mode):
                self._add_record(KIND_DIRECTORY, parts, info.st_mode, 0)
                return _Directory(fd, parts, shown, _names(fd))
            self._add_file(parts, fd, info, shown)
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        return None

    def _add_file(
        self, parts: tuple[str, ...], fd: int, before: os.stat_result, shown: str
    ) -> None:
        """Add a file, reading exactly the size fstat reported.

        The pack fails if the file is shorter or longer than that, or if its
        size, mtime, or ctime changed while it was read.
        """
        self._add_record(KIND_FILE, parts, before.st_mode, before.st_size)
        remaining = before.st_size
        while remaining:
            piece = os.read(fd, min(remaining, self._chunk_size))
            if not piece:
                raise SealwrapError(f"{shown} shrank while it was being packed")
            self._stream.write(piece)
            remaining -= len(piece)
        if os.read(fd, 1):
            raise SealwrapError(f"{shown} grew while it was being packed")
        after = os.fstat(fd)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ):
            raise SealwrapError(f"{shown} changed while it was being packed")

    def _add_record(
        self, kind: int, parts: tuple[str, ...], mode: int, size: int
    ) -> None:
        path = "/".join(parts).encode()
        if len(path) > MAX_PATH_BYTES:
            raise FormatError(f"member path is longer than {MAX_PATH_BYTES} bytes")
        self._index.add(parts, is_dir=kind == KIND_DIRECTORY)
        record = _RECORD.pack(stat.S_IMODE(mode), len(path), size)
        self._stream.write(bytes([kind]) + record + path)


def _names(dir_fd: int) -> Iterator[str]:
    return iter(sorted(os.listdir(dir_fd)))


def pack(
    sources: Sequence[StrPath],
    destination: StrPath,
    *,
    passphrase: str | None = None,
    key: bytes | None = None,
    cipher: str = "aes-256-gcm",
    kdf_params_for_tests: KdfParams | None = None,
) -> None:
    """Pack files and directories into a new container at destination.

    Each source becomes a top-level member under its base name. The
    destination must not exist and must not be inside a source directory.
    Nothing appears at destination unless the whole pack succeeds.

    Pass exactly one of passphrase or key. key is 32 raw bytes.
    kdf_params_for_tests is for test suites only: it is the one way to write
    Argon2id parameters below the production floor.
    """
    if isinstance(sources, str | os.PathLike):
        raise TypeError("sources must be a sequence of paths")
    if not sources:
        raise ValueError("nothing to pack")
    suite = suite_from_name(cipher)
    check_secret(passphrase, key)
    shown_destination = os.fspath(destination)

    with ExitStack() as cleanup:
        parent_fd, name = _open_output_parent(destination)
        cleanup.callback(os.close, parent_fd)
        if _exists(name, parent_fd):
            raise SealwrapError(f"{shown_destination} already exists")

        opened: list[_Source] = []
        for path in sources:
            opened.append(_open_source(path))
            cleanup.callback(os.close, opened[-1].fd)
        top_level = MemberIndex()
        for source in opened:
            top_level.add((source.name,), is_dir=stat.S_ISDIR(source.stat.st_mode))
        output_parents = _directory_and_ancestors(parent_fd)
        for source in opened:
            if (source.stat.st_dev, source.stat.st_ino) in output_parents:
                raise SealwrapError(
                    f"{shown_destination} is inside source directory {source.shown}"
                )

        temporary = f".sealwrap-{secrets.token_hex(16)}.tmp"
        fd = os.open(temporary, _CREATE_FILE, 0o600, dir_fd=parent_fd)
        try:
            os.fchmod(fd, 0o600)
            with open(fd, "wb", buffering=0, closefd=False) as out:
                stream = start_container(
                    out,
                    passphrase=passphrase,
                    key=key,
                    suite=suite,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                    kdf_params_for_tests=kdf_params_for_tests,
                )
                writer = _ArchiveWriter(stream, DEFAULT_CHUNK_SIZE)
                for source in opened:
                    writer.add_source(source)
                writer.finish()
            os.fsync(fd)
            try:
                rename_noreplace(parent_fd, temporary, name)
            except FileExistsError:
                raise SealwrapError(f"{shown_destination} already exists") from None
        except BaseException:
            with suppress(OSError):
                os.unlink(temporary, dir_fd=parent_fd)
            raise
        finally:
            os.close(fd)


class _OpenDirectories:
    """Directories along one path below a root, kept open between calls.

    Members arrive depth first, so the next member usually shares most of
    its parent path with the last one and nothing has to be reopened.
    """

    def __init__(self, root_fd: int) -> None:
        self._root_fd = root_fd
        self._names: list[str] = []
        self._fds: list[int] = []

    def open(self, parts: Sequence[str]) -> int:
        """Return a descriptor for the directory at parts below the root."""
        shared = 0
        while (
            shared < min(len(self._names), len(parts))
            and self._names[shared] == parts[shared]
        ):
            shared += 1
        self._close_below(shared)
        for name in parts[shared:]:
            fd = os.open(name, _OPEN_DIRECTORY, dir_fd=self._current())
            self._fds.append(fd)
            self._names.append(name)
        return self._current()

    def close(self) -> None:
        self._close_below(0)

    def _current(self) -> int:
        return self._fds[-1] if self._fds else self._root_fd

    def _close_below(self, depth: int) -> None:
        while len(self._fds) > depth:
            os.close(self._fds.pop())
            self._names.pop()


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _make_directory(name: str, parent_fd: int) -> None:
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    fd = os.open(name, _OPEN_DIRECTORY, dir_fd=parent_fd)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _make_file(name: str, parent_fd: int, pieces: Iterator[bytes]) -> None:
    fd = os.open(name, _CREATE_FILE, 0o600, dir_fd=parent_fd)
    try:
        for piece in pieces:
            _write_all(fd, piece)
    finally:
        os.close(fd)


def _extract(stream: StreamReader, root_fd: int) -> list[tuple[tuple[str, ...], int]]:
    """Create every member below root_fd.

    Returns each file's path and recorded mode, to be applied only once the
    whole container has authenticated.
    """
    index = MemberIndex()
    modes = []
    directories = _OpenDirectories(root_fd)
    try:
        while (entry := read_member(stream, index)) is not None:
            member, parts = entry
            parent_fd = directories.open(parts[:-1])
            if member.is_dir:
                _make_directory(parts[-1], parent_fd)
            else:
                _make_file(parts[-1], parent_fd, read_payload(stream, member.size))
                modes.append((parts, member.mode))
    finally:
        directories.close()
    return modes


def _apply_modes(root_fd: int, modes: list[tuple[tuple[str, ...], int]]) -> None:
    """Give each file its recorded mode masked with 0o600, deepest first."""
    directories = _OpenDirectories(root_fd)
    try:
        for parts, mode in sorted(modes, key=lambda item: len(item[0]), reverse=True):
            parent_fd = directories.open(parts[:-1])
            fd = os.open(parts[-1], _OPEN_ENTRY, dir_fd=parent_fd)
            try:
                os.fchmod(fd, mode & 0o600)
            finally:
                os.close(fd)
    finally:
        directories.close()


@dataclass
class _Emptying:
    """A directory being emptied: its descriptor, its name, and what is left."""

    fd: int
    name: str
    names: Iterator[str]


def _remove_contents(root_fd: int) -> None:
    """Delete everything below an open directory without following symlinks.

    A stack replaces recursion, because an archive can nest deeper than
    Python's recursion limit.
    """
    stack = [_Emptying(root_fd, "", _names(root_fd))]
    try:
        while stack:
            current = stack[-1]
            name = next(current.names, None)
            if name is None:
                stack.pop()
                if stack:
                    os.close(current.fd)
                    os.rmdir(current.name, dir_fd=stack[-1].fd)
                continue
            info = os.stat(name, dir_fd=current.fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                os.unlink(name, dir_fd=current.fd)
                continue
            fd = os.open(name, _OPEN_DIRECTORY, dir_fd=current.fd)
            try:
                stack.append(_Emptying(fd, name, _names(fd)))
            except BaseException:
                os.close(fd)
                raise
    finally:
        for emptying in stack[1:]:
            os.close(emptying.fd)


def unpack(
    source: StrPath,
    destination: StrPath,
    *,
    passphrase: str | None = None,
    key: bytes | None = None,
) -> None:
    """Extract a container into destination, which must not exist.

    Members are written to a staging directory beside destination, which is
    renamed into place only after the whole container has authenticated and
    every archive check has passed. On any failure it is deleted.

    Files get their recorded mode masked with 0o600. Directories are 0o700.
    Pass exactly one of passphrase or key. key is 32 raw bytes.
    """
    check_secret(passphrase, key)
    shown_destination = os.fspath(destination)

    with ExitStack() as cleanup:
        parent_fd, name = _open_output_parent(destination)
        cleanup.callback(os.close, parent_fd)
        if _exists(name, parent_fd):
            raise SealwrapError(f"{shown_destination} already exists")
        file = cleanup.enter_context(open(source, "rb"))
        stream = open_container(file, passphrase=passphrase, key=key)

        staging = STAGING_PREFIX + secrets.token_hex(16)
        os.mkdir(staging, 0o700, dir_fd=parent_fd)
        try:
            staging_fd = os.open(staging, _OPEN_DIRECTORY, dir_fd=parent_fd)
        except BaseException:
            with suppress(OSError):
                os.rmdir(staging, dir_fd=parent_fd)
            raise
        try:
            os.fchmod(staging_fd, 0o700)
            modes = _extract(stream, staging_fd)
            _apply_modes(staging_fd, modes)
            try:
                rename_noreplace(parent_fd, staging, name)
            except FileExistsError:
                raise SealwrapError(f"{shown_destination} already exists") from None
        except BaseException:
            with suppress(OSError):
                _remove_contents(staging_fd)
                os.rmdir(staging, dir_fd=parent_fd)
            raise
        finally:
            os.close(staging_fd)
