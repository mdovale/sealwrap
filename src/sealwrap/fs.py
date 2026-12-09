"""Opens, renames, and modes that do not follow a symlink swapped in underneath.

On Linux and macOS these are the openat flags and fchmod the archive has
always used. On Windows the same calls go through directory handles.
"""

from __future__ import annotations

import os
import sys

if sys.platform == "win32":
    from sealwrap import windows as _win


def raise_open_limit(wanted: int) -> None:
    """Raise the process open-file cap on Windows. Other platforms do nothing."""
    if sys.platform == "win32":
        _win.raise_open_limit(wanted)


def open_entry(name: str, dir_fd: int | None) -> int:
    """Open a file or directory without following a final symlink."""
    if sys.platform == "win32":
        return _win.open_entry(name, dir_fd)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    return os.open(name, flags, dir_fd=dir_fd)


def open_directory(name: str, dir_fd: int) -> int:
    """Open a directory without following a symlink."""
    if sys.platform == "win32":
        return _win.open_directory(name, dir_fd)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(name, flags, dir_fd=dir_fd)


def open_parent(path: str) -> int:
    """Open the directory that will hold an output, as the caller named it."""
    if sys.platform == "win32":
        return _win.open_parent(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    return os.open(path, flags)


def open_for_chmod(name: str, dir_fd: int) -> int:
    """Open a file so its mode can be applied."""
    if sys.platform == "win32":
        return _win.open_for_chmod(name, dir_fd)
    return open_entry(name, dir_fd)


def create_file(name: str, dir_fd: int) -> int:
    """Create a new file. Fails if the name already exists."""
    if sys.platform == "win32":
        return _win.create_file(name, dir_fd)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(name, flags, 0o600, dir_fd=dir_fd)


def mkdir(name: str, dir_fd: int) -> None:
    if sys.platform == "win32":
        _win.mkdir(name, dir_fd)
        return
    os.mkdir(name, 0o700, dir_fd=dir_fd)


def unlink(name: str, dir_fd: int) -> None:
    if sys.platform == "win32":
        _win.unlink(name, dir_fd)
        return
    os.unlink(name, dir_fd=dir_fd)


def rmdir(name: str, dir_fd: int) -> None:
    if sys.platform == "win32":
        _win.rmdir(name, dir_fd)
        return
    os.rmdir(name, dir_fd=dir_fd)


def listdir(dir_fd: int) -> list[str]:
    if sys.platform == "win32":
        return _win.listdir(dir_fd)
    return os.listdir(dir_fd)


def exists(name: str, dir_fd: int) -> bool:
    try:
        stat_at(name, dir_fd, follow=False)
    except FileNotFoundError:
        return False
    return True


def stat_at(name: str, dir_fd: int, *, follow: bool) -> os.stat_result:
    if sys.platform == "win32":
        return _win.stat_at(name, dir_fd, follow=follow)
    return os.stat(name, dir_fd=dir_fd, follow_symlinks=follow)


def ancestors(dir_fd: int) -> set[tuple[int, int]]:
    """The (device, inode) of dir_fd and of every directory above it."""
    if sys.platform == "win32":
        return _win.ancestors(dir_fd)
    found: set[tuple[int, int]] = set()
    relative = "."
    while True:
        info = os.stat(relative, dir_fd=dir_fd)
        identity = (info.st_dev, info.st_ino)
        if identity in found:
            return found
        found.add(identity)
        relative = os.path.join(relative, "..")


def chmod_fd(fd: int, mode: int) -> None:
    if sys.platform == "win32":
        _win.chmod_fd(fd, mode)
        return
    os.fchmod(fd, mode)


def stamp(fd: int) -> tuple[int, int, int]:
    """Size, mtime, and metadata-change time, for the pack race check.

    On Windows st_ctime is the creation time, which a rewrite does not
    change, so the change time comes from the file's basic info instead.
    """
    info = os.fstat(fd)
    if sys.platform == "win32":
        changed = _win.change_time(fd)
    else:
        changed = info.st_ctime_ns
    return (info.st_size, info.st_mtime_ns, changed)
