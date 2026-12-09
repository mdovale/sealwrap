"""A rename that fails instead of replacing an existing path.

os.rename replaces an existing file on Unix, and os.replace does so
everywhere. Installing a finished container calls renameat2 with
RENAME_NOREPLACE on Linux, renameatx_np with RENAME_EXCL on macOS, or
SetFileInformationByHandle with the replace flag clear on Windows.

Some mounts, such as 9p, virtiofs, NFS, and FUSE, reject the flag. There a
file is published with a hard link, or with an exclusive create and a copy,
and a directory with an exclusive mkdir and a move of each entry. Both
still refuse an existing destination, but claim its name before it is full.
"""

import ctypes
import errno
import os
import stat
import sys
from contextlib import suppress

from sealwrap import fs

if sys.platform == "win32":
    from sealwrap.windows import rename_noreplace as rename_noreplace
else:
    _libc = ctypes.CDLL(None, use_errno=True)

    if sys.platform == "darwin":
        _rename = _libc.renameatx_np
        _NO_REPLACE = 0x00000004  # RENAME_EXCL
    elif sys.platform == "linux":
        _rename = _libc.renameat2
        _NO_REPLACE = 0x00000001  # RENAME_NOREPLACE
    else:
        raise ImportError(f"sealwrap does not support {sys.platform}")

    _rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    _rename.restype = ctypes.c_int

    # A filesystem that does not support the flag fails with EINVAL, the same
    # error as a bad flag, so the two cannot be told apart.
    _UNSUPPORTED = frozenset(
        {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP}
    )
    _NO_HARD_LINKS = _UNSUPPORTED | {errno.EPERM}
    _COPY_SIZE = 1 << 20

    def rename_noreplace(dir_fd: int, src: str, dst: str) -> None:
        """Rename src to dst, both relative to dir_fd.

        Raises FileExistsError, and changes nothing, if dst exists. If the
        filesystem rejects the exclusive rename, src is published another
        way that also refuses an existing dst. If that fails, dst is removed
        and src is left as it was.
        """
        if not _rename(dir_fd, os.fsencode(src), dir_fd, os.fsencode(dst), _NO_REPLACE):
            return
        error = ctypes.get_errno()
        if error not in _UNSUPPORTED:
            raise OSError(error, os.strerror(error), dst)
        if stat.S_ISDIR(fs.stat_at(src, dir_fd, follow=False).st_mode):
            _move_directory(dir_fd, src, dst)
        else:
            _publish_file(dir_fd, src, dst)

    def _publish_file(dir_fd: int, src: str, dst: str) -> None:
        """Hard-link src at dst, or copy it there without hard links."""
        try:
            os.link(
                src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False
            )
        except OSError as error:
            if error.errno not in _NO_HARD_LINKS:
                raise
            _copy_file(dir_fd, src, dst)
        fs.unlink(src, dir_fd)

    def _copy_file(dir_fd: int, src: str, dst: str) -> None:
        """Copy src into a new 0600 file at dst. On any failure dst is removed.

        A read and write loop, because 9p often rejects copy_file_range and
        sendfile.
        """
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        source = os.open(src, flags, dir_fd=dir_fd)
        try:
            target = fs.create_file(dst, dir_fd)
            try:
                fs.chmod_fd(target, 0o600)
                while piece := os.read(source, _COPY_SIZE):
                    _write_all(target, piece)
                os.fsync(target)
            except BaseException:
                with suppress(OSError):
                    fs.unlink(dst, dir_fd)
                raise
            finally:
                os.close(target)
        finally:
            os.close(source)

    def _write_all(fd: int, data: bytes) -> None:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]

    def _move_directory(dir_fd: int, src: str, dst: str) -> None:
        """Move every entry of src into a new 0700 directory dst, then remove src.

        On any failure the entries that moved go back to src and dst is
        removed.
        """
        source = fs.open_directory(src, dir_fd)
        try:
            fs.mkdir(dst, dir_fd)
            try:
                target = fs.open_directory(dst, dir_fd)
                try:
                    fs.chmod_fd(target, 0o700)
                    for name in fs.listdir(source):
                        _move(name, source, target)
                    fs.rmdir(src, dir_fd)
                except BaseException:
                    with suppress(OSError):
                        for name in fs.listdir(target):
                            with suppress(OSError):
                                _move(name, target, source)
                    raise
                finally:
                    os.close(target)
            except BaseException:
                with suppress(OSError):
                    fs.rmdir(dst, dir_fd)
                raise
        finally:
            os.close(source)

    def _move(name: str, from_fd: int, to_fd: int) -> None:
        os.rename(name, name, src_dir_fd=from_fd, dst_dir_fd=to_fd)
