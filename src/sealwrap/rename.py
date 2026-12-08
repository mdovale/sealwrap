"""A rename that fails instead of replacing an existing path.

os.rename and os.replace overwrite the target, so installs call
renameat2(RENAME_NOREPLACE) on Linux or renameatx_np(RENAME_EXCL) on macOS.
"""

import ctypes
import os
import sys

_libc = ctypes.CDLL(None, use_errno=True)

if sys.platform == "darwin":
    _rename = _libc.renameatx_np
    _NO_REPLACE = 0x00000004  # RENAME_EXCL
elif sys.platform == "linux":
    _rename = _libc.renameat2
    _NO_REPLACE = 0x00000001  # RENAME_NOREPLACE
else:
    raise ImportError("sealwrap supports Linux and macOS only")

_rename.argtypes = [
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_uint,
]
_rename.restype = ctypes.c_int


def rename_noreplace(dir_fd: int, src: str, dst: str) -> None:
    """Rename src to dst, both relative to dir_fd.

    Raises FileExistsError, and changes nothing, if dst exists.
    """
    if _rename(dir_fd, os.fsencode(src), dir_fd, os.fsencode(dst), _NO_REPLACE):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), dst)
