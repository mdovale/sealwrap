"""A rename that fails instead of replacing an existing path.

os.rename replaces an existing file on Unix, and os.replace does so
everywhere. Installing a finished container calls renameat2 with
RENAME_NOREPLACE on Linux, renameatx_np with RENAME_EXCL on macOS, or
SetFileInformationByHandle with the replace flag clear on Windows.
"""

import ctypes
import os
import sys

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

    def rename_noreplace(dir_fd: int, src: str, dst: str) -> None:
        """Rename src to dst, both relative to dir_fd.

        Raises FileExistsError, and changes nothing, if dst exists.
        """
        if _rename(dir_fd, os.fsencode(src), dir_fd, os.fsencode(dst), _NO_REPLACE):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), dst)
