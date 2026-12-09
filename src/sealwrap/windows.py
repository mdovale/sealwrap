"""Directory-handle file operations for Windows.

POSIX code uses openat, O_NOFOLLOW, and an exclusive rename. None of those
exist here. NtCreateFile opens a path relative to a directory handle, with
FILE_OPEN_REPARSE_POINT so a symlink or junction is the object opened and
can be refused. SetFileInformationByHandle renames without replacing and
unlinks a file that is still open.
"""

from __future__ import annotations

import sys

if sys.platform == "win32":
    import ctypes
    import errno
    import msvcrt
    import os
    import stat
    from ctypes import wintypes
    from typing import NoReturn, cast

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    _adv = ctypes.WinDLL("advapi32", use_last_error=True)
    _crt = ctypes.WinDLL("ucrtbase", use_last_error=True)

    _SHARE_ALL = 0x1 | 0x2 | 0x4  # read, write, delete
    _FILE_LIST_DIRECTORY = 0x0001
    _FILE_ADD_FILE = 0x0002
    _FILE_ADD_SUBDIRECTORY = 0x0004
    _FILE_TRAVERSE = 0x0020
    _FILE_DELETE_CHILD = 0x0040
    _FILE_READ_ATTRIBUTES = 0x0080
    _FILE_WRITE_ATTRIBUTES = 0x0100
    _DELETE = 0x00010000
    _READ_CONTROL = 0x00020000
    _WRITE_DAC = 0x00040000
    _SYNCHRONIZE = 0x00100000
    _FILE_GENERIC_READ = 0x00120089
    _FILE_GENERIC_WRITE = 0x00120116

    # FILE_TRAVERSE lets this handle be the root of a relative open. It is the
    # same bit as FILE_EXECUTE; files this program reads are ones the caller
    # can already read, and those ACLs grant it.
    _READ_ACCESS = _FILE_GENERIC_READ | _FILE_TRAVERSE

    # A directory this process created, or the destination's parent.
    _PARENT_ACCESS = (
        _FILE_LIST_DIRECTORY
        | _FILE_ADD_FILE
        | _FILE_ADD_SUBDIRECTORY
        | _FILE_DELETE_CHILD
        | _FILE_TRAVERSE
        | _FILE_READ_ATTRIBUTES
        | _FILE_WRITE_ATTRIBUTES
        | _READ_CONTROL
        | _SYNCHRONIZE
    )
    _OWNED_DIR_ACCESS = _PARENT_ACCESS | _DELETE | _WRITE_DAC
    _WRITE_ACCESS = (
        _FILE_GENERIC_READ
        | _FILE_GENERIC_WRITE
        | _DELETE
        | _READ_CONTROL
        | _WRITE_DAC
        | _SYNCHRONIZE
    )
    _CHMOD_ACCESS = (
        _FILE_READ_ATTRIBUTES
        | _FILE_WRITE_ATTRIBUTES
        | _READ_CONTROL
        | _WRITE_DAC
        | _SYNCHRONIZE
    )
    _DELETE_ACCESS = (
        _DELETE | _FILE_READ_ATTRIBUTES | _FILE_WRITE_ATTRIBUTES | _SYNCHRONIZE
    )

    _FILE_OPEN = 1
    _FILE_CREATE = 2
    _OPEN_EXISTING = 3
    _FILE_DIRECTORY_FILE = 0x00000001
    _FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
    _FILE_NON_DIRECTORY_FILE = 0x00000040
    _FILE_OPEN_FOR_BACKUP_INTENT = 0x00004000
    _FILE_OPEN_REPARSE_POINT = 0x00200000
    _OBJ_CASE_INSENSITIVE = 0x00000040
    _FILE_ATTRIBUTE_READONLY = 0x1
    _FILE_ATTRIBUTE_DIRECTORY = 0x10
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _INVALID = ctypes.c_void_p(-1).value
    _STATUS_NO_MORE_FILES = 0x80000006
    _STATUS_NO_SUCH_FILE = 0xC000000F
    _NOT_FOUND = {2, 3}
    _EXISTS = {80, 183}
    _FILE_BASIC_INFO_CLASS = 0
    # NtSetInformationFile class. The Win32 FileRenameInfoEx call rewrites a
    # relative name into a full path and then rejects the directory handle.
    _FILE_RENAME_INFORMATION_EX = 65
    _FILE_DISPOSITION_INFO_EX = 21
    _FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
    _FILE_NAMES_INFORMATION = 12
    _DISPOSITION_DELETE = 0x1
    _DISPOSITION_POSIX = 0x2
    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x4
    _PROTECTED_DACL = 0x80000000
    _TOKEN_QUERY = 0x8
    _TOKEN_USER = 1
    _SDDL_REVISION = 1

    _user_sid: str | None = None

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("MaximumLength", wintypes.USHORT),
            ("Buffer", ctypes.c_void_p),
        ]

    class _ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.ULONG),
            ("RootDirectory", wintypes.HANDLE),
            ("ObjectName", ctypes.POINTER(_UnicodeString)),
            ("Attributes", wintypes.ULONG),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        ]

    class _IoStatusBlock(ctypes.Structure):
        _fields_ = [
            ("Status", ctypes.c_size_t),
            ("Information", ctypes.c_size_t),
        ]

    class _FileBasicInfo(ctypes.Structure):
        _fields_ = [
            ("CreationTime", ctypes.c_longlong),
            ("LastAccessTime", ctypes.c_longlong),
            ("LastWriteTime", ctypes.c_longlong),
            ("ChangeTime", ctypes.c_longlong),
            ("FileAttributes", wintypes.DWORD),
        ]

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [
            ("FileAttributes", wintypes.DWORD),
            ("ReparseTag", wintypes.DWORD),
        ]

    def _setup() -> None:
        _kernel.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        _kernel.CreateFileW.restype = ctypes.c_void_p
        _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        _kernel.CloseHandle.restype = wintypes.BOOL
        _kernel.SetHandleInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        _kernel.SetHandleInformation.restype = wintypes.BOOL
        _kernel.GetFileInformationByHandleEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        _kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
        _kernel.SetFileInformationByHandle.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        _kernel.SetFileInformationByHandle.restype = wintypes.BOOL
        _kernel.GetCurrentProcess.argtypes = []
        _kernel.GetCurrentProcess.restype = wintypes.HANDLE
        _kernel.GetFinalPathNameByHandleW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        _kernel.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        _kernel.LocalFree.argtypes = [ctypes.c_void_p]
        _kernel.LocalFree.restype = ctypes.c_void_p
        _ntdll.NtCreateFile.argtypes = [
            ctypes.POINTER(wintypes.HANDLE),
            wintypes.DWORD,
            ctypes.POINTER(_ObjectAttributes),
            ctypes.POINTER(_IoStatusBlock),
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        _ntdll.NtCreateFile.restype = ctypes.c_ulong
        _ntdll.NtQueryDirectoryFile.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(_IoStatusBlock),
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_int,
            wintypes.BOOLEAN,
            ctypes.c_void_p,
            wintypes.BOOLEAN,
        ]
        _ntdll.NtQueryDirectoryFile.restype = ctypes.c_ulong
        _ntdll.NtSetInformationFile.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_IoStatusBlock),
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_int,
        ]
        _ntdll.NtSetInformationFile.restype = ctypes.c_ulong
        _ntdll.RtlNtStatusToDosError.argtypes = [ctypes.c_ulong]
        _ntdll.RtlNtStatusToDosError.restype = wintypes.ULONG
        _adv.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        _adv.OpenProcessToken.restype = wintypes.BOOL
        _adv.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        _adv.GetTokenInformation.restype = wintypes.BOOL
        _adv.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        _adv.ConvertSidToStringSidW.restype = wintypes.BOOL
        _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = (
            wintypes.BOOL
        )
        _adv.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        _adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        _adv.SetSecurityInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        _adv.SetSecurityInfo.restype = wintypes.DWORD
        _crt._getmaxstdio.argtypes = []
        _crt._getmaxstdio.restype = ctypes.c_int
        _crt._setmaxstdio.argtypes = [ctypes.c_int]
        _crt._setmaxstdio.restype = ctypes.c_int

    _setup()

    def raise_open_limit(wanted: int) -> None:
        """Raise the C runtime's open-file cap. The default is 512."""
        if _crt._getmaxstdio() < wanted:
            _crt._setmaxstdio(wanted)

    def _winerror(code: int, filename: str | None) -> OSError:
        message = ctypes.FormatError(code).strip()
        if code in _NOT_FOUND:
            return FileNotFoundError(code, message, filename)
        if code in _EXISTS:
            return FileExistsError(code, message, filename)
        return OSError(None, message, filename, code)

    def _raise_last(filename: str | None = None) -> NoReturn:
        raise _winerror(ctypes.get_last_error(), filename)

    def _raise_status(status: int, filename: str | None) -> NoReturn:
        code = status & 0xFFFFFFFF
        if code == 0:
            raise OSError(None, "unexpected success status", filename)
        mapped = int(_ntdll.RtlNtStatusToDosError(code))
        if mapped in (0, 317):
            raise OSError(None, f"NTSTATUS 0x{code:08X}", filename)
        raise _winerror(mapped, filename)

    def _close(handle: int) -> None:
        _kernel.CloseHandle(handle)

    def _to_fd(handle: int, *, writable: bool) -> int:
        """Hand a Win32 handle to the C runtime. The handle must not be closed."""
        if not _kernel.SetHandleInformation(handle, 1, 0):
            error = ctypes.get_last_error()
            _close(handle)
            raise _winerror(error, None)
        flags = os.O_BINARY | os.O_NOINHERIT
        flags |= os.O_RDWR if writable else os.O_RDONLY
        try:
            return msvcrt.open_osfhandle(handle, flags)
        except OSError:
            _close(handle)
            raise

    def _handle(fd: int) -> int:
        return msvcrt.get_osfhandle(fd)

    def _is_reparse(handle: int) -> bool:
        info = _FileAttributeTagInfo()
        if not _kernel.GetFileInformationByHandleEx(
            handle,
            _FILE_ATTRIBUTE_TAG_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        ):
            _raise_last()
        return bool(info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT)

    def _reject_reparse(handle: int, name: str) -> None:
        try:
            reparse = _is_reparse(handle)
        except BaseException:
            _close(handle)
            raise
        if reparse:
            _close(handle)
            raise OSError(errno.ELOOP, "Too many levels of symbolic links", name)

    def _create_file_w(path: str, access: int, flags: int) -> int:
        handle = _kernel.CreateFileW(
            path, access, _SHARE_ALL, None, _OPEN_EXISTING, flags, None
        )
        if handle is None or handle in (0, _INVALID):
            _raise_last(path)
        return cast(int, handle)

    def _nt_open(
        name: str,
        root: int,
        access: int,
        disposition: int,
        options: int,
        attributes: int,
    ) -> int:
        buffer = ctypes.create_unicode_buffer(name)
        unicode_name = _UnicodeString(
            len(name) * 2, (len(name) + 1) * 2, ctypes.addressof(buffer)
        )
        attributes_block = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            root,
            ctypes.pointer(unicode_name),
            _OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        io_status = _IoStatusBlock()
        opened = wintypes.HANDLE()
        status = int(
            _ntdll.NtCreateFile(
                ctypes.byref(opened),
                access,
                ctypes.byref(attributes_block),
                ctypes.byref(io_status),
                None,
                attributes,
                _SHARE_ALL,
                disposition,
                options,
                None,
                0,
            )
        )
        if status != 0:
            _raise_status(status, name)
        value = opened.value
        if value is None or value in (0, _INVALID):
            raise OSError(None, "NtCreateFile returned no handle", name)
        return value

    def _relative_options(*, directory: bool, nofollow: bool) -> int:
        options = _FILE_SYNCHRONOUS_IO_NONALERT | _FILE_OPEN_FOR_BACKUP_INTENT
        if directory:
            options |= _FILE_DIRECTORY_FILE
        if nofollow:
            options |= _FILE_OPEN_REPARSE_POINT
        return options

    def _open_existing(
        name: str, dir_fd: int | None, access: int, *, directory: bool, nofollow: bool
    ) -> int:
        options = _relative_options(directory=directory, nofollow=nofollow)
        if dir_fd is None:
            flags = _FILE_FLAG_BACKUP_SEMANTICS
            if nofollow:
                flags |= _FILE_FLAG_OPEN_REPARSE_POINT
            if directory:
                flags |= _FILE_FLAG_BACKUP_SEMANTICS
            return _create_file_w(name, access, flags | _FILE_ATTRIBUTE_NORMAL)
        return _nt_open(name, _handle(dir_fd), access, _FILE_OPEN, options, 0)

    def open_entry(name: str, dir_fd: int | None) -> int:
        """Open a file or directory without following a symlink or junction."""
        handle = _open_existing(
            name, dir_fd, _READ_ACCESS, directory=False, nofollow=True
        )
        _reject_reparse(handle, name)
        return _to_fd(handle, writable=False)

    def open_directory(name: str, dir_fd: int) -> int:
        """Open a directory without following a symlink or junction."""
        handle = _open_existing(
            name, dir_fd, _OWNED_DIR_ACCESS, directory=True, nofollow=True
        )
        _reject_reparse(handle, name)
        return _to_fd(handle, writable=False)

    def open_parent(path: str) -> int:
        """Open a directory, following the path the caller named."""
        handle = _create_file_w(
            path, _PARENT_ACCESS, _FILE_FLAG_BACKUP_SEMANTICS | _FILE_ATTRIBUTE_NORMAL
        )
        return _to_fd(handle, writable=False)

    def open_for_chmod(name: str, dir_fd: int) -> int:
        """Open a file this process created so its attributes can be changed."""
        handle = _open_existing(
            name, dir_fd, _CHMOD_ACCESS, directory=False, nofollow=True
        )
        _reject_reparse(handle, name)
        return _to_fd(handle, writable=False)

    def create_file(name: str, dir_fd: int) -> int:
        """Create a new file. An existing name, including a symlink, fails."""
        handle = _nt_open(
            name,
            _handle(dir_fd),
            _WRITE_ACCESS,
            _FILE_CREATE,
            _relative_options(directory=False, nofollow=True)
            | _FILE_NON_DIRECTORY_FILE,
            _FILE_ATTRIBUTE_NORMAL,
        )
        return _to_fd(handle, writable=True)

    def mkdir(name: str, dir_fd: int) -> None:
        handle = _nt_open(
            name,
            _handle(dir_fd),
            _OWNED_DIR_ACCESS,
            _FILE_CREATE,
            _relative_options(directory=True, nofollow=True),
            _FILE_ATTRIBUTE_DIRECTORY,
        )
        _close(handle)

    def _mark_deleted(handle: int, name: str) -> None:
        class Disposition(ctypes.Structure):
            _fields_ = [("Flags", wintypes.DWORD)]

        info = Disposition(_DISPOSITION_DELETE | _DISPOSITION_POSIX)
        if not _kernel.SetFileInformationByHandle(
            handle, _FILE_DISPOSITION_INFO_EX, ctypes.byref(info), ctypes.sizeof(info)
        ):
            _raise_last(name)

    def unlink(name: str, dir_fd: int) -> None:
        """Remove a file or symlink. A file that is still open can be unlinked."""
        handle = _open_existing(
            name, dir_fd, _DELETE_ACCESS, directory=False, nofollow=True
        )
        try:
            if not _is_reparse(handle):
                _set_readonly(handle, False)
            _mark_deleted(handle, name)
        finally:
            _close(handle)

    def rmdir(name: str, dir_fd: int) -> None:
        handle = _open_existing(
            name,
            dir_fd,
            _DELETE_ACCESS | _FILE_LIST_DIRECTORY,
            directory=True,
            nofollow=True,
        )
        try:
            _mark_deleted(handle, name)
        finally:
            _close(handle)

    def listdir(dir_fd: int) -> list[str]:
        """List names in an open directory. '.' and '..' are omitted."""
        handle = _handle(dir_fd)
        names: list[str] = []
        restart = True
        buffer = ctypes.create_string_buffer(64 * 1024)
        while True:
            io_status = _IoStatusBlock()
            status = int(
                _ntdll.NtQueryDirectoryFile(
                    handle,
                    None,
                    None,
                    None,
                    ctypes.byref(io_status),
                    buffer,
                    len(buffer),
                    _FILE_NAMES_INFORMATION,
                    False,
                    None,
                    restart,
                )
            )
            restart = False
            code = status & 0xFFFFFFFF
            if code in (_STATUS_NO_MORE_FILES, _STATUS_NO_SUCH_FILE):
                return names
            if code != 0:
                _raise_status(status, None)
            offset = 0
            raw = buffer.raw
            while True:
                next_offset = int.from_bytes(raw[offset : offset + 4], "little")
                name_length = int.from_bytes(raw[offset + 8 : offset + 12], "little")
                start = offset + 12
                name = raw[start : start + name_length].decode("utf-16-le")
                if name not in (".", ".."):
                    names.append(name)
                if next_offset == 0:
                    break
                offset += next_offset

    def stat_at(name: str, dir_fd: int, *, follow: bool) -> os.stat_result:
        """Stat a path relative to dir_fd. A reparse point is not followed."""
        handle = _open_existing(
            name,
            dir_fd,
            _READ_ACCESS,
            directory=False,
            nofollow=not follow,
        )
        try:
            reparse = not follow and _is_reparse(handle)
        except BaseException:
            _close(handle)
            raise
        if reparse:
            _close(handle)
            return os.stat_result((stat.S_IFLNK, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        fd = _to_fd(handle, writable=False)
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)

    def _dos_path(handle: int) -> str:
        """The final ``\\\\?\\`` path of an open handle."""
        length = 512
        while True:
            buf = ctypes.create_unicode_buffer(length)
            written = int(_kernel.GetFinalPathNameByHandleW(handle, buf, length, 0))
            if written == 0:
                _raise_last()
            if written < length:
                return buf.value
            length = written

    def _directory_parent(path: str) -> str | None:
        """The directory above a ``\\\\?\\`` path, or None at a drive root."""
        trimmed = path.rstrip("\\")
        if trimmed.endswith(":"):
            return None
        parent, sep, name = trimmed.rpartition("\\")
        if not sep or not name:
            return None
        if parent.endswith(":"):
            return parent + "\\"
        return parent

    def ancestors(dir_fd: int) -> set[tuple[int, int]]:
        """Device and file index of dir_fd and of every directory above it.

        Each parent is opened from the handle's final path. fstat supplies
        the ids, which are the same fields pack recorded for the source.
        """
        found: set[tuple[int, int]] = set()
        current = dir_fd
        opened: list[int] = []
        try:
            for _ in range(4096):
                info = os.fstat(current)
                identity = (info.st_dev, info.st_ino)
                if identity in found:
                    return found
                found.add(identity)
                parent_path = _directory_parent(_dos_path(_handle(current)))
                if parent_path is None:
                    return found
                try:
                    parent = _create_file_w(
                        parent_path,
                        _READ_ACCESS,
                        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_ATTRIBUTE_NORMAL,
                    )
                except OSError:
                    return found
                try:
                    current = _to_fd(parent, writable=False)
                except BaseException:
                    _close(parent)
                    raise
                opened.append(current)
            return found
        finally:
            for fd in opened:
                os.close(fd)

    def _basic_info(handle: int) -> _FileBasicInfo:
        info = _FileBasicInfo()
        if not _kernel.GetFileInformationByHandleEx(
            handle, _FILE_BASIC_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)
        ):
            _raise_last()
        return info

    def change_time(fd: int) -> int:
        """Metadata change time. st_ctime on Windows is the creation time."""
        return int(_basic_info(_handle(fd)).ChangeTime)

    def _set_readonly(handle: int, readonly: bool) -> None:
        info = _basic_info(handle)
        attributes = int(info.FileAttributes)
        if readonly:
            attributes |= _FILE_ATTRIBUTE_READONLY
        else:
            attributes &= ~_FILE_ATTRIBUTE_READONLY
        if attributes == 0:
            attributes = _FILE_ATTRIBUTE_NORMAL
        info.FileAttributes = attributes
        if not _kernel.SetFileInformationByHandle(
            handle, _FILE_BASIC_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)
        ):
            _raise_last()

    def _current_user_sid() -> str:
        global _user_sid
        if _user_sid is not None:
            return _user_sid
        token = wintypes.HANDLE()
        if not _adv.OpenProcessToken(
            _kernel.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
        ):
            _raise_last()
        try:
            size = wintypes.DWORD()
            _adv.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
            buffer = ctypes.create_string_buffer(size.value)
            if not _adv.GetTokenInformation(
                token, _TOKEN_USER, buffer, size, ctypes.byref(size)
            ):
                _raise_last()
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            text = wintypes.LPWSTR()
            if not _adv.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                _raise_last()
            try:
                if not text.value:
                    raise OSError("the process token has no user")
                _user_sid = text.value
                return _user_sid
            finally:
                _kernel.LocalFree(ctypes.cast(text, ctypes.c_void_p))
        finally:
            _kernel.CloseHandle(token)

    def _set_dacl(handle: int) -> None:
        """Grant the current user and administrators full control, and nobody else."""
        sid = _current_user_sid()
        security = ctypes.c_void_p()
        if not _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            f"D:P(A;;FA;;;{sid})(A;;FA;;;BA)",
            _SDDL_REVISION,
            ctypes.byref(security),
            None,
        ):
            _raise_last()
        try:
            present = wintypes.BOOL()
            dacl = ctypes.c_void_p()
            defaulted = wintypes.BOOL()
            if not _adv.GetSecurityDescriptorDacl(
                security,
                ctypes.byref(present),
                ctypes.byref(dacl),
                ctypes.byref(defaulted),
            ):
                _raise_last()
            error = int(
                _adv.SetSecurityInfo(
                    handle,
                    _SE_FILE_OBJECT,
                    _DACL_SECURITY_INFORMATION | _PROTECTED_DACL,
                    None,
                    None,
                    dacl,
                    None,
                )
            )
            if error:
                raise _winerror(error, None)
        finally:
            _kernel.LocalFree(security)

    def chmod_fd(fd: int, mode: int) -> None:
        """Apply the part of a Unix mode Windows can store.

        The access list is the owner and administrators. A mode with no owner
        write bit also sets the read-only attribute. Mode 0 stays readable by
        the owner: Windows has no owner-denied mode that this process could
        still delete while cleaning up a failed unpack.
        """
        handle = _handle(fd)
        _set_dacl(handle)
        _set_readonly(handle, not bool(mode & 0o200))

    def _open_rename_source(name: str, dir_fd: int) -> int:
        """Open a file or directory so it can be renamed without replacing."""
        try:
            return _open_existing(
                name, dir_fd, _DELETE_ACCESS, directory=False, nofollow=True
            )
        except OSError:
            return _open_existing(
                name, dir_fd, _DELETE_ACCESS, directory=True, nofollow=True
            )

    def rename_noreplace(dir_fd: int, src: str, dst: str) -> None:
        """Rename src to dst under dir_fd. Fails, changing nothing, if dst exists.

        The native rename keeps dst relative to dir_fd. Flags stay 0, so an
        existing destination is left untouched.
        """
        handle = _open_rename_source(src, dir_fd)
        try:
            encoded = dst.encode("utf-16-le")

            class RenameInfo(ctypes.Structure):
                _fields_ = [
                    ("Flags", wintypes.DWORD),
                    ("RootDirectory", wintypes.HANDLE),
                    ("FileNameLength", wintypes.DWORD),
                    ("FileName", wintypes.WCHAR * len(dst)),
                ]

            info = RenameInfo(0, _handle(dir_fd), len(encoded), dst)
            # The structure is padded out to pointer alignment; the call
            # wants the bytes through the name and nothing past it.
            length = RenameInfo.FileName.offset + len(encoded)
            io_status = _IoStatusBlock()
            status = int(
                _ntdll.NtSetInformationFile(
                    handle,
                    ctypes.byref(io_status),
                    ctypes.byref(info),
                    length,
                    _FILE_RENAME_INFORMATION_EX,
                )
            )
            if status != 0:
                _raise_status(status, dst)
        finally:
            _close(handle)
else:
    raise ImportError("sealwrap.windows is Windows-only")
