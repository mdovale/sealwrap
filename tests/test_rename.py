import ctypes
import errno
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from crafted import END, KEY, directory, record, seal

import sealwrap
from sealwrap import fs, rename
from sealwrap.format import DEFAULT_CHUNK_SIZE

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the fallback is for Unix filesystems"
)

BIG = 2 * DEFAULT_CHUNK_SIZE + 77
UNSUPPORTED = [errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP]


def snapshot(root: Path) -> dict[str, bytes | None]:
    """Map each path below root to its bytes, or None for a directory."""
    tree: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        tree[relative] = None if path.is_dir() else path.read_bytes()
    return tree


def modes(root: Path) -> dict[str, int]:
    """Map root and each path below it to its permission bits."""
    found = {".": stat.S_IMODE(root.lstat().st_mode)}
    for path in root.rglob("*"):
        found[path.relative_to(root).as_posix()] = stat.S_IMODE(path.lstat().st_mode)
    return found


def leftovers(directory: Path) -> list[str]:
    return [name for name in os.listdir(directory) if name.startswith(".sealwrap")]


def make_tree(root: Path) -> Path:
    source = root / "src"
    (source / "sub" / "empty").mkdir(parents=True)
    (source / "a.txt").write_bytes(b"alpha")
    (source / "sub" / "big.bin").write_bytes(os.urandom(BIG))
    return source


def several_members(tmp_path: Path) -> Path:
    plaintext = (
        directory("d")
        + record("d/a", os.urandom(BIG), mode=0o640)
        + directory("d/e")
        + record("d/e/f", b"f", mode=0o400)
        + record("top", b"t", mode=0o644)
        + record("exec", b"x", mode=0o755)
        + END
    )
    return seal(plaintext, tmp_path / "c.swp")


def refuse_flag(
    monkeypatch: pytest.MonkeyPatch,
    code: int = errno.EINVAL,
    before: Callable[[], None] = lambda: None,
) -> None:
    """Make the exclusive rename fail with code, after running before."""

    def failing(*args: object) -> int:
        before()
        ctypes.set_errno(code)
        return -1

    monkeypatch.setattr(rename, "_rename", failing)


def refuse_hard_links(monkeypatch: pytest.MonkeyPatch, code: int) -> list[str]:
    """Make os.link fail with code. Returns the names it was asked to link."""
    calls = []

    def failing(src: str, dst: str, **kwargs: object) -> None:
        calls.append(dst)
        raise OSError(code, os.strerror(code), dst)

    monkeypatch.setattr(os, "link", failing)
    return calls


def rename_in(directory: Path, src: str, dst: str) -> None:
    dir_fd = fs.open_parent(str(directory))
    try:
        rename.rename_noreplace(dir_fd, src, dst)
    finally:
        os.close(dir_fd)


def fail_on_call(
    monkeypatch: pytest.MonkeyPatch, name: str, number: int, error: BaseException
) -> list[int]:
    """Make rename.<name> raise error on its call number, and only then."""
    real = getattr(rename, name)
    calls: list[int] = []

    def failing(*args: object) -> None:
        calls.append(len(calls) + 1)
        if len(calls) == number:
            raise error
        real(*args)

    monkeypatch.setattr(rename, name, failing)
    return calls


@pytest.mark.parametrize("code", UNSUPPORTED)
def test_pack_falls_back_when_the_flag_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    refuse_flag(monkeypatch, code)
    sealwrap.pack([source], output, key=KEY)
    monkeypatch.undo()
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert output.stat().st_nlink == 1
    assert leftovers(tmp_path) == []
    sealwrap.unpack(output, tmp_path / "dest", key=KEY)
    assert snapshot(tmp_path / "dest" / "src") == snapshot(source)


@pytest.mark.parametrize("code", [errno.EPERM, errno.EINVAL, errno.EOPNOTSUPP])
def test_pack_copies_when_the_filesystem_has_no_hard_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    refuse_flag(monkeypatch)
    linked = refuse_hard_links(monkeypatch, code)
    old_umask = os.umask(0o477)
    try:
        sealwrap.pack([source], output, key=KEY)
    finally:
        os.umask(old_umask)
    monkeypatch.undo()
    assert linked == ["out.swp"]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert leftovers(tmp_path) == []
    sealwrap.unpack(output, tmp_path / "dest", key=KEY)
    assert snapshot(tmp_path / "dest" / "src") == snapshot(source)


def test_other_link_errors_are_not_retried_as_a_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    refuse_flag(monkeypatch)
    refuse_hard_links(monkeypatch, errno.EACCES)
    with pytest.raises(PermissionError):
        sealwrap.pack([source], output, key=KEY)
    assert not output.exists()
    assert leftovers(tmp_path) == []


def test_other_rename_errors_do_not_fall_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    refuse_flag(monkeypatch, errno.EXDEV)
    linked = refuse_hard_links(monkeypatch, errno.EPERM)
    with pytest.raises(OSError) as raised:
        sealwrap.pack([source], output, key=KEY)
    assert raised.value.errno == errno.EXDEV
    assert linked == []
    assert not output.exists()
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize("hard_links", [True, False])
@pytest.mark.parametrize("kind", ["file", "symlink", "dangling symlink"])
def test_pack_fallback_refuses_an_output_that_appeared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hard_links: bool, kind: str
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    target = tmp_path / "target"
    if kind == "symlink":
        target.write_bytes(b"keep me")

    def appear() -> None:
        if kind == "file":
            output.write_bytes(b"winner")
        else:
            output.symlink_to(target)

    refuse_flag(monkeypatch, before=appear)
    if not hard_links:
        refuse_hard_links(monkeypatch, errno.EPERM)
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.pack([source], output, key=KEY)
    if kind == "file":
        assert output.read_bytes() == b"winner"
    else:
        assert output.is_symlink()
        assert os.readlink(output) == str(target)
    if kind == "symlink":
        assert target.read_bytes() == b"keep me"
    if kind == "dangling symlink":
        assert not target.exists()
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize("error", [OSError(errno.ENOSPC, "full"), KeyboardInterrupt()])
def test_copy_failure_removes_the_output_and_the_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    refuse_flag(monkeypatch)
    refuse_hard_links(monkeypatch, errno.EPERM)
    calls = fail_on_call(monkeypatch, "_write_all", 2, error)
    with pytest.raises(type(error)):
        sealwrap.pack([source], output, key=KEY)
    assert len(calls) == 2
    assert not output.exists()
    assert leftovers(tmp_path) == []


def test_copy_failure_leaves_the_source_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = os.urandom(BIG)
    (tmp_path / "src").write_bytes(data)
    refuse_flag(monkeypatch)
    refuse_hard_links(monkeypatch, errno.EPERM)
    fail_on_call(monkeypatch, "_write_all", 2, OSError(errno.EIO, "io"))
    with pytest.raises(OSError, match="io"):
        rename_in(tmp_path, "src", "dst")
    assert sorted(os.listdir(tmp_path)) == ["src"]
    assert (tmp_path / "src").read_bytes() == data


def test_fallback_with_a_bad_directory_descriptor_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "src").write_bytes(b"x")
    refuse_flag(monkeypatch)
    dir_fd = fs.open_parent(str(tmp_path))
    os.close(dir_fd)
    with pytest.raises(OSError) as raised:
        rename.rename_noreplace(dir_fd, "src", "dst")
    assert raised.value.errno == errno.EBADF
    assert sorted(os.listdir(tmp_path)) == ["src"]


@pytest.mark.parametrize("code", UNSUPPORTED)
def test_unpack_falls_back_when_the_flag_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    container = several_members(tmp_path)
    sealwrap.unpack(container, tmp_path / "expected", key=KEY)
    refuse_flag(monkeypatch, code)
    sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    monkeypatch.undo()
    dest = tmp_path / "dest"
    assert sorted(os.listdir(dest)) == ["d", "exec", "top"]
    assert snapshot(dest) == snapshot(tmp_path / "expected")
    assert modes(dest) == modes(tmp_path / "expected")
    assert modes(dest)["."] == 0o700
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize("kind", ["directory", "file", "symlink", "dangling symlink"])
def test_unpack_fallback_refuses_a_destination_that_appeared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    container = several_members(tmp_path)
    dest = tmp_path / "dest"
    target = tmp_path / "target"
    if kind == "symlink":
        target.mkdir()

    def appear() -> None:
        if kind == "directory":
            dest.mkdir()
            (dest / "theirs").write_bytes(b"keep")
        elif kind == "file":
            dest.write_bytes(b"keep")
        else:
            dest.symlink_to(target, target_is_directory=True)

    refuse_flag(monkeypatch, before=appear)
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.unpack(container, dest, key=KEY)
    if kind == "directory":
        assert snapshot(dest) == {"theirs": b"keep"}
    elif kind == "file":
        assert dest.read_bytes() == b"keep"
    else:
        assert dest.is_symlink()
        assert os.readlink(dest) == str(target)
    if kind == "symlink":
        assert os.listdir(target) == []
    if kind == "dangling symlink":
        assert not target.exists()
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize("error", [OSError(errno.EIO, "io"), KeyboardInterrupt()])
def test_move_failure_removes_the_destination_and_the_staging_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    container = several_members(tmp_path)
    refuse_flag(monkeypatch)
    calls = fail_on_call(monkeypatch, "_move", 2, error)
    with pytest.raises(type(error)):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert len(calls) == 3
    assert not (tmp_path / "dest").exists()
    assert leftovers(tmp_path) == []


def test_move_failure_puts_the_entries_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_tree(tmp_path)
    (source / "z").write_bytes(b"z")
    before = snapshot(source)
    refuse_flag(monkeypatch)
    calls = fail_on_call(monkeypatch, "_move", 2, OSError(errno.EIO, "io"))
    with pytest.raises(OSError, match="io"):
        rename_in(tmp_path, "src", "dst")
    assert len(calls) == 3
    assert sorted(os.listdir(tmp_path)) == ["src"]
    assert snapshot(source) == before


def test_directory_fallback_refuses_an_existing_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_tree(tmp_path)
    before = snapshot(source)
    (tmp_path / "dst").mkdir()
    refuse_flag(monkeypatch)
    with pytest.raises(FileExistsError):
        rename_in(tmp_path, "src", "dst")
    assert os.listdir(tmp_path / "dst") == []
    assert snapshot(source) == before
