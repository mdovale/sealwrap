import inspect
import os
import stat
import time
import unicodedata
from collections.abc import Callable
from pathlib import Path

import pytest
from crafted import KEY

import sealwrap
from sealwrap import format, fs
from sealwrap.format import DEFAULT_CHUNK_SIZE, HEADER_SIZE
from sealwrap.kdf import KdfParams

FAST = KdfParams(memory_cost=8, time_cost=1, parallelism=1)


def make_tree(root: Path) -> Path:
    (root / "src" / "sub" / "empty").mkdir(parents=True)
    (root / "src" / "a.txt").write_bytes(b"alpha")
    (root / "src" / "sub" / "b.bin").write_bytes(bytes(DEFAULT_CHUNK_SIZE + 3))
    (root / "src" / "zero").write_bytes(b"")
    return root / "src"


def entries(directory: Path) -> set[str]:
    return set(os.listdir(directory))


def test_pack_stores_the_tree_with_directories_first(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    if os.name != "nt":
        os.chmod(source / "a.txt", 0o640)
    output = tmp_path / "out.swp"
    sealwrap.pack([source], output, key=KEY)
    members = sealwrap.list_members(output, key=KEY)
    assert [(m.path, m.is_dir, m.size) for m in members] == [
        ("src", True, 0),
        ("src/a.txt", False, 5),
        ("src/sub", True, 0),
        ("src/sub/b.bin", False, DEFAULT_CHUNK_SIZE + 3),
        ("src/sub/empty", True, 0),
        ("src/zero", False, 0),
    ]
    recorded = stat.S_IMODE((source / "a.txt").stat().st_mode)
    assert members[1].mode == recorded
    if os.name != "nt":
        assert recorded == 0o640
    output_mode = stat.S_IMODE(output.stat().st_mode)
    if os.name == "nt":
        assert output_mode & stat.S_IWRITE
    else:
        assert output_mode == 0o600


def test_several_sources_become_top_level_members(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    sealwrap.pack(
        [source / "a.txt", str(source / "sub") + "/"],
        output,
        passphrase="pw",
        cipher="chacha20-poly1305",
        kdf_params_for_tests=FAST,
    )
    paths = [m.path for m in sealwrap.list_members(output, passphrase="pw")]
    assert paths == ["a.txt", "sub", "sub/b.bin", "sub/empty"]


def test_single_file_is_an_archive_of_one_member(tmp_path: Path) -> None:
    (tmp_path / "note").write_bytes(b"hi")
    sealwrap.pack([tmp_path / "note"], tmp_path / "out.swp", key=KEY)
    assert sealwrap.list_members(tmp_path / "out.swp", key=KEY) == [
        sealwrap.Member("note", False, (tmp_path / "note").stat().st_mode & 0o7777, 2)
    ]


def assert_refused(
    tmp_path: Path, sources: list[Path | str], error: type[Exception]
) -> None:
    before = entries(tmp_path)
    with pytest.raises(error):
        sealwrap.pack(sources, tmp_path / "out.swp", key=KEY)
    assert entries(tmp_path) == before


def test_symlink_sources_are_refused(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    (tmp_path / "link").symlink_to(source, target_is_directory=True)
    (tmp_path / "filelink").symlink_to(source / "a.txt")
    assert_refused(tmp_path, [tmp_path / "link"], sealwrap.UnsafePathError)
    assert_refused(tmp_path, [str(tmp_path / "link") + "/"], sealwrap.UnsafePathError)
    assert_refused(tmp_path, [str(tmp_path / "link") + "//"], sealwrap.UnsafePathError)
    assert_refused(tmp_path, [tmp_path / "filelink"], sealwrap.UnsafePathError)


def test_nested_symlink_is_refused(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    (source / "sub" / "escape").symlink_to(source / "a.txt")
    assert_refused(tmp_path, [source], sealwrap.UnsafePathError)


def test_fifo_is_refused(tmp_path: Path) -> None:
    mkfifo = getattr(os, "mkfifo", None)
    if mkfifo is None:
        pytest.skip("this platform has no fifos")
    source = make_tree(tmp_path)
    mkfifo(tmp_path / "pipe")
    assert_refused(tmp_path, [tmp_path / "pipe"], sealwrap.UnsafePathError)
    mkfifo(source / "sub" / "pipe")
    assert_refused(tmp_path, [source], sealwrap.UnsafePathError)


@pytest.mark.parametrize("nested", [False, True])
def test_source_swapped_for_a_symlink_before_open_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nested: bool
) -> None:
    source = make_tree(tmp_path)
    secret = tmp_path / "secret"
    secret.write_bytes(b"do not read")
    secret_inode = secret.stat().st_ino
    victim = source / "a.txt" if nested else source
    real_open = fs.open_entry
    real_read = os.read
    inodes_read = []

    def swapping_open(name: str, dir_fd: int | None) -> int:
        if os.path.basename(os.fspath(name).rstrip("/\\")) == victim.name:
            if victim.is_dir() and not victim.is_symlink():
                victim.rename(tmp_path / "moved")
            elif victim.exists() and not victim.is_symlink():
                victim.unlink()
            if not victim.is_symlink():
                victim.symlink_to(secret)
        return real_open(name, dir_fd)

    def recording_read(fd: int, size: int) -> bytes:
        inodes_read.append(os.fstat(fd).st_ino)
        return real_read(fd, size)

    monkeypatch.setattr(fs, "open_entry", swapping_open)
    monkeypatch.setattr(os, "read", recording_read)
    with pytest.raises(sealwrap.UnsafePathError, match="symbolic link"):
        sealwrap.pack([source], tmp_path / "out.swp", key=KEY)
    monkeypatch.undo()
    assert not (tmp_path / "out.swp").exists()
    assert secret_inode not in inodes_read
    assert not [name for name in entries(tmp_path) if name.startswith(".sealwrap")]


def test_existing_output_is_refused_and_unchanged(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    output.write_bytes(b"keep me")
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.pack([source], output, key=KEY)
    assert output.read_bytes() == b"keep me"


@pytest.mark.parametrize("dangling", [False, True])
def test_symlink_at_the_output_is_not_followed(tmp_path: Path, dangling: bool) -> None:
    source = make_tree(tmp_path)
    target = tmp_path / "target"
    if not dangling:
        target.write_bytes(b"keep me")
    output = tmp_path / "out.swp"
    output.symlink_to(target)
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.pack([source], output, key=KEY)
    assert output.is_symlink()
    if dangling:
        assert not target.exists()
    else:
        assert target.read_bytes() == b"keep me"


def test_output_appearing_during_pack_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_tree(tmp_path)
    output = tmp_path / "out.swp"
    real_fsync = os.fsync

    def racing_fsync(fd: int) -> None:
        real_fsync(fd)
        output.write_bytes(b"winner")

    monkeypatch.setattr(os, "fsync", racing_fsync)
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.pack([source], output, key=KEY)
    assert output.read_bytes() == b"winner"
    assert not [name for name in entries(tmp_path) if name.startswith(".sealwrap")]


@pytest.mark.parametrize("relative", ["out.swp", "sub/out.swp", "sub/empty/out.swp"])
def test_output_inside_a_source_is_refused(tmp_path: Path, relative: str) -> None:
    source = make_tree(tmp_path)
    before = entries(source / "sub")
    with pytest.raises(sealwrap.SealwrapError, match="inside source directory"):
        sealwrap.pack([source], source / relative, key=KEY)
    assert not (source / relative).exists()
    assert entries(source / "sub") == before


def test_output_inside_a_source_through_a_symlinked_parent(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    (tmp_path / "alias").symlink_to(source / "sub", target_is_directory=True)
    with pytest.raises(sealwrap.SealwrapError, match="inside source directory"):
        sealwrap.pack([source], tmp_path / "alias" / "out.swp", key=KEY)


def change_during_read(
    monkeypatch: pytest.MonkeyPatch, target: Path, change: Callable[[], None]
) -> None:
    """Run change once, just after pack first reads from target."""
    real_read = os.read
    inode = target.stat().st_ino
    done: list[bool] = []

    def read(fd: int, size: int) -> bytes:
        data = real_read(fd, size)
        if not done and os.fstat(fd).st_ino == inode:
            done.append(True)
            time.sleep(0.05)
            change()
        return data

    monkeypatch.setattr(os, "read", read)


def grow(path: Path) -> None:
    with path.open("ab") as file:
        file.write(b"more")


def shrink(path: Path) -> None:
    os.truncate(path, 10)


def rewrite_same_size_and_restore_mtime(path: Path) -> None:
    info = path.stat()
    data = path.read_bytes()
    path.write_bytes(bytes(len(data)))
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (grow, "grew"),
        (shrink, "shrank"),
        (rewrite_same_size_and_restore_mtime, "changed"),
    ],
)
def test_file_changing_during_pack_fails_and_leaves_no_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[Path], None],
    message: str,
) -> None:
    source = make_tree(tmp_path)
    target = source / "sub" / "b.bin"
    target.write_bytes(bytes(range(256)) * (DEFAULT_CHUNK_SIZE // 128))
    mtime_before = target.stat().st_mtime_ns
    change_during_read(monkeypatch, target, lambda: change(target))
    with pytest.raises(sealwrap.SealwrapError, match=message):
        sealwrap.pack([source], tmp_path / "out.swp", key=KEY)
    assert not (tmp_path / "out.swp").exists()
    assert not [name for name in entries(tmp_path) if name.startswith(".sealwrap")]
    if change is rewrite_same_size_and_restore_mtime:
        assert target.stat().st_mtime_ns == mtime_before


def test_duplicate_top_level_names_are_refused_before_writing(tmp_path: Path) -> None:
    for parent in ("a", "b"):
        (tmp_path / parent).mkdir()
        (tmp_path / parent / "same").write_bytes(b"x")
    assert_refused(
        tmp_path,
        [tmp_path / "a" / "same", tmp_path / "b" / "same"],
        sealwrap.UnsafePathError,
    )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("File", "file"),
        (unicodedata.normalize("NFC", "é"), unicodedata.normalize("NFD", "é")),
    ],
)
def test_top_level_names_that_collide_are_refused(
    tmp_path: Path, first: str, second: str
) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / first).write_bytes(b"1")
    (tmp_path / "b" / second).write_bytes(b"2")
    assert_refused(
        tmp_path,
        [tmp_path / "a" / first, tmp_path / "b" / second],
        sealwrap.UnsafePathError,
    )


def test_names_that_collide_inside_a_source_are_refused(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "File").write_bytes(b"1")
    if (source / "file").exists():
        pytest.skip("this volume is case-insensitive")
    (source / "file").write_bytes(b"2")
    assert_refused(tmp_path, [source], sealwrap.UnsafePathError)


def test_source_name_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    try:
        (source / os.fsdecode(b"bad\xff")).write_bytes(b"x")
    except (OSError, UnicodeError):
        pytest.skip("this volume refuses names that are not UTF-8")
    assert_refused(tmp_path, [source], sealwrap.UnsafePathError)


@pytest.mark.parametrize("source", [".", "..", "/"])
def test_dot_and_root_sources_are_refused(tmp_path: Path, source: str) -> None:
    with pytest.raises(sealwrap.UnsafePathError):
        sealwrap.pack([source], tmp_path / "out.swp", key=KEY)


def test_pack_writes_production_kdf_params_unless_told_otherwise(
    tmp_path: Path,
) -> None:
    (tmp_path / "f").write_bytes(b"x")
    sealwrap.pack([tmp_path / "f"], tmp_path / "prod.swp", passphrase="pw")
    header = (tmp_path / "prod.swp").read_bytes()[:HEADER_SIZE]
    assert format.Header.from_bytes(header).kdf_params == KdfParams(65536, 3, 4)

    weak = KdfParams(memory_cost=1024, time_cost=1, parallelism=1)
    assert "kdf_params" not in inspect.signature(sealwrap.pack).parameters
    with pytest.raises(TypeError):
        sealwrap.pack(  # type: ignore[call-arg]
            [tmp_path / "f"], tmp_path / "weak.swp", passphrase="pw", kdf_params=weak
        )
    sealwrap.pack(
        [tmp_path / "f"],
        tmp_path / "weak.swp",
        passphrase="pw",
        kdf_params_for_tests=weak,
    )
    header = (tmp_path / "weak.swp").read_bytes()[:HEADER_SIZE]
    assert format.Header.from_bytes(header).kdf_params == weak


def test_bad_arguments_are_refused_before_any_output(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    output = tmp_path / "out.swp"
    with pytest.raises(TypeError):
        sealwrap.pack(str(tmp_path / "f"), output, key=KEY)
    with pytest.raises(ValueError):
        sealwrap.pack([], output, key=KEY)
    with pytest.raises(ValueError):
        sealwrap.pack([tmp_path / "f"], output, key=KEY, cipher="rot13")
    with pytest.raises(ValueError):
        sealwrap.pack([tmp_path / "f"], output, passphrase="")
    with pytest.raises(TypeError):
        sealwrap.pack([tmp_path / "f"], output, key=KEY, kdf_params_for_tests=FAST)
    assert not output.exists()
