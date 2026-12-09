import os
import stat
import sys
import unicodedata
from collections.abc import Iterator
from pathlib import Path

import pytest
from crafted import END, KEY, directory, record, seal

import sealwrap
from sealwrap import archive, fs
from sealwrap.format import DEFAULT_CHUNK_SIZE
from sealwrap.kdf import KdfParams
from sealwrap.rename import rename_noreplace

FAST = KdfParams(memory_cost=8, time_cost=1, parallelism=1)
BIG = DEFAULT_CHUNK_SIZE + 77


def snapshot(root: Path) -> dict[str, bytes | None]:
    """Map each path below root to its bytes, or None for a directory."""
    tree: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        tree[relative] = None if path.is_dir() else path.read_bytes()
    return tree


def leftovers(directory: Path) -> list[str]:
    return [name for name in os.listdir(directory) if name.startswith(".sealwrap")]


def make_tree(root: Path) -> Path:
    source = root / "src"
    (source / "nested" / "deeper").mkdir(parents=True)
    (source / "empty dir").mkdir()
    (source / "empty file").write_bytes(b"")
    (source / "small.txt").write_bytes(b"hello\n")
    (source / "nested" / "big.bin").write_bytes(os.urandom(3 * DEFAULT_CHUNK_SIZE + 5))
    (source / "nested" / "deeper" / "exact").write_bytes(os.urandom(DEFAULT_CHUNK_SIZE))
    (source / "nested" / "deeper" / "one").write_bytes(b"1")
    return source


@pytest.mark.parametrize("cipher", ["aes-256-gcm", "chacha20-poly1305"])
@pytest.mark.parametrize("use_passphrase", [False, True])
def test_round_trip(tmp_path: Path, cipher: str, use_passphrase: bool) -> None:
    source = make_tree(tmp_path)
    secret: dict[str, str | bytes] = (
        {"passphrase": "correct horse"} if use_passphrase else {"key": KEY}
    )
    container = tmp_path / "out.swp"
    if use_passphrase:
        sealwrap.pack(
            [source],
            container,
            passphrase="correct horse",
            cipher=cipher,
            kdf_params_for_tests=FAST,
        )
        sealwrap.unpack(container, tmp_path / "dest", passphrase="correct horse")
    else:
        sealwrap.pack([source], container, key=KEY, cipher=cipher)
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert secret
    assert snapshot(tmp_path / "dest" / "src") == snapshot(source)
    assert leftovers(tmp_path) == []


def test_several_sources_round_trip(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    container = tmp_path / "out.swp"
    sealwrap.pack([source / "small.txt", source / "nested"], container, key=KEY)
    sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert sorted(os.listdir(tmp_path / "dest")) == ["nested", "small.txt"]
    assert snapshot(tmp_path / "dest" / "nested") == snapshot(source / "nested")


def test_recorded_modes_are_masked(tmp_path: Path) -> None:
    plaintext = (
        directory("open", mode=0o777)
        + record("open/world", b"w", mode=0o777)
        + record("open/setuid", b"s", mode=0o4755)
        + record("open/readonly", b"r", mode=0o444)
        + record("open/none", b"n", mode=0o000)
        + END
    )
    container = seal(plaintext, tmp_path / "c.swp")
    sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    dest = tmp_path / "dest"

    def assert_mode(path: Path, expected: int, *, directory: bool = False) -> None:
        info = path.lstat()
        actual = stat.S_IMODE(info.st_mode)
        if os.name == "nt":
            # Windows reports the read-only attribute, not Unix permission bits.
            if directory:
                assert stat.S_ISDIR(info.st_mode)
            else:
                assert stat.S_ISREG(info.st_mode)
                assert bool(actual & stat.S_IWRITE) is bool(expected & 0o200)
            return
        assert actual == expected

    assert_mode(dest, 0o700, directory=True)
    assert_mode(dest / "open", 0o700, directory=True)
    assert_mode(dest / "open" / "world", 0o600)
    assert_mode(dest / "open" / "setuid", 0o600)
    assert_mode(dest / "open" / "readonly", 0o400)
    assert_mode(dest / "open" / "none", 0o000)


def bad_final_tag(tmp_path: Path) -> Path:
    """A container whose members are created before its final tag fails."""
    plaintext = (
        record("first", bytes(BIG), mode=0o400)
        + record("second", b"x", mode=0o000)
        + END
    )
    container = seal(plaintext, tmp_path / "c.swp")
    data = bytearray(container.read_bytes())
    data[-1] ^= 1
    container.write_bytes(bytes(data))
    return container


def test_bad_final_tag_applies_no_mode_and_leaves_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = bad_final_tag(tmp_path)
    created = []
    real_make_file = archive._make_file
    applied: list[int] = []
    real_chmod = fs.chmod_fd

    def make_file(name: str, parent_fd: int, pieces: object) -> None:
        created.append(name)
        real_make_file(name, parent_fd, pieces)  # type: ignore[arg-type]

    def chmod_fd(fd: int, mode: int) -> None:
        applied.append(mode)
        real_chmod(fd, mode)

    monkeypatch.setattr(archive, "_make_file", make_file)
    monkeypatch.setattr(fs, "chmod_fd", chmod_fd)
    with pytest.raises(sealwrap.AuthenticationError):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert created == ["first"]
    assert set(applied) == {0o700}
    assert not (tmp_path / "dest").exists()
    assert leftovers(tmp_path) == []


def test_archive_error_after_some_members_leaves_nothing(tmp_path: Path) -> None:
    plaintext = (
        directory("d")
        + record("d/a", bytes(BIG))
        + record("d/b", b"b", mode=0o000)
        + record("d/a", b"again")
        + END
    )
    container = seal(plaintext, tmp_path / "c.swp")
    with pytest.raises(sealwrap.UnsafePathError):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert not (tmp_path / "dest").exists()
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (record("File", b"1"), record("file", b"2")),
        (
            record(unicodedata.normalize("NFC", "é"), b"1"),
            record(unicodedata.normalize("NFD", "é"), b"2"),
        ),
        (directory("Foo"), record("foo/bar", b"2")),
    ],
)
def test_colliding_member_is_refused_before_it_is_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: bytes, second: bytes
) -> None:
    container = seal(first + second + END, tmp_path / "c.swp")
    created: list[str] = []
    real_make_file = archive._make_file

    def make_file(name: str, parent_fd: int, pieces: object) -> None:
        created.append(name)
        real_make_file(name, parent_fd, pieces)  # type: ignore[arg-type]

    monkeypatch.setattr(archive, "_make_file", make_file)
    with pytest.raises(sealwrap.UnsafePathError):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert len(created) <= 1
    assert not (tmp_path / "dest").exists()
    assert leftovers(tmp_path) == []


def test_install_race_keeps_the_other_destination_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plaintext = (
        record("readonly", b"r", mode=0o400) + record("none", b"n", mode=0o000) + END
    )
    container = seal(plaintext, tmp_path / "c.swp")
    dest = tmp_path / "dest"

    def racing_rename(dir_fd: int, src: str, dst: str) -> None:
        dest.mkdir()
        (dest / "theirs").write_bytes(b"keep")
        rename_noreplace(dir_fd, src, dst)

    monkeypatch.setattr("sealwrap.archive.rename_noreplace", racing_rename)
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.unpack(container, dest, key=KEY)
    assert snapshot(dest) == {"theirs": b"keep"}
    assert leftovers(tmp_path) == []


def test_interrupt_removes_the_staging_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = seal(
        record("a", b"1") + record("b", b"2") + record("c", b"3") + END,
        tmp_path / "c.swp",
    )
    real_make_file = archive._make_file
    calls = []

    def interrupted(name: str, parent_fd: int, pieces: object) -> None:
        calls.append(name)
        if len(calls) == 2:
            raise KeyboardInterrupt
        real_make_file(name, parent_fd, pieces)  # type: ignore[arg-type]

    monkeypatch.setattr(archive, "_make_file", interrupted)
    with pytest.raises(KeyboardInterrupt):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert not (tmp_path / "dest").exists()
    assert leftovers(tmp_path) == []


@pytest.fixture
def descriptors_for_deep_trees() -> Iterator[None]:
    """Raise the soft descriptor limit: each nesting level holds one open."""
    if sys.platform == "win32":
        fs.raise_open_limit(4096)
        yield
        return
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 4096 if hard == resource.RLIM_INFINITY else min(hard, 4096)
    if wanted < 1200:
        pytest.skip("the descriptor limit is too low for a deep tree")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, wanted), hard))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@pytest.mark.usefixtures("descriptors_for_deep_trees")
def test_tree_deeper_than_the_recursion_limit_is_cleaned_up(tmp_path: Path) -> None:
    depth = 1100
    plaintext = b"".join(directory("/".join(["d"] * i)) for i in range(1, depth + 1))
    plaintext += record("/".join(["d"] * depth + ["f"]), b"x") + END + b"trailing"
    container = seal(plaintext, tmp_path / "c.swp")
    with pytest.raises(sealwrap.FormatError, match="after the end marker"):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert leftovers(tmp_path) == []


def test_existing_destination_is_refused_and_unchanged(tmp_path: Path) -> None:
    container = seal(record("a", b"1") + END, tmp_path / "c.swp")
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "mine").write_bytes(b"keep")
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.unpack(container, dest, key=KEY)
    assert snapshot(dest) == {"mine": b"keep"}
    (tmp_path / "file").write_bytes(b"keep")
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.unpack(container, tmp_path / "file", key=KEY)
    assert (tmp_path / "file").read_bytes() == b"keep"


def test_symlink_at_the_destination_is_not_followed(tmp_path: Path) -> None:
    container = seal(record("a", b"1") + END, tmp_path / "c.swp")
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "dest").symlink_to(target, target_is_directory=True)
    (tmp_path / "dangling").symlink_to(tmp_path / "nowhere")
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    with pytest.raises(sealwrap.SealwrapError, match="already exists"):
        sealwrap.unpack(container, tmp_path / "dangling", key=KEY)
    assert os.listdir(target) == []
    assert not (tmp_path / "nowhere").exists()


def test_staging_name_is_not_derived_from_the_destination(tmp_path: Path) -> None:
    container = seal(record("a", b"1") + END, tmp_path / "c.swp")
    decoys = [".sealwrap-partial-dest", ".sealwrap-partial-dest.tmp"]
    for decoy in decoys:
        (tmp_path / decoy).mkdir()
        (tmp_path / decoy / "marker").write_bytes(b"untouched")
    sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert snapshot(tmp_path / "dest") == {"a": b"1"}
    for decoy in decoys:
        assert snapshot(tmp_path / decoy) == {"marker": b"untouched"}


def test_existing_staging_name_is_never_reused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = seal(record("a", b"1") + END, tmp_path / "c.swp")
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / ".sealwrap-partial-fixed").symlink_to(target, target_is_directory=True)
    monkeypatch.setattr("secrets.token_hex", lambda size: "fixed")
    with pytest.raises(FileExistsError):
        sealwrap.unpack(container, tmp_path / "dest", key=KEY)
    assert os.listdir(target) == []
    assert (tmp_path / ".sealwrap-partial-fixed").is_symlink()
    assert not (tmp_path / "dest").exists()


def test_wrong_key_creates_nothing(tmp_path: Path) -> None:
    container = seal(record("a", b"1") + END, tmp_path / "c.swp")
    with pytest.raises(sealwrap.AuthenticationError):
        sealwrap.unpack(container, tmp_path / "dest", key=bytes(32))
    assert not (tmp_path / "dest").exists()
    assert leftovers(tmp_path) == []
