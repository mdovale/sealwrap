import tracemalloc
import unicodedata
from pathlib import Path

import pytest
from crafted import END, KEY, directory, record, seal

import sealwrap
from sealwrap import archive
from sealwrap.format import DEFAULT_CHUNK_SIZE


def list_crafted(tmp_path: Path, plaintext: bytes) -> list[sealwrap.Member]:
    return sealwrap.list_members(seal(plaintext, tmp_path / "crafted.swp"), key=KEY)


def test_lists_members_in_order(tmp_path: Path) -> None:
    big = bytes(DEFAULT_CHUNK_SIZE + 9)
    plaintext = (
        directory("docs", 0o750)
        + record("docs/a.txt", b"hello", mode=0o4755)
        + record("docs/big.bin", big)
        + record("empty")
        + END
    )
    assert list_crafted(tmp_path, plaintext) == [
        sealwrap.Member("docs", True, 0o750, 0),
        sealwrap.Member("docs/a.txt", False, 0o4755, 5),
        sealwrap.Member("docs/big.bin", False, 0o644, DEFAULT_CHUNK_SIZE + 9),
        sealwrap.Member("empty", False, 0o644, 0),
    ]


def test_empty_archive_lists_nothing(tmp_path: Path) -> None:
    assert list_crafted(tmp_path, END) == []


@pytest.mark.parametrize(
    "path",
    [
        b"",
        b"../escape",
        b"..",
        b".",
        b"./a",
        b"/etc/passwd",
        b"a\x00b",
        b"\xff\xfe",
        b"caf\xc3",
    ],
)
def test_unsafe_top_level_paths_are_refused(tmp_path: Path, path: bytes) -> None:
    with pytest.raises(sealwrap.UnsafePathError):
        list_crafted(tmp_path, record(path, b"x") + END)


@pytest.mark.parametrize(
    "path", [b"a/../b", b"a/./b", b"a//b", b"a/", b"a/b/..", b"a/\x00"]
)
def test_unsafe_nested_paths_are_refused(tmp_path: Path, path: bytes) -> None:
    with pytest.raises(sealwrap.UnsafePathError):
        list_crafted(tmp_path, directory("a") + record(path, b"x") + END)


def test_long_paths_are_format_errors(tmp_path: Path) -> None:
    with pytest.raises(sealwrap.FormatError):
        list_crafted(tmp_path, record(b"n" * 256) + END)
    parts = [b"d" * 200] * 21
    plaintext = b"".join(directory(b"/".join(parts[:i])) for i in range(1, 21))
    plaintext += record(b"/".join(parts)) + END
    assert len(b"/".join(parts)) > 4096
    with pytest.raises(sealwrap.FormatError):
        list_crafted(tmp_path, plaintext)


def test_declared_path_length_is_checked_before_the_path_is_read(
    tmp_path: Path,
) -> None:
    header = bytes([1]) + (0o644).to_bytes(2, "big") + (4097).to_bytes(2, "big")
    plaintext = header + bytes(8) + b"a" * 4097 + END
    with pytest.raises(sealwrap.FormatError, match="longer than 4096"):
        list_crafted(tmp_path, plaintext)


@pytest.mark.parametrize(
    ("plaintext", "message"),
    [
        (record("a") + record("a") + END, "same name"),
        (record("File") + record("file") + END, "same name"),
        (directory("Docs") + directory("DOCS") + END, "same name"),
        (record("straße") + record("STRASSE") + END, "same name"),
        (
            record(unicodedata.normalize("NFC", "é"))
            + record(unicodedata.normalize("NFD", "é"))
            + END,
            "same name",
        ),
        (directory("Foo") + record("foo/bar") + END, "spelled differently"),
        (record("a/b") + END, "not declared"),
        (directory("a") + record("a/b/c") + END, "not declared"),
        (record("a") + record("a/b") + END, "not declared"),
    ],
)
def test_duplicates_collisions_and_orphans_are_refused(
    tmp_path: Path, plaintext: bytes, message: str
) -> None:
    with pytest.raises(sealwrap.UnsafePathError, match=message):
        list_crafted(tmp_path, plaintext)


@pytest.mark.parametrize(
    ("plaintext", "message"),
    [
        (record("a") + END + b"x", "after the end marker"),
        (record("a") + END + END, "after the end marker"),
        (record("a"), "ends in the middle"),
        (record("a", b"abc", size=4) + END, "ends in the middle"),
        (record("a", kind=3) + END, "unknown member kind"),
        (record("a", mode=0o10000) + END, "beyond 0o7777"),
        (record("d", b"x", kind=2) + END, "directory member has a payload"),
    ],
)
def test_malformed_archives_are_format_errors(
    tmp_path: Path, plaintext: bytes, message: str
) -> None:
    with pytest.raises(sealwrap.FormatError, match=message):
        list_crafted(tmp_path, plaintext)


def test_payload_past_the_plaintext_cap_is_refused_before_reading(
    tmp_path: Path,
) -> None:
    with pytest.raises(sealwrap.FormatError, match="larger than one container"):
        list_crafted(tmp_path, record("a", size=2**48 - 13) + END)


def test_declared_payload_length_does_not_size_a_buffer(tmp_path: Path) -> None:
    container = seal(record("a", b"tiny", size=2**40) + END, tmp_path / "c.swp")
    tracemalloc.start()
    try:
        with pytest.raises(sealwrap.FormatError, match="ends in the middle"):
            sealwrap.list_members(container, key=KEY)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 * DEFAULT_CHUNK_SIZE


def test_member_past_the_cap_is_refused(tmp_path: Path) -> None:
    plaintext = b"".join(directory(str(i)) for i in range(archive.MAX_MEMBERS + 1))
    with pytest.raises(sealwrap.FormatError, match="more than 1048576 members"):
        list_crafted(tmp_path, plaintext + END)


def test_archive_errors_are_not_authentication_errors(tmp_path: Path) -> None:
    with pytest.raises(sealwrap.SealwrapError) as caught:
        list_crafted(tmp_path, record("a") + END + b"trailing")
    assert not isinstance(caught.value, sealwrap.AuthenticationError)


def test_wrong_key_lists_nothing(tmp_path: Path) -> None:
    container = seal(record("a", b"x") + END, tmp_path / "c.swp")
    with pytest.raises(sealwrap.AuthenticationError):
        sealwrap.list_members(container, key=bytes(32))


def test_bad_final_tag_lists_nothing(tmp_path: Path) -> None:
    container = seal(record("a", b"x") + END, tmp_path / "c.swp")
    data = bytearray(container.read_bytes())
    data[-1] ^= 1
    container.write_bytes(bytes(data))
    with pytest.raises(sealwrap.AuthenticationError):
        sealwrap.list_members(container, key=KEY)
