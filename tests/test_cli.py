"""Run the installed sealwrap command as a subprocess."""

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from crafted import END, KEY, directory, record, seal

import sealwrap
from sealwrap.format import HEADER_SIZE, Header
from sealwrap.kdf import KdfParams


def sealwrap_command() -> Path:
    """The installed console script, next to Python or on PATH."""
    found = shutil.which("sealwrap")
    if found is not None:
        return Path(found)
    names = ("sealwrap.exe", "sealwrap") if os.name == "nt" else ("sealwrap",)
    for name in names:
        candidate = Path(sys.executable).with_name(name)
        if candidate.is_file():
            return candidate
    scripts = Path(sys.executable).parent / "Scripts" / "sealwrap.exe"
    if scripts.is_file():
        return scripts
    pytest.fail("sealwrap is missing; install the project first")


@pytest.fixture(autouse=True)
def installed() -> None:
    sealwrap_command()


def run(
    *args: str | Path, stdin: int | None = subprocess.DEVNULL
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sealwrap_command(), *map(str, args)],
        stdin=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def assert_one_line_error(result: subprocess.CompletedProcess[str]) -> str:
    assert result.returncode != 0
    assert "Traceback" not in result.stderr
    assert result.stderr.startswith("sealwrap: ")
    assert result.stderr.count("\n") == 1
    return result.stderr


def run_with_terminal(args: list[str], answers: list[str]) -> tuple[int, str]:
    """Run sealwrap on a pseudo-terminal and answer its passphrase prompts."""
    if sys.platform == "win32":
        pytest.fail("prompt tests need a POSIX pseudo-terminal")
    import pty
    import select

    command = sealwrap_command()
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(command, [str(command), *args])
    output = b""
    answered = 0
    deadline = time.monotonic() + 60
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 1)
            if not ready:
                continue
            try:
                data = os.read(fd, 1024)
            except OSError:
                break
            if not data:
                break
            output += data
            while answered < min(output.count(b"assphrase: "), len(answers)):
                os.write(fd, answers[answered].encode() + b"\n")
                answered += 1
    finally:
        os.close(fd)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), output.decode(errors="replace")


def make_tree(root: Path) -> Path:
    source = root / "src"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "file.txt").write_bytes(b"contents\n")
    (source / "empty").write_bytes(b"")
    return source


def write_key(root: Path) -> Path:
    path = root / "key"
    path.write_bytes(KEY)
    return path


def test_pack_list_unpack_with_a_key_file(tmp_path: Path) -> None:
    source = make_tree(tmp_path)
    key_file = write_key(tmp_path)
    archive = tmp_path / "out.swp"
    assert run("pack", source, "-o", archive, "--key-file", key_file).returncode == 0
    listed = run("list", archive, "--key-file", key_file)
    assert listed.returncode == 0
    lines = listed.stdout.splitlines()
    assert [line.split()[-1] for line in lines] == [
        "src",
        "src/empty",
        "src/sub",
        "src/sub/file.txt",
    ]
    assert lines[0].startswith("d 0")
    assert lines[3].startswith("- 0")
    dest = tmp_path / "dest"
    assert run("unpack", archive, "-d", dest, "--key-file", key_file).returncode == 0
    assert (dest / "src" / "sub" / "file.txt").read_bytes() == b"contents\n"


@pytest.mark.parametrize("cipher", ["aes-256-gcm", "chacha20-poly1305"])
def test_passphrase_file_with_crlf_and_production_kdf(
    tmp_path: Path, cipher: str
) -> None:
    source = make_tree(tmp_path)
    passphrase_file = tmp_path / "pw"
    passphrase_file.write_bytes("pässword\r\n".encode())
    archive = tmp_path / "out.swp"
    result = run(
        "pack",
        source,
        "-o",
        archive,
        "--cipher",
        cipher,
        "--passphrase-file",
        passphrase_file,
    )
    assert result.returncode == 0, result.stderr
    header = Header.from_bytes(archive.read_bytes()[:HEADER_SIZE])
    assert header.kdf_params == KdfParams(65536, 3, 4)
    assert sealwrap.list_members(archive, passphrase="pässword")


def test_only_one_trailing_newline_is_removed(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    passphrase_file = tmp_path / "pw"
    passphrase_file.write_bytes(b"pw\n\n")
    archive = tmp_path / "out.swp"
    run("pack", tmp_path / "f", "-o", archive, "--passphrase-file", passphrase_file)
    assert sealwrap.list_members(archive, passphrase="pw\n")
    with pytest.raises(sealwrap.AuthenticationError):
        sealwrap.list_members(archive, passphrase="pw")


@pytest.mark.parametrize(
    ("content", "message"),
    [(b"", "empty"), (b"\n", "empty"), (b"\r\n", "empty"), (b"\xff\xfe", "UTF-8")],
)
def test_bad_passphrase_files_are_refused(
    tmp_path: Path, content: bytes, message: str
) -> None:
    (tmp_path / "f").write_bytes(b"x")
    (tmp_path / "pw").write_bytes(content)
    result = run(
        "pack",
        tmp_path / "f",
        "-o",
        tmp_path / "out",
        "--passphrase-file",
        tmp_path / "pw",
    )
    assert message in assert_one_line_error(result)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("size", [0, 31, 33, 4096])
def test_key_file_must_be_32_bytes(tmp_path: Path, size: int) -> None:
    (tmp_path / "f").write_bytes(b"x")
    secret = bytes([0xAB]) * size
    (tmp_path / "key").write_bytes(secret)
    result = run(
        "pack", tmp_path / "f", "-o", tmp_path / "out", "--key-file", tmp_path / "key"
    )
    error = assert_one_line_error(result)
    assert "32 bytes" in error
    assert "ab" * 4 not in error.lower()


def test_passphrase_file_and_key_file_are_exclusive(tmp_path: Path) -> None:
    key_file = write_key(tmp_path)
    result = run("list", "x", "--key-file", key_file, "--passphrase-file", key_file)
    assert result.returncode == 2
    assert "not allowed with" in result.stderr


def test_no_secret_and_no_terminal_exits_without_reading_stdin(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    stdin_file = tmp_path / "stdin"
    stdin_file.write_bytes(b"would-be passphrase\nwould-be passphrase\n")
    with stdin_file.open("rb") as stdin:
        result = run(
            "pack", tmp_path / "f", "-o", tmp_path / "out", stdin=stdin.fileno()
        )
        offset = os.lseek(stdin.fileno(), 0, os.SEEK_CUR)
    assert "not a terminal" in assert_one_line_error(result)
    assert offset == 0
    assert not (tmp_path / "out").exists()


@pytest.mark.skipif(
    sys.platform == "win32", reason="prompt tests need a POSIX pseudo-terminal"
)
def test_prompted_passphrase_round_trip(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"secret data")
    archive = tmp_path / "out.swp"
    status, output = run_with_terminal(
        ["pack", str(tmp_path / "f"), "-o", str(archive)], ["hunter2", "hunter2"]
    )
    assert status == 0, output
    assert "hunter2" not in output
    status, output = run_with_terminal(["list", str(archive)], ["hunter2"])
    assert status == 0, output
    assert output.count("assphrase: ") == 1
    assert output.rstrip().endswith(" f")


@pytest.mark.skipif(
    sys.platform == "win32", reason="prompt tests need a POSIX pseudo-terminal"
)
def test_prompted_passphrases_must_match(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    status, output = run_with_terminal(
        ["pack", str(tmp_path / "f"), "-o", str(tmp_path / "out")], ["one", "two"]
    )
    assert status == 1
    assert "do not match" in output
    assert "Traceback" not in output
    assert not (tmp_path / "out").exists()


@pytest.mark.skipif(
    sys.platform == "win32", reason="prompt tests need a POSIX pseudo-terminal"
)
def test_prompted_passphrase_must_not_be_empty(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    status, output = run_with_terminal(
        ["pack", str(tmp_path / "f"), "-o", str(tmp_path / "out")], [""]
    )
    assert status == 1
    assert "empty" in output
    assert not (tmp_path / "out").exists()


def test_every_authentication_failure_prints_the_same_line(tmp_path: Path) -> None:
    key_file = write_key(tmp_path)
    archive = seal(record("a", bytes(5000)) + END, tmp_path / "c.swp")
    data = archive.read_bytes()
    wrong_key = tmp_path / "wrong"
    wrong_key.write_bytes(bytes(32))
    cases = {
        "wrong key": (data, wrong_key),
        "truncated": (data[:-1], key_file),
        "appended": (data + b"x", key_file),
        "header only": (data[:HEADER_SIZE], key_file),
        "flipped tag": (data[:-1] + bytes([data[-1] ^ 1]), key_file),
    }
    lines = set()
    for name, (content, key) in cases.items():
        broken = tmp_path / name
        broken.write_bytes(content)
        lines.add(assert_one_line_error(run("list", broken, "--key-file", key)))
    assert lines == {f"sealwrap: {sealwrap.AuthenticationError.MESSAGE}\n"}


def test_format_error_is_reported_differently(tmp_path: Path) -> None:
    key_file = write_key(tmp_path)
    (tmp_path / "junk").write_bytes(b"not a container at all" * 10)
    error = assert_one_line_error(
        run("list", tmp_path / "junk", "--key-file", key_file)
    )
    assert "not a sealwrap container" in error


def test_list_escapes_control_characters(tmp_path: Path) -> None:
    names = [
        "red\x1b[31mtext",
        "two\nlines",
        "rtl\u202eoverride",
        "back\\slash",
        "bell\x07",
    ]
    plaintext = (
        directory("d") + b"".join(record(f"d/{name}", b"x") for name in names) + END
    )
    archive = seal(plaintext, tmp_path / "c.swp")
    result = run("list", archive, "--key-file", write_key(tmp_path))
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 1 + len(names)
    assert "\x1b" not in result.stdout
    assert "\u202e" not in result.stdout
    assert "\x07" not in result.stdout
    shown = [line.split(maxsplit=3)[3] for line in lines[1:]]
    assert shown == [
        "d/red\\x1b[31mtext",
        "d/two\\x0alines",
        "d/rtl\\u202eoverride",
        "d/back\\\\slash",
        "d/bell\\x07",
    ]


def test_error_messages_escape_names(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"x")
    # Windows file names reject the control characters a POSIX name can hold.
    if sys.platform == "win32":
        raw = "evil\u202ename"
        escaped = "evil\\u202ename"
        hidden = "\u202e"
    else:
        raw = "evil\x1b]0;title\x07\nname"
        escaped = "\\x1b]0;title\\x07\\x0aname"
        hidden = "\x1b"
    link = tmp_path / raw
    link.symlink_to(target)
    result = run(
        "pack", link, "-o", tmp_path / "out", "--key-file", write_key(tmp_path)
    )
    error = assert_one_line_error(result)
    assert hidden not in error
    assert escaped in error
    assert "symbolic link" in error


def test_the_command_cannot_weaken_the_kdf(tmp_path: Path) -> None:
    help_text = run("pack", "--help").stdout.lower()
    assert "kdf" not in help_text
    assert "memory" not in help_text
    (tmp_path / "f").write_bytes(b"x")
    for flag in ("--kdf-params-for-tests", "--memory-cost", "--time-cost"):
        result = run("pack", tmp_path / "f", "-o", tmp_path / "out", flag, "8")
        assert result.returncode == 2


def test_existing_output_is_a_one_line_error(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    (tmp_path / "out").write_bytes(b"keep")
    result = run(
        "pack",
        tmp_path / "f",
        "-o",
        tmp_path / "out",
        "--key-file",
        write_key(tmp_path),
    )
    assert "already exists" in assert_one_line_error(result)
    assert (tmp_path / "out").read_bytes() == b"keep"


def test_missing_input_is_a_one_line_error(tmp_path: Path) -> None:
    result = run("list", tmp_path / "missing", "--key-file", write_key(tmp_path))
    error = assert_one_line_error(result)
    assert "missing" in error
    assert "No such file" in error or "cannot find the file" in error.lower()


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows terminates the process without delivering SIGTERM",
)
def test_sigterm_during_unpack_removes_the_staging_directory(tmp_path: Path) -> None:
    big = tmp_path / "big"
    with big.open("wb") as file:
        file.truncate(512 * 1024 * 1024)
    key_file = write_key(tmp_path)
    archive = tmp_path / "big.swp"
    sealwrap.pack([big], archive, key=KEY)
    big.unlink()
    process = subprocess.Popen(
        [
            sealwrap_command(),
            "unpack",
            archive,
            "-d",
            tmp_path / "dest",
            "--key-file",
            key_file,
        ],
        stdin=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 30
    while not any(
        name.startswith(".sealwrap-partial-") for name in os.listdir(tmp_path)
    ):
        assert process.poll() is None, "unpack finished before it could be stopped"
        assert time.monotonic() < deadline
        time.sleep(0.005)
    process.send_signal(signal.SIGTERM)
    _, stderr = process.communicate(timeout=30)
    assert process.returncode == 143
    assert stderr == "sealwrap: terminated\n"
    assert not (tmp_path / "dest").exists()
    assert not [name for name in os.listdir(tmp_path) if name.startswith(".sealwrap")]
