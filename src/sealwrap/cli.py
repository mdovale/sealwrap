"""The sealwrap command: pack, unpack, and list."""

import argparse
import getpass
import os
import signal
import sys
import warnings
from collections.abc import Sequence
from contextlib import suppress
from types import FrameType
from typing import NoReturn

from sealwrap.archive import Member, list_members, pack, unpack
from sealwrap.crypto import KEY_SIZE, SUITE_NAMES
from sealwrap.errors import SealwrapError

# Pack and unpack hold one descriptor per directory level, and a 4096-byte
# path can be about 2048 levels deep.
_WANTED_DESCRIPTORS = 4096


class CommandError(Exception):
    """A failure in the command itself, reported as one line."""


class Terminated(BaseException):
    """Raised on SIGTERM, so cleanup runs as it does for Ctrl-C."""


def escape(text: str) -> str:
    """Escape backslashes and non-printable characters for the terminal.

    A name cannot emit an ANSI sequence, a newline, or a bidirectional
    control once it has been through this.
    """
    escaped = []
    for char in text:
        code = ord(char)
        if char == "\\":
            escaped.append("\\\\")
        elif char.isprintable():
            escaped.append(char)
        elif code <= 0xFF:
            escaped.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            escaped.append(f"\\u{code:04x}")
        else:
            escaped.append(f"\\U{code:08x}")
    return "".join(escaped)


def _read_passphrase_file(path: str) -> str:
    with open(path, "rb") as file:
        data = file.read()
    try:
        text: str | None = data.decode()
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise CommandError("the passphrase file is not valid UTF-8")
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text:
        raise CommandError("the passphrase is empty")
    return text


def _read_key_file(path: str) -> bytes:
    with open(path, "rb") as file:
        data = file.read(KEY_SIZE + 1)
    if len(data) != KEY_SIZE:
        raise CommandError(f"the key file must hold exactly {KEY_SIZE} bytes")
    return data


def _prompt(prompt: str) -> str:
    """Ask on the terminal. Fails rather than fall back to reading stdin."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            answer: str | None = getpass.getpass(prompt)
        except getpass.GetPassWarning:
            answer = None
    if answer is None:
        raise CommandError("cannot ask for a passphrase without a terminal")
    return answer


def _secret(
    args: argparse.Namespace, *, confirm: bool
) -> tuple[str | None, bytes | None]:
    """Return (passphrase, key) with exactly one of them set."""
    if args.key_file is not None:
        return None, _read_key_file(args.key_file)
    if args.passphrase_file is not None:
        return _read_passphrase_file(args.passphrase_file), None
    if sys.stdin is None or not sys.stdin.isatty():
        raise CommandError(
            "stdin is not a terminal; use --passphrase-file or --key-file"
        )
    passphrase = _prompt("Passphrase: ")
    if not passphrase:
        raise CommandError("the passphrase is empty")
    if confirm and _prompt("Repeat passphrase: ") != passphrase:
        raise CommandError("the passphrases do not match")
    return passphrase, None


def _format_member(member: Member) -> str:
    kind = "d" if member.is_dir else "-"
    return f"{kind} {member.mode:04o} {member.size:>14} {escape(member.path)}"


def _parser() -> argparse.ArgumentParser:
    secret_options = argparse.ArgumentParser(add_help=False)
    secret = secret_options.add_mutually_exclusive_group()
    secret.add_argument(
        "--passphrase-file",
        metavar="PATH",
        help="read the passphrase from PATH (UTF-8; one trailing newline is removed)",
    )
    secret.add_argument(
        "--key-file", metavar="PATH", help=f"read a {KEY_SIZE}-byte raw key from PATH"
    )

    parser = argparse.ArgumentParser(
        prog="sealwrap",
        description="Pack files and directories into one encrypted container.",
        epilog="Without --passphrase-file or --key-file, the passphrase is read "
        "from the terminal.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    pack_command = commands.add_parser(
        "pack", parents=[secret_options], help="pack sources into a new container"
    )
    pack_command.add_argument("sources", nargs="+", metavar="SRC")
    pack_command.add_argument("-o", dest="output", required=True, metavar="OUT")
    pack_command.add_argument(
        "--cipher", choices=list(SUITE_NAMES), default="aes-256-gcm"
    )

    unpack_command = commands.add_parser(
        "unpack", parents=[secret_options], help="extract into a new directory"
    )
    unpack_command.add_argument("archive", metavar="ARCHIVE")
    unpack_command.add_argument("-d", dest="destination", required=True, metavar="DEST")

    list_command = commands.add_parser(
        "list", parents=[secret_options], help="list the members of a container"
    )
    list_command.add_argument("archive", metavar="ARCHIVE")
    return parser


def _run(args: argparse.Namespace) -> None:
    if args.command == "pack":
        passphrase, key = _secret(args, confirm=True)
        pack(
            args.sources,
            args.output,
            passphrase=passphrase,
            key=key,
            cipher=args.cipher,
        )
    elif args.command == "unpack":
        passphrase, key = _secret(args, confirm=False)
        unpack(args.archive, args.destination, passphrase=passphrase, key=key)
    else:
        passphrase, key = _secret(args, confirm=False)
        for member in list_members(args.archive, passphrase=passphrase, key=key):
            print(_format_member(member))


def _describe(error: OSError) -> str:
    if error.filename is None:
        return error.strerror or str(error)
    return f"{os.fsdecode(error.filename)}: {error.strerror}"


def _terminate(signum: int, frame: FrameType | None) -> NoReturn:
    raise Terminated


def _raise_descriptor_limit() -> None:
    if sys.platform == "win32":
        # The C runtime defaults to 512 descriptors, short of a 4096-byte path.
        from sealwrap.fs import raise_open_limit

        with suppress(OSError):
            raise_open_limit(_WANTED_DESCRIPTORS)
        return
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = _WANTED_DESCRIPTORS
    if hard != resource.RLIM_INFINITY:
        wanted = min(wanted, hard)
    if soft != resource.RLIM_INFINITY and soft < wanted:
        with suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))


def _fail(message: str) -> None:
    print(f"sealwrap: {escape(message)}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return the exit status."""
    args = _parser().parse_args(argv)
    signal.signal(signal.SIGTERM, _terminate)
    _raise_descriptor_limit()
    try:
        _run(args)
    except KeyboardInterrupt:
        _fail("interrupted")
        return 130
    except Terminated:
        _fail("terminated")
        return 143
    except (CommandError, SealwrapError, ValueError, TypeError) as error:
        _fail(str(error))
        return 1
    except OSError as error:
        _fail(_describe(error))
        return 1
    except MemoryError:
        _fail("out of memory")
        return 1
    return 0
