"""Errors raised by sealwrap."""


class SealwrapError(Exception):
    """Base class for every error sealwrap raises on purpose."""


class FormatError(SealwrapError):
    """The container or archive is malformed or outside the format limits."""


class UnsafePathError(SealwrapError):
    """A member or source path is unsafe, or a source is not a file or directory."""


class AuthenticationError(SealwrapError):
    """The secret is wrong or the container was modified.

    Every authentication failure carries the same message, so the caller
    cannot tell a wrong secret from a damaged container.
    """

    MESSAGE = "wrong passphrase or key, or the container is damaged"

    def __init__(self) -> None:
        super().__init__(self.MESSAGE)
