import sealwrap


def test_public_errors_share_one_base() -> None:
    for error in (
        sealwrap.AuthenticationError,
        sealwrap.FormatError,
        sealwrap.UnsafePathError,
    ):
        assert issubclass(error, sealwrap.SealwrapError)


def test_authentication_error_has_one_fixed_message() -> None:
    assert str(sealwrap.AuthenticationError()) == str(sealwrap.AuthenticationError())
    assert str(sealwrap.AuthenticationError()) == sealwrap.AuthenticationError.MESSAGE
