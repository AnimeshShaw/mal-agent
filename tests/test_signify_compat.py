"""thrember imports signify's pre-0.9.2 class name; the compat shim must make a patched
signify satisfy that import without touching thrember."""
import pytest

pytest.importorskip("signify")


def test_signedpefile_alias_available_after_shim():
    import signify.authenticode as auth
    from malagent.ember_classifier import _signify_compat

    _signify_compat()
    assert hasattr(auth, "SignedPEFile")
    assert hasattr(auth.SignedPEFile, "iter_signed_datas")


def test_shim_is_idempotent():
    import signify.authenticode as auth
    from malagent.ember_classifier import _signify_compat

    _signify_compat()
    first = auth.SignedPEFile
    _signify_compat()
    assert auth.SignedPEFile is first
