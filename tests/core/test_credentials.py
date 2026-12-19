"""Tests for credential persistence module."""

import os
import sys

import pytest

from openjarvis.core.credentials import (
    TOOL_CREDENTIALS,
    delete_credential,
    get_credential_status,
    inject_credentials,
    load_credentials,
    save_credential,
)
from openjarvis.security.file_utils import (
    get_windows_current_user_sid,
    get_windows_security_descriptor_sddl,
    parse_sddl_dacl,
)

_CREDENTIAL_ENV_KEYS = frozenset(
    key for keys in TOOL_CREDENTIALS.values() for key in keys
)
_ENV_BASELINE = {
    key: value for key, value in os.environ.items() if key in _CREDENTIAL_ENV_KEYS
}


@pytest.fixture
def cred_path(tmp_path):
    return tmp_path / "credentials.toml"


def _restore_credential_environ(snapshot):
    """Restore credential variables without disturbing pytest/process internals."""
    for key in _CREDENTIAL_ENV_KEYS:
        if key in snapshot:
            os.environ[key] = snapshot[key]
        else:
            os.environ.pop(key, None)


@pytest.fixture(autouse=True)
def _isolate_environ():
    """Reset os.environ to the collection baseline around every test.

    save_credential()/inject_credentials()/delete_credential() mutate
    os.environ directly as a side effect of file persistence -- they are
    production code, not test doubles, so monkeypatch's undo stack has no
    idea those mutations happened. A test that used
    monkeypatch.delenv("TAVILY_API_KEY") to clear the var before calling
    one of these functions would have monkeypatch snapshot whatever value
    had already leaked in from an earlier test and then RESTORE that
    leaked value at teardown -- permanently re-leaking it into every
    later test in the session, including tests/security/
    test_data_boundary_audit.py's cloud-surface detection (#788).
    Resetting both before and after each test makes isolation independent
    of test order while preserving legitimate ambient credentials supplied
    by the developer or CI process.
    """
    _restore_credential_environ(_ENV_BASELINE)
    yield
    _restore_credential_environ(_ENV_BASELINE)


def test_save_and_load(cred_path):
    save_credential("web_search", "TAVILY_API_KEY", "tvly-123", path=cred_path)
    creds = load_credentials(path=cred_path)
    assert creds["web_search"]["TAVILY_API_KEY"] == "tvly-123"


def test_credential_special_characters_round_trip(cred_path):
    value = 'quote" backslash\\ internal\nnewline and unicode: café 🔐'

    save_credential("email", "EMAIL_PASSWORD", value, path=cred_path)

    assert load_credentials(path=cred_path)["email"]["EMAIL_PASSWORD"] == value
    assert cred_path.read_text(encoding="utf-8")


def test_malformed_file_is_backed_up_and_store_recovers(cred_path):
    malformed = '[email]\nEMAIL_PASSWORD = "unterminated\n'
    cred_path.write_text(malformed, encoding="utf-8")

    assert load_credentials(path=cred_path) == {}
    assert not cred_path.exists()
    backups = list(cred_path.parent.glob("credentials.toml.corrupt-*"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == malformed

    save_credential("web_search", "TAVILY_API_KEY", "recovered", path=cred_path)
    assert load_credentials(path=cred_path) == {
        "web_search": {"TAVILY_API_KEY": "recovered"}
    }


def test_atomic_write_failure_preserves_existing_credentials(cred_path, monkeypatch):
    save_credential("web_search", "TAVILY_API_KEY", "original", path=cred_path)
    original = cred_path.read_bytes()

    def fail_replace(source, destination):
        raise OSError("replace blocked")

    monkeypatch.setattr("openjarvis.security.file_utils.os.replace", fail_replace)
    with pytest.raises(OSError, match="replace blocked"):
        save_credential("web_search", "TAVILY_API_KEY", "new", path=cred_path)

    assert cred_path.read_bytes() == original


def test_restore_environ_preserves_legitimate_ambient_key(cred_path):
    """Regression for #788 must not erase a real key from the parent process."""
    baseline = {"TAVILY_API_KEY": "tvly-legitimate-ambient"}
    _restore_credential_environ(baseline)

    save_credential("web_search", "TAVILY_API_KEY", "tvly-test", path=cred_path)
    assert os.environ["TAVILY_API_KEY"] == "tvly-test"

    _restore_credential_environ(baseline)
    assert os.environ["TAVILY_API_KEY"] == "tvly-legitimate-ambient"


def test_save_sets_env(cred_path):
    os.environ.pop("TAVILY_API_KEY", None)
    save_credential("web_search", "TAVILY_API_KEY", "tvly-abc", path=cred_path)
    assert os.environ["TAVILY_API_KEY"] == "tvly-abc"


def test_save_rejects_unknown_key(cred_path):
    with pytest.raises(ValueError, match="Unknown credential key"):
        save_credential("web_search", "BOGUS_KEY", "val", path=cred_path)


def test_save_rejects_empty_value(cred_path):
    with pytest.raises(ValueError, match="empty"):
        save_credential("web_search", "TAVILY_API_KEY", "  ", path=cred_path)


def test_get_status(cred_path, monkeypatch):
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-x")
    status = get_credential_status("web_search")
    assert status["TAVILY_API_KEY"] is True


def test_get_status_missing():
    os.environ.pop("TAVILY_API_KEY", None)
    status = get_credential_status("web_search")
    assert status["TAVILY_API_KEY"] is False


def _assert_restrictive_file_permissions(path) -> None:
    if sys.platform == "win32":
        user_sid = get_windows_current_user_sid()
        sddl = get_windows_security_descriptor_sddl(path)
        is_protected, aces = parse_sddl_dacl(sddl)
        assert is_protected, f"Expected protected DACL (D:P), got SDDL: {sddl}"
        assert aces, f"Expected explicit ACEs in DACL, got SDDL: {sddl}"

        allow_aces = [ace for ace in aces if ace[0] == "A"]
        assert allow_aces, f"Expected allow ACE for current user, got SDDL: {sddl}"
        for ace_type, ace_flags, rights, trustee in aces:
            assert "ID" not in ace_flags, f"Unexpected inherited ACE in {sddl}"
            assert ace_type == "A", f"Unexpected ACE type {ace_type!r} in {sddl}"
            assert trustee == user_sid, (
                f"Unauthorized principal {trustee!r} in credential DACL (expected only {user_sid!r}): {sddl}"
            )
            assert rights in ("FA", "GA"), f"Unexpected rights {rights!r} in {sddl}"
    else:
        mode = oct(path.stat().st_mode & 0o777)
        assert mode == "0o600"


def test_file_permissions(cred_path):
    save_credential("web_search", "TAVILY_API_KEY", "tvly-x", path=cred_path)
    _assert_restrictive_file_permissions(cred_path)


def test_malformed_backup_retains_restrictive_permissions(cred_path):
    malformed = '[email]\nEMAIL_PASSWORD = "unterminated\n'
    cred_path.write_text(malformed, encoding="utf-8")

    assert load_credentials(path=cred_path) == {}
    backups = list(cred_path.parent.glob("credentials.toml.corrupt-*"))
    assert len(backups) == 1
    _assert_restrictive_file_permissions(backups[0])


def test_windows_acl_applied_to_temp_file_before_write_and_cleanup_on_failure(
    cred_path, monkeypatch
):
    """Verify ordering invariant: temp file ACL is restricted before secret bytes are written."""
    from pathlib import Path
    from openjarvis.security import file_utils

    events: list[tuple[str, str]] = []
    real_fdopen = os.fdopen

    def fake_apply_acl(path: Path, *, is_dir: bool) -> None:
        events.append(("acl", str(path)))

    def tracking_fdopen(fd, mode="r", *args, **kwargs):
        events.append(("fdopen", mode))
        return real_fdopen(fd, mode, *args, **kwargs)

    monkeypatch.setattr(file_utils.sys, "platform", "win32")
    monkeypatch.setattr(file_utils, "apply_windows_owner_only_acl", fake_apply_acl)
    monkeypatch.setattr(file_utils.os, "fdopen", tracking_fdopen)

    save_credential("web_search", "TAVILY_API_KEY", "tvly-secret", path=cred_path)
    # 1st ACL: parent dir, 2nd ACL: temp file (before fdopen/write), 3rd ACL: final path
    acl_indices = [i for i, (kind, _) in enumerate(events) if kind == "acl"]
    fdopen_idx = next(i for i, (kind, _) in enumerate(events) if kind == "fdopen")
    assert len(acl_indices) == 3
    assert acl_indices[1] < fdopen_idx < acl_indices[2]
    assert events[acl_indices[1]][1].endswith(".tmp")

    # Failure during write cleans up the temp file
    events.clear()

    def failing_fdopen(fd, mode="r", *args, **kwargs):
        raise OSError("write failed")

    monkeypatch.setattr(file_utils.os, "fdopen", failing_fdopen)
    with pytest.raises(OSError, match="write failed"):
        save_credential("web_search", "TAVILY_API_KEY", "tvly-new", path=cred_path)
    assert list(cred_path.parent.glob("*.tmp")) == []


def test_parse_sddl_dacl_helper():
    protected, aces = parse_sddl_dacl(
        "O:S-1-5-21-1-2-3-1002D:P(A;;FA;;;S-1-5-21-1-2-3-1002)"
    )
    assert protected is True
    assert aces == [("A", "", "FA", "S-1-5-21-1-2-3-1002")]

    unprotected, inherited_aces = parse_sddl_dacl(
        "O:S-1-5-21-1-2-3-1002D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;OW)"
    )
    assert unprotected is False
    assert [a[3] for a in inherited_aces] == ["SY", "BA", "OW"]
    assert all("ID" in a[1] for a in inherited_aces)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native DACL test")
def test_permissive_parent_acl_not_inherited_on_windows(tmp_path, monkeypatch):
    """Credential file must block inherited ACEs even from a permissive parent dir."""
    import subprocess
    from openjarvis.security import file_utils

    parent = tmp_path / "permissive_parent"
    parent.mkdir()
    # Grant Everyone (S-1-1-0) inheritable read/write on the parent directory
    subprocess.run(
        ["icacls", str(parent), "/grant", "*S-1-1-0:(OI)(CI)(M)"],
        check=True,
        capture_output=True,
        text=True,
    )
    # Bypass secure_mkdir's own parent ACL hardening so this specifically proves
    # the credential file itself blocks inheritance via D:P.
    monkeypatch.setattr(file_utils, "secure_mkdir", lambda p, mode=0o700: p)

    cred_path = parent / "credentials.toml"
    save_credential("web_search", "TAVILY_API_KEY", "tvly-win-secret", path=cred_path)
    _assert_restrictive_file_permissions(cred_path)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native temp-file DACL test")
def test_temp_file_protected_before_write_on_windows(cred_path, monkeypatch):
    """On native Windows, verify the temp file's real DACL is protected before fdopen."""
    from openjarvis.security import file_utils

    real_fdopen = os.fdopen
    checked_temp = False

    def inspecting_fdopen(fd, mode="r", *args, **kwargs):
        nonlocal checked_temp
        temps = list(cred_path.parent.glob(f".{cred_path.name}.*.tmp"))
        assert len(temps) == 1
        _assert_restrictive_file_permissions(temps[0])
        checked_temp = True
        return real_fdopen(fd, mode, *args, **kwargs)

    monkeypatch.setattr(file_utils.os, "fdopen", inspecting_fdopen)
    save_credential("web_search", "TAVILY_API_KEY", "tvly-temp-check", path=cred_path)
    assert checked_temp is True
    _assert_restrictive_file_permissions(cred_path)


def test_inject_credentials_restores_saved_value(cred_path):
    save_credential("web_search", "TAVILY_API_KEY", "tvly-persisted", path=cred_path)
    os.environ.pop("TAVILY_API_KEY", None)

    inject_credentials(path=cred_path)

    assert os.environ["TAVILY_API_KEY"] == "tvly-persisted"


def test_delete_credential_removes_file_value_and_env(cred_path):
    save_credential("web_search", "TAVILY_API_KEY", "tvly-delete", path=cred_path)

    delete_credential("web_search", "TAVILY_API_KEY", path=cred_path)

    assert load_credentials(path=cred_path) == {}
    assert "TAVILY_API_KEY" not in os.environ


def test_delete_rejects_unknown_key(cred_path):
    with pytest.raises(ValueError, match="Unknown credential key"):
        delete_credential("web_search", "BOGUS_KEY", path=cred_path)


class TestOptionalCredentials:
    """web_search runs keyless, so its keys are upgrades, not prerequisites."""

    def test_web_search_declares_both_search_keys(self):
        from openjarvis.core.credentials import TOOL_CREDENTIALS

        assert "TAVILY_API_KEY" in TOOL_CREDENTIALS["web_search"]
        assert "YOUDOTCOM_API_KEY" in TOOL_CREDENTIALS["web_search"]

    def test_search_keys_are_optional(self):
        from openjarvis.core.credentials import is_credential_optional

        assert is_credential_optional("web_search", "TAVILY_API_KEY") is True
        assert is_credential_optional("web_search", "YOUDOTCOM_API_KEY") is True
        assert is_credential_optional("web_search", "SERPLY_API_KEY") is True
        assert is_credential_optional("web_search", "FIRECRAWL_API_KEY") is True

    def test_other_tool_keys_stay_required(self):
        from openjarvis.core.credentials import is_credential_optional

        assert is_credential_optional("telegram", "TELEGRAM_BOT_TOKEN") is False

    def test_web_search_has_no_required_keys(self):
        from openjarvis.core.credentials import get_required_credentials

        assert get_required_credentials("web_search") == []

    def test_required_keys_unchanged_for_other_tools(self):
        from openjarvis.core.credentials import get_required_credentials

        assert get_required_credentials("image_generate") == ["OPENAI_API_KEY"]

    def test_youdotcom_key_can_be_persisted(self, tmp_path, monkeypatch):
        """Unknown keys are rejected by save_credential, so the Settings UI
        cannot store a key that is not declared."""
        from openjarvis.core.credentials import load_credentials, save_credential

        path = tmp_path / "credentials.toml"
        monkeypatch.delenv("YOUDOTCOM_API_KEY", raising=False)
        save_credential("web_search", "YOUDOTCOM_API_KEY", "ydc-key", path=path)
        assert load_credentials(path=path)["web_search"]["YOUDOTCOM_API_KEY"] == (
            "ydc-key"
        )

    def test_serply_key_can_be_persisted(self, tmp_path, monkeypatch):
        """Same guard for the Serply key: declared, so the Settings UI can
        store it, and still not required for web_search to run."""
        from openjarvis.core.credentials import load_credentials, save_credential

        path = tmp_path / "credentials.toml"
        monkeypatch.delenv("SERPLY_API_KEY", raising=False)
        save_credential("web_search", "SERPLY_API_KEY", "srp-key", path=path)
        assert load_credentials(path=path)["web_search"]["SERPLY_API_KEY"] == (
            "srp-key"
        )

    def test_firecrawl_key_can_be_persisted(self, tmp_path, monkeypatch):
        """Same guard for the Firecrawl key: declared, so the Settings UI can
        store it, and still not required for web_search to run."""
        from openjarvis.core.credentials import load_credentials, save_credential

        path = tmp_path / "credentials.toml"
        monkeypatch.delenv("FIRECRAWL_API_KEY", raising=False)
        save_credential("web_search", "FIRECRAWL_API_KEY", "fc-test", path=path)
        assert load_credentials(path=path)["web_search"]["FIRECRAWL_API_KEY"] == (
            "fc-test"
        )
