from __future__ import annotations

from pathlib import Path

import pytest

from ident.config import load_config, save_identity
from ident.protocol import ProtocolError, issue_challenge


def test_identity_is_origin_namespace_and_action_scoped(tmp_path: Path) -> None:
    key = tmp_path / "id"
    key.write_text("placeholder")
    config = tmp_path / "config.json"
    save_identity(
        path=config,
        identity_id="alice",
        label="Alice",
        key=key,
        origin="https://login.example",
        namespace="example-login-v1",
    )
    identity = load_config(config)[0]
    assert identity.permits(
        issue_challenge("https://login.example", namespace="example-login-v1")
    )
    assert not identity.permits(
        issue_challenge("https://other.example", namespace="example-login-v1")
    )
    assert not identity.permits(
        issue_challenge("https://login.example", namespace="other-v1")
    )


def test_invalid_config_is_rejected(tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    config.write_text('{"schema_version":"wrong","identities":[]}')
    with pytest.raises(ProtocolError):
        load_config(config)


def test_missing_config_can_be_treated_as_empty(tmp_path: Path) -> None:
    assert load_config(tmp_path / "missing.json", missing_ok=True) == []
