from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from ident.config import save_identity
from ident.protocol import issue_challenge
from ident.signer import sign_uri
from ident.sshsig import verify_proof

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="OpenSSH required")


def test_signer_selects_only_permitted_identity(tmp_path: Path) -> None:
    key = tmp_path / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    config = tmp_path / "config.json"
    save_identity(
        path=config,
        identity_id="alice",
        label="Alice",
        key=key,
        origin="https://login.example",
        namespace="example-login-v1",
    )
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    proof, identity, parsed = sign_uri(
        challenge.signing_uri(),
        config_path=config,
        include_discovered=False,
        require_confirmation=False,
    )
    assert identity.id == "alice"
    assert parsed == challenge
    assert verify_proof(challenge, proof).startswith("SHA256:")


def test_linux_kdialog_confirmation_is_used_without_x11(tmp_path: Path, monkeypatch) -> None:
    key = tmp_path / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    config = tmp_path / "config.json"
    save_identity(
        path=config,
        identity_id="alice",
        label="Alice",
        key=key,
        origin="https://login.example",
        namespace="example-login-v1",
    )
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    calls = []
    monkeypatch.setattr("ident.signer._kdialog", lambda: "/usr/bin/kdialog")
    monkeypatch.setattr("ident.signer._tk_root", lambda: None)
    monkeypatch.setattr("ident.signer.fingerprint_for", lambda _key: "SHA256:test")
    monkeypatch.setattr(
        "ident.signer.subprocess.run",
        lambda args, **kwargs: calls.append(args) or type("R", (), {"returncode": 0})(),
    )
    from ident.signer import confirm
    from ident.config import load_config
    confirm(challenge, load_config(config)[0])
    assert calls and "--yesno" in calls[0]


def test_response_is_shown_as_selected_kdialog_input(monkeypatch) -> None:
    from ident.protocol import issue_challenge
    from ident.signer import present_response

    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    calls = []
    monkeypatch.setattr("ident.signer._kdialog", lambda: "/usr/bin/kdialog")
    monkeypatch.setattr(
        "ident.signer.subprocess.run",
        lambda args, **kwargs: calls.append((args, kwargs)) or type("R", (), {"returncode": 0})(),
    )
    present_response('{"proof":"literal"}', challenge=challenge, clipboard="Wayland clipboard")
    command, kwargs = calls[0]
    assert "--inputbox" in command
    assert command[-1] == '{"proof":"literal"}'
    assert kwargs["stdout"] is not None
