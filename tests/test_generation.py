from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from ident.config import load_config
from ident.generation import default_identity_dir, generate_local_identity
from ident.protocol import issue_challenge
from ident.signer import choose_identity
from ident.sshsig import create_proof, verify_proof

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="OpenSSH required")


def test_generates_origin_scoped_ed25519_identity_and_recovery_notice(tmp_path: Path) -> None:
    config = tmp_path / "config" / "ssh-signer.json"
    challenge = issue_challenge(
        "https://questions.example",
        namespace="questions.example-login-v1",
    )
    identity = generate_local_identity(
        challenge,
        label="My questions identity",
        config_path=config,
    )
    assert identity.key.is_file()
    assert Path(str(identity.key) + ".pub").is_file()
    assert identity.key.parent == default_identity_dir(config)
    assert identity.permits(challenge)
    assert identity.fingerprint.startswith("SHA256:")
    assert (identity.key.parent / "README.txt").is_file()
    if os.name != "nt":
        assert identity.key.stat().st_mode & 0o777 == 0o600
        assert config.stat().st_mode & 0o777 == 0o600
        assert identity.key.parent.stat().st_mode & 0o777 == 0o700
    configured = load_config(config)
    assert len(configured) == 1
    assert configured[0].id == identity.id
    assert configured[0].label == "My questions identity"
    assert configured[0].origins == (challenge.origin,)
    proof = create_proof(challenge, identity.key)
    assert verify_proof(challenge, proof) == identity.fingerprint


def test_empty_identity_set_can_delegate_to_local_creation(tmp_path: Path) -> None:
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    created = generate_local_identity(
        challenge,
        label="New local identity",
        config_path=tmp_path / "config.json",
    )
    selected = choose_identity([], challenge, create_identity=lambda: created)
    assert selected == created


def test_empty_identity_set_remains_an_error_when_creation_is_disabled() -> None:
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    with pytest.raises(Exception, match="no usable SSH identity"):
        choose_identity([], challenge)
