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
        require_confirmation=False,
    )
    assert identity.id == "alice"
    assert parsed == challenge
    assert verify_proof(challenge, proof).startswith("SHA256:")
