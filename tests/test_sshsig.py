from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from ident.protocol import issue_challenge
from ident.sshsig import SSHSIGError, create_proof, fingerprint_for, verify_proof

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="OpenSSH required")


def make_key(root: Path, name: str = "id_ed25519") -> Path:
    key = root / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    return key


def test_proof_verifies_and_returns_fingerprint(tmp_path: Path) -> None:
    key = make_key(tmp_path)
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    proof = create_proof(challenge, key)
    assert verify_proof(challenge, proof) == fingerprint_for(key)


def test_tampering_is_rejected(tmp_path: Path) -> None:
    key = make_key(tmp_path)
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    proof = create_proof(challenge, key)
    proof["signature"] = proof["signature"].replace("A", "B", 1)
    with pytest.raises(SSHSIGError):
        verify_proof(challenge, proof)


def test_public_key_injection_is_rejected(tmp_path: Path) -> None:
    key = make_key(tmp_path)
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    proof = create_proof(challenge, key)
    proof["public_key"] += "\nident ssh-ed25519 AAAA"
    with pytest.raises(SSHSIGError, match="exactly one"):
        verify_proof(challenge, proof)
