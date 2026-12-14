from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from ident.discovery import discover_ssh_keypairs
from ident.protocol import issue_challenge
from ident.signer import available_identities, sign_uri
from ident.sshsig import verify_proof

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="OpenSSH required")


def make_key(root: Path, name: str, comment: str) -> Path:
    key = root / name
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            comment,
            "-f",
            str(key),
        ],
        check=True,
    )
    return key


def test_discovers_local_keypairs_and_ignores_orphans_and_certificates(
    tmp_path: Path, monkeypatch
) -> None:
    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    first = make_key(ssh, "id_ed25519", "alice@example")
    second = make_key(ssh, "project_key", "project")
    orphan = make_key(ssh, "orphan", "orphan")
    orphan.unlink()
    (ssh / "id_ed25519-cert.pub").write_text(
        (ssh / "id_ed25519.pub").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (ssh / "bad.pub").write_text("not a public key\n", encoding="utf-8")
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)

    discovered = discover_ssh_keypairs(ssh)
    assert [item.key for item in discovered] == [first.resolve(), second.resolve()]
    assert discovered[0].label == "alice@example (id_ed25519)"
    assert discovered[1].label == "project (project_key)"
    assert all(item.fingerprint.startswith("SHA256:") for item in discovered)


def test_unconfigured_discovered_key_can_authenticate(tmp_path: Path, monkeypatch) -> None:
    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    key = make_key(ssh, "personal", "Personal key")
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")

    proof, identity, parsed = sign_uri(
        challenge.signing_uri(),
        config_path=tmp_path / "missing.json",
        ssh_dir=ssh,
        include_discovered=True,
        require_confirmation=False,
    )

    assert identity.key == key.resolve()
    assert identity.source.startswith("discovered:")
    assert parsed == challenge
    assert verify_proof(challenge, proof) == identity.fingerprint


def test_configured_identity_is_not_duplicated_by_discovery(
    tmp_path: Path, monkeypatch
) -> None:
    from ident.config import save_identity

    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    key = make_key(ssh, "id_ed25519", "Alice")
    config = tmp_path / "config.json"
    save_identity(
        path=config,
        identity_id="alice",
        label="Alice configured",
        key=key,
        origin="https://login.example",
        namespace="example-login-v1",
    )
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    challenge = issue_challenge("https://login.example", namespace="example-login-v1")
    identities = available_identities(
        challenge,
        config_path=config,
        ssh_dir=ssh,
        include_discovered=True,
    )
    assert [identity.id for identity in identities] == ["alice"]


def test_list_style_deduplication_uses_configured_path_and_fingerprint(
    tmp_path: Path, monkeypatch
) -> None:
    from ident.config import save_identity
    from ident.signer import identity_fingerprint

    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    key = make_key(ssh, "id_ed25519", "Alice")
    config = tmp_path / "config.json"
    save_identity(
        path=config,
        identity_id="alice",
        label="Alice",
        key=key,
        origin="https://login.example",
        namespace="example-login-v1",
    )
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    configured = __import__("ident.config", fromlist=["load_config"]).load_config(config)
    discovered = discover_ssh_keypairs(ssh)
    seen_paths = {identity.key.resolve() for identity in configured}
    seen_fingerprints = {identity_fingerprint(identity) for identity in configured}
    remaining = [
        item
        for item in discovered
        if item.key not in seen_paths and item.fingerprint not in seen_fingerprints
    ]
    assert remaining == []
