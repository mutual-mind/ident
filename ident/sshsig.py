"""OpenSSH SSHSIG signing, fingerprinting, and verification."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .protocol import Challenge, PROOF_SCHEMA


class SSHSIGError(RuntimeError):
    pass


def normalize_public_key(value: str) -> str:
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if len(lines) != 1:
        raise SSHSIGError("proof must contain exactly one OpenSSH public key")
    fields = lines[0].split()
    if len(fields) < 2 or not fields[0].startswith(("ssh-", "ecdsa-", "sk-")):
        raise SSHSIGError("proof contains an invalid OpenSSH public key")
    try:
        decoded = base64.b64decode(fields[1], validate=True)
    except Exception as exc:  # noqa: BLE001
        raise SSHSIGError("proof contains invalid public-key base64") from exc
    if not decoded:
        raise SSHSIGError("proof contains an empty public key")
    return f"{fields[0]} {fields[1]}"


def _run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, check=False, timeout=60, **kwargs)
    except FileNotFoundError as exc:
        raise SSHSIGError("OpenSSH ssh-keygen is not installed or not on PATH") from exc


def public_key_for(key: Path) -> str:
    key = key.expanduser()
    public_path = key if key.suffix == ".pub" else Path(str(key) + ".pub")
    if public_path.is_file():
        fields = public_path.read_text(encoding="utf-8").strip().split()
        if len(fields) >= 2:
            return f"{fields[0]} {fields[1]}"
    result = _run(
        ["ssh-keygen", "-y", "-f", str(key)],
        capture_output=True,
        text=True,
        env=_signing_environment(),
    )
    if result.returncode != 0:
        raise SSHSIGError(result.stderr.strip() or "could not derive SSH public key")
    fields = result.stdout.strip().split()
    if len(fields) < 2:
        raise SSHSIGError("ssh-keygen emitted an invalid public key")
    return f"{fields[0]} {fields[1]}"


def fingerprint_for(key_or_public: Path | str) -> str:
    public = (
        public_key_for(key_or_public)
        if isinstance(key_or_public, Path)
        else normalize_public_key(key_or_public)
    )
    result = _run(
        ["ssh-keygen", "-lf", "-", "-E", "sha256"],
        input=(public + "\n").encode("utf-8"),
        capture_output=True,
    )
    if result.returncode != 0:
        raise SSHSIGError("could not derive SSH key fingerprint")
    fields = result.stdout.decode("utf-8", "replace").strip().split()
    if len(fields) < 2 or not fields[1].startswith("SHA256:"):
        raise SSHSIGError("ssh-keygen returned an invalid fingerprint")
    return fields[1]


def _signing_environment() -> dict[str, str]:
    env = dict(os.environ)
    if not os.isatty(0):
        askpass = shutil.which("ksshaskpass") or shutil.which("ssh-askpass")
        if askpass and (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
            env.setdefault("SSH_ASKPASS", askpass)
            env.setdefault("SSH_ASKPASS_REQUIRE", "force")
    return env


def sign_message(message: str, key: Path, namespace: str) -> str:
    if not key.expanduser().exists():
        raise SSHSIGError(f"SSH key does not exist: {key}")
    result = _run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key.expanduser()), "-n", namespace],
        input=message.encode("utf-8"),
        capture_output=True,
        env=_signing_environment(),
    )
    if result.returncode != 0:
        error = result.stderr.decode("utf-8", "replace").strip()
        raise SSHSIGError(error or "ssh-keygen could not sign the challenge")
    signature = result.stdout.decode("utf-8", "replace").strip()
    if "-----BEGIN SSH SIGNATURE-----" not in signature:
        raise SSHSIGError("ssh-keygen did not emit an SSHSIG signature")
    return signature


def create_proof(challenge: Challenge, key: Path) -> dict[str, str]:
    return {
        "schema_version": PROOF_SCHEMA,
        "challenge_id": challenge.id,
        "namespace": challenge.namespace,
        "public_key": public_key_for(key),
        "signature": sign_message(challenge.message, key, challenge.namespace),
    }


def verify_proof(challenge: Challenge, proof: dict[str, Any]) -> str:
    if proof.get("challenge_id") != challenge.id:
        raise SSHSIGError("proof belongs to a different challenge")
    if proof.get("namespace", challenge.namespace) != challenge.namespace:
        raise SSHSIGError("proof namespace does not match the challenge")
    public_key_value = proof.get("public_key")
    signature = proof.get("signature")
    if not isinstance(public_key_value, str) or not isinstance(signature, str):
        raise SSHSIGError("proof lacks public key or SSHSIG signature")
    public_key = normalize_public_key(public_key_value)
    with tempfile.TemporaryDirectory(prefix="ident-verify-") as temp_dir:
        root = Path(temp_dir)
        sig = root / "proof.sig"
        allowed = root / "allowed_signers"
        sig.write_text(signature.strip() + "\n", encoding="utf-8")
        allowed.write_text(
            f'ident namespaces="{challenge.namespace}" {public_key.strip()}\n',
            encoding="utf-8",
        )
        result = _run(
            [
                "ssh-keygen", "-Y", "verify",
                "-f", str(allowed),
                "-I", "ident",
                "-n", challenge.namespace,
                "-s", str(sig),
            ],
            input=challenge.message.encode("utf-8"),
            capture_output=True,
        )
    if result.returncode != 0:
        raise SSHSIGError("SSHSIG verification failed")
    return fingerprint_for(public_key)


def proof_json(challenge: Challenge, key: Path, *, pretty: bool = True) -> str:
    return json.dumps(
        create_proof(challenge, key),
        ensure_ascii=False,
        indent=2 if pretty else None,
        separators=None if pretty else (",", ":"),
    )
