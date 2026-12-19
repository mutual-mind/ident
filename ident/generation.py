"""Local creation of a portable Ident SSH identity.

The generated Ed25519 private key never leaves the machine.  It is scoped in
Ident's local configuration to one exact origin, SSHSIG namespace and action.
This is a convenience root for people who do not already have an SSH key; it
is not civil identity and it does not grant website authorization by itself.
"""

from __future__ import annotations

import os
import re
import secrets
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from .config import Identity, default_config_path, save_identity
from .protocol import Challenge, ProtocolError
from .sshsig import SSHSIGError, fingerprint_for


def default_identity_dir(config_path: Path | None = None) -> Path:
    return (config_path or default_config_path()).expanduser().resolve().parent / "keys"


def _slug(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9]+", "-", value).strip("-").lower()
    return value[:48] or "site"


def generate_local_identity(
    challenge: Challenge,
    *,
    label: str,
    config_path: Path | None = None,
    identity_dir: Path | None = None,
) -> Identity:
    """Generate and configure an Ed25519 identity for the exact challenge scope."""
    label = " ".join(label.strip().split())[:160]
    if not label:
        raise ProtocolError("identity label is required")
    root = (identity_dir or default_identity_dir(config_path)).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass

    host = urlparse(challenge.origin).hostname or "site"
    identity_id = f"local-{_slug(host)}-{secrets.token_hex(5)}"
    key = root / identity_id
    if key.exists() or Path(str(key) + ".pub").exists():
        raise SSHSIGError("generated identity path already exists")

    comment = f"Ident identity for {challenge.origin}"
    try:
        result = subprocess.run(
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
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError as exc:
        raise SSHSIGError("OpenSSH ssh-keygen is required to create an identity") from exc
    if result.returncode != 0:
        raise SSHSIGError(result.stderr.strip() or "ssh-keygen could not create the identity")
    try:
        os.chmod(key, 0o600)
        os.chmod(Path(str(key) + ".pub"), 0o644)
        save_identity(
            path=config_path,
            identity_id=identity_id,
            label=label,
            key=key,
            origin=challenge.origin,
            namespace=challenge.namespace,
            action=challenge.action,
        )
        notice = root / "README.txt"
        if not notice.exists():
            notice.write_text(
                "Ident local identities\n\n"
                "Private files in this directory prove control of website principals.\n"
                "Back them up securely. Anyone who obtains a private file can authenticate\n"
                "as that principal. Deleting the only copy may permanently lose access.\n",
                encoding="utf-8",
            )
            try:
                os.chmod(notice, 0o600)
            except OSError:
                pass
        fingerprint = fingerprint_for(key)
        return Identity(
            id=identity_id,
            label=label,
            key=key,
            origins=(challenge.origin,),
            namespaces=(challenge.namespace,),
            actions=(challenge.action,),
            source=f"generated locally: {key}",
            fingerprint=fingerprint,
        )
    except Exception:
        for path in (key, Path(str(key) + ".pub")):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        raise
