"""Local discovery of SSH keypairs without exposing them to a website."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .sshsig import SSHSIGError, fingerprint_for, normalize_public_key


@dataclass(frozen=True)
class DiscoveredKey:
    """One locally usable SSH signing identity.

    ``key`` is normally the private-key path. It may be a ``.pub`` path when
    the corresponding private key is currently available through ssh-agent.
    """

    key: Path
    public_key: str
    fingerprint: str
    label: str
    source: str


def default_ssh_dir() -> Path:
    return Path(os.environ.get("IDENT_SSH_DIR", Path.home() / ".ssh")).expanduser()


def _agent_fingerprints() -> set[str]:
    if not os.environ.get("SSH_AUTH_SOCK"):
        return set()
    try:
        result = subprocess.run(
            ["ssh-add", "-L"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return set()
    if result.returncode != 0:
        return set()
    fingerprints: set[str] = set()
    for line in result.stdout.splitlines():
        if not line.strip() or line.startswith("The agent has no identities"):
            continue
        try:
            fingerprints.add(fingerprint_for(normalize_public_key(line)))
        except SSHSIGError:
            continue
    return fingerprints


def discover_ssh_keypairs(ssh_dir: Path | None = None) -> list[DiscoveredKey]:
    """Find usable keypairs represented by ``*.pub`` files under ``~/.ssh``.

    Discovery is entirely local. A key is included when either the matching
    private-key file exists or the public key is currently loaded in
    ``ssh-agent``. Certificates and malformed public keys are ignored.
    """

    root = (ssh_dir or default_ssh_dir()).expanduser()
    if not root.is_dir():
        return []
    agent_fingerprints = _agent_fingerprints()
    discovered: list[DiscoveredKey] = []
    seen: set[str] = set()

    for public_path in sorted(root.glob("*.pub"), key=lambda path: path.name.casefold()):
        if public_path.name.endswith("-cert.pub") or not public_path.is_file():
            continue
        private_path = Path(str(public_path)[:-4])
        try:
            line = next(
                line.strip()
                for line in public_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
            public_key = normalize_public_key(line)
            fingerprint = fingerprint_for(public_key)
        except (OSError, StopIteration, SSHSIGError, UnicodeError):
            continue
        if fingerprint in seen:
            continue

        if private_path.is_file():
            signing_path = private_path
            source = str(private_path)
        elif fingerprint in agent_fingerprints:
            signing_path = public_path
            source = f"ssh-agent via {public_path}"
        else:
            continue

        fields = line.split(maxsplit=2)
        comment = fields[2].strip() if len(fields) == 3 else ""
        filename = private_path.name
        label = f"{comment} ({filename})" if comment and comment != filename else filename
        discovered.append(
            DiscoveredKey(
                key=signing_path.resolve(),
                public_key=public_key,
                fingerprint=fingerprint,
                label=label,
                source=source,
            )
        )
        seen.add(fingerprint)

    return discovered
