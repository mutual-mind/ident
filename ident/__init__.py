"""Ident: passwordless website authentication with existing SSH keypairs."""

from __future__ import annotations

import warnings

from .discovery import DiscoveredKey, discover_ssh_keypairs
from .protocol import (
    Challenge,
    ProtocolError,
    canonical_origin,
    issue_challenge,
    parse_bundle,
    parse_signing_uri,
)
from .sshsig import SSHSIGError, create_proof, fingerprint_for, verify_proof

__version__ = "2.1.0"


def verify(challenge_response: str) -> dict:
    warnings.warn(
        "ident.verify() is the legacy 1.x format; use verify_proof() for SSHSIG",
        DeprecationWarning,
        stacklevel=2,
    )
    from .legacy import verify as legacy_verify
    return legacy_verify(challenge_response)


def sign(_challenge_message: str):
    raise RuntimeError(
        "ident.sign() used deprecated openssl rsautl. Use issue_challenge() and create_proof()."
    )


__all__ = [
    "Challenge",
    "DiscoveredKey",
    "ProtocolError",
    "SSHSIGError",
    "canonical_origin",
    "create_proof",
    "discover_ssh_keypairs",
    "fingerprint_for",
    "issue_challenge",
    "parse_bundle",
    "parse_signing_uri",
    "verify_proof",
]
