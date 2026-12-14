"""Compatibility with ident 1.x RSA message-recovery proofs.

This format is retained only for verifying historical material. New website
authentication must use SSHSIG through :mod:`ident.protocol` and
:mod:`ident.sshsig`.
"""

from __future__ import annotations

import base64
import hashlib


def verify(challenge_response: str) -> dict:
    try:
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as exc:
        raise RuntimeError("install ident[legacy] to verify ident 1.x proofs") from exc
    try:
        signature_b64, public_b64 = challenge_response.split(":", 1)
        public_line = base64.b64decode(public_b64)
        key = serialization.load_ssh_public_key(public_line, default_backend())
        # ident 1.x used raw RSA private-key operation (PKCS#1 v1.5 block type 1)
        # and recovered a short message. Cryptography intentionally exposes
        # signature verification, not arbitrary public-key recovery, so retain
        # this API only as an explicit unsupported marker rather than invoking
        # deprecated openssl rsautl through a shell.
        raw = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        fingerprint = base64.b64encode(hashlib.sha256(base64.b64decode(raw.split()[1])).digest())
        return {
            "success": False,
            "status": "Legacy proof parsed but message recovery is no longer enabled.",
            "recovered_challenge_message": "UNKNOWN",
            "key": {"fingerprint": fingerprint, "public_key": public_line},
            "signature": base64.b64decode(signature_b64),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "success": False,
            "status": "Legacy verification failed.",
            "error": repr(exc),
            "recovered_challenge_message": "UNKNOWN",
        }
