"""The small, transport-neutral Ident SSHSIG authentication protocol."""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Collection
from urllib.parse import parse_qs, quote, urlparse

DEFAULT_NAMESPACE = "ident-auth-v1"
DEFAULT_ACTION = "authenticate"
DEFAULT_SCHEME = "ident-ssh"
COMPATIBLE_SCHEMES = (DEFAULT_SCHEME, "org.mutualmind.ssh-sign")
BUNDLE_SCHEMA = "ident.challenge-bundle.v1"
PROOF_SCHEMA = "ident.sshsig-proof.v1"
MAX_URI_BYTES = 64_000
MAX_CLOCK_SKEW = 180
MAX_CHALLENGE_LIFETIME = 3_600


class ProtocolError(ValueError):
    """Malformed, expired, or disallowed protocol input."""


@dataclass(frozen=True)
class Challenge:
    id: str
    namespace: str
    action: str
    origin: str
    nonce: str
    issued_at: int
    expires_at: int
    message: str

    @property
    def bundle(self) -> str:
        raw = json.dumps(
            {
                "schema_version": BUNDLE_SCHEMA,
                "id": self.id,
                "message": self.message,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return b64url_encode(raw)

    def signing_uri(self, *, scheme: str = DEFAULT_SCHEME) -> str:
        return f"{scheme}:/v1?bundle={quote(self.bundle)}"


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:  # noqa: BLE001
        raise ProtocolError("invalid base64url value") from exc


def canonical_origin(value: str) -> str:
    parsed = urlparse(value)
    host = parsed.hostname or ""
    is_loopback = host in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback):
        raise ProtocolError("origin must use HTTPS, except for loopback development")
    if not host or parsed.username or parsed.password or parsed.path not in {"", "/"}:
        raise ProtocolError("malformed origin")
    if parsed.query or parsed.fragment:
        raise ProtocolError("origin must not contain query or fragment data")
    display_host = f"[{host}]" if ":" in host else host
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{display_host}{port}"


def issue_challenge(
    origin: str,
    *,
    namespace: str = DEFAULT_NAMESPACE,
    action: str = DEFAULT_ACTION,
    ttl: int = 300,
    now: int | None = None,
) -> Challenge:
    if not 30 <= int(ttl) <= MAX_CHALLENGE_LIFETIME:
        raise ProtocolError("challenge TTL must be between 30 and 3600 seconds")
    namespace = namespace.strip()
    action = action.strip()
    if not namespace or any(ch.isspace() for ch in namespace):
        raise ProtocolError("namespace must be a non-empty token")
    if not action or any(ch.isspace() for ch in action):
        raise ProtocolError("action must be a non-empty token")
    issued = int(time.time()) if now is None else int(now)
    challenge_id = f"auth_{secrets.token_urlsafe(18)}"
    nonce = secrets.token_urlsafe(32)
    origin = canonical_origin(origin)
    expires = issued + int(ttl)
    message = "\n".join(
        (
            namespace,
            f"action={action}",
            f"origin={origin}",
            f"challenge_id={challenge_id}",
            f"nonce={nonce}",
            f"issued_at={issued}",
            f"expires_at={expires}",
        )
    )
    return Challenge(
        challenge_id,
        namespace,
        action,
        origin,
        nonce,
        issued,
        expires,
        message,
    )


def _parse_message(
    challenge_id: str,
    message: str,
    *,
    now: int | None,
    accepted_namespaces: Collection[str] | None,
    accepted_actions: Collection[str] | None,
) -> Challenge:
    lines = message.splitlines()
    if not lines:
        raise ProtocolError("challenge has no SSHSIG namespace")
    namespace = lines[0]
    if accepted_namespaces is not None and namespace not in accepted_namespaces:
        raise ProtocolError("challenge uses a disallowed SSHSIG namespace")
    fields: dict[str, str] = {}
    for line in lines[1:]:
        if "=" not in line:
            raise ProtocolError("challenge contains a malformed field")
        name, value = line.split("=", 1)
        if not name or name in fields:
            raise ProtocolError("challenge contains duplicate or empty fields")
        fields[name] = value
    required = {"action", "origin", "challenge_id", "nonce", "issued_at", "expires_at"}
    if set(fields) != required:
        raise ProtocolError("challenge fields do not match Ident v1")
    action = fields["action"]
    if accepted_actions is not None and action not in accepted_actions:
        raise ProtocolError("challenge requests a disallowed action")
    if fields["challenge_id"] != challenge_id:
        raise ProtocolError("challenge identity does not match the signed message")
    if len(fields["nonce"]) < 32:
        raise ProtocolError("challenge nonce is too short")
    try:
        issued_at = int(fields["issued_at"])
        expires_at = int(fields["expires_at"])
    except ValueError as exc:
        raise ProtocolError("challenge time fields are invalid") from exc
    current = int(time.time()) if now is None else int(now)
    if issued_at > current + MAX_CLOCK_SKEW:
        raise ProtocolError("challenge appears to have been issued in the future")
    if expires_at <= current:
        raise ProtocolError("challenge has expired")
    if expires_at <= issued_at or expires_at - issued_at > MAX_CHALLENGE_LIFETIME:
        raise ProtocolError("challenge lifetime is outside the accepted range")
    return Challenge(
        challenge_id,
        namespace,
        action,
        canonical_origin(fields["origin"]),
        fields["nonce"],
        issued_at,
        expires_at,
        message,
    )


def parse_bundle(
    bundle: str,
    *,
    now: int | None = None,
    accepted_namespaces: Collection[str] | None = None,
    accepted_actions: Collection[str] | None = (DEFAULT_ACTION,),
) -> Challenge:
    try:
        payload = json.loads(b64url_decode(bundle).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("challenge bundle is not valid UTF-8 JSON") from exc
    if not isinstance(payload, dict):
        raise ProtocolError("challenge bundle must contain an object")
    challenge_id = payload.get("id")
    message = payload.get("message")
    if not isinstance(challenge_id, str) or not challenge_id.startswith("auth_"):
        raise ProtocolError("challenge bundle has no valid challenge identity")
    if not isinstance(message, str):
        raise ProtocolError("challenge bundle has no signing message")
    return _parse_message(
        challenge_id,
        message,
        now=now,
        accepted_namespaces=accepted_namespaces,
        accepted_actions=accepted_actions,
    )


def parse_signing_uri(
    uri: str,
    *,
    now: int | None = None,
    accepted_schemes: Collection[str] = COMPATIBLE_SCHEMES,
    accepted_namespaces: Collection[str] | None = None,
    accepted_actions: Collection[str] | None = (DEFAULT_ACTION,),
) -> Challenge:
    if len(uri.encode("utf-8")) > MAX_URI_BYTES:
        raise ProtocolError("signing URI is too large")
    parsed = urlparse(uri)
    if parsed.scheme not in accepted_schemes or parsed.path != "/v1":
        raise ProtocolError("unsupported Ident signing URI")
    values = parse_qs(parsed.query, keep_blank_values=False, strict_parsing=True)
    bundles = values.get("bundle", [])
    if len(bundles) != 1:
        raise ProtocolError("signing URI must contain exactly one challenge bundle")
    return parse_bundle(
        bundles[0],
        now=now,
        accepted_namespaces=accepted_namespaces,
        accepted_actions=accepted_actions,
    )
