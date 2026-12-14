from __future__ import annotations

import time

import pytest

from ident.protocol import ProtocolError, issue_challenge, parse_bundle, parse_signing_uri


def test_issue_parse_and_uri_round_trip() -> None:
    challenge = issue_challenge(
        "https://login.example",
        namespace="example-login-v1",
        action="authenticate",
        ttl=300,
        now=1_800_000_000,
    )
    parsed = parse_bundle(
        challenge.bundle,
        now=1_800_000_001,
        accepted_namespaces={"example-login-v1"},
    )
    assert parsed == challenge
    assert parse_signing_uri(
        challenge.signing_uri(),
        now=1_800_000_001,
        accepted_namespaces={"example-login-v1"},
    ) == challenge


def test_expiry_origin_and_namespace_are_enforced() -> None:
    challenge = issue_challenge(
        "https://login.example",
        namespace="example-login-v1",
        now=int(time.time()) - 600,
    )
    with pytest.raises(ProtocolError, match="expired"):
        parse_bundle(challenge.bundle)
    with pytest.raises(ProtocolError, match="HTTPS"):
        issue_challenge("http://login.example")
    with pytest.raises(ProtocolError, match="namespace"):
        parse_bundle(
            issue_challenge("https://login.example", namespace="other-v1").bundle,
            accepted_namespaces={"example-login-v1"},
        )


def test_ipv6_loopback_origin_is_canonicalized() -> None:
    challenge = issue_challenge("http://[::1]:8817")
    assert challenge.origin == "http://[::1]:8817"
