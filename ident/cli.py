"""Command-line interface for website integrators and SSH-key holders."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .protocol import DEFAULT_ACTION, DEFAULT_NAMESPACE, issue_challenge, parse_bundle
from .signer import main as signer_main
from .sshsig import SSHSIGError, create_proof, verify_proof


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ident")
    sub = parser.add_subparsers(dest="command", required=True)

    issue = sub.add_parser("issue", help="issue an origin-bound one-time challenge")
    issue.add_argument("--origin", required=True)
    issue.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    issue.add_argument("--action", default=DEFAULT_ACTION)
    issue.add_argument("--ttl", type=int, default=300)

    sign = sub.add_parser("sign", help="sign a challenge bundle from a terminal")
    sign.add_argument("--bundle", required=True)
    sign.add_argument("--key", type=Path, required=True)

    verify = sub.add_parser("verify", help="verify a proof against the exact challenge bundle")
    verify.add_argument("--bundle", required=True)
    verify.add_argument("--proof", type=Path, required=True)

    signer = sub.add_parser("signer", help="run or configure the desktop signer")
    signer.add_argument("args", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    if args.command == "issue":
        challenge = issue_challenge(
            args.origin,
            namespace=args.namespace,
            action=args.action,
            ttl=args.ttl,
        )
        print(
            json.dumps(
                {
                    "schema_version": "ident.challenge.v1",
                    "id": challenge.id,
                    "message": challenge.message,
                    "bundle": challenge.bundle,
                    "signing_uri": challenge.signing_uri(),
                    "expires_at": challenge.expires_at,
                },
                indent=2,
            )
        )
        return 0
    if args.command == "sign":
        challenge = parse_bundle(args.bundle, accepted_namespaces=None)
        print(json.dumps(create_proof(challenge, args.key), indent=2))
        return 0
    if args.command == "verify":
        challenge = parse_bundle(args.bundle, accepted_namespaces=None)
        proof = json.loads(args.proof.read_text(encoding="utf-8"))
        print(json.dumps({"valid": True, "fingerprint": verify_proof(challenge, proof)}, indent=2))
        return 0
    if args.command == "signer":
        return signer_main(args.args)
    raise SSHSIGError("unreachable command")


if __name__ == "__main__":
    raise SystemExit(main())
