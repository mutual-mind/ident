#!/usr/bin/env bash
set -euo pipefail
python3 -m pip install --user "${1:-.}"
"${HOME}/.local/bin/ident-ssh-signer" --install-handler
printf 'Installed Ident SSH Signer and registered ident-ssh: for %s\n' "$USER"
