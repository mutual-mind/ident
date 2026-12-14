#!/usr/bin/env bash
set -euo pipefail
APP="${1:?usage: install-macos.sh '/path/to/Ident SSH Signer.app'}"
DEST="${HOME}/Applications/Ident SSH Signer.app"
mkdir -p "${HOME}/Applications"
rm -rf "$DEST"
cp -R "$APP" "$DEST"
# Opening once registers the URL schemes with LaunchServices.
open "$DEST"
printf 'Installed %s\n' "$DEST"
