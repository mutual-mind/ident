# Ident

**Passwordless website authentication with an SSH keypair you already control.**

Ident lets a website issue a short-lived, origin-bound challenge. A local
signer shows the relying origin and selected identity, asks for approval, and
creates an OpenSSH SSHSIG proof. The website verifies the proof and uses the
public-key fingerprint as a stable pseudonymous principal.

```text
website challenge
→ local origin/identity review
→ SSHSIG with the user's private key
→ public key + one-time proof
→ website verification
```

No password, identity provider, browser extension, public-key registry, or
central Ident service is required.

Ident began in 2020 as a small `~/.ssh/id_rsa` challenge-response experiment.
Version 2 replaces the deprecated `openssl rsautl` construction with OpenSSH
SSHSIG, binds requests to an HTTPS origin/action/namespace/expiry, and adds a
cross-platform desktop signer.

## Security model

Ident proves **control of a key**, not civil identity, trust, reputation, or
authorization. A site may optionally bind the same principal to a passkey,
OIDC identity, domain publication, email endpoint, or relationship grant.
Those are separate layers.

A challenge contains:

```text
ident-auth-v1
action=authenticate
origin=https://example.com
challenge_id=auth_...
nonce=...
issued_at=...
expires_at=...
```

The SSHSIG namespace is the first line. Sites should use a namespace they
control (for example `example.com-login-v1`) so signatures cannot be reused as
proofs for another protocol.

The server **must** store each challenge and atomically consume it once. Ident
verifies the cryptography; replay prevention remains a relying-party state
transition.

## Install

Prerequisite: OpenSSH `ssh-keygen` on `PATH`. It is included with contemporary
Linux, macOS, and Windows installations.

```bash
python -m pip install .
```

For development:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[test,build]'
pytest
```

## Website-side integration

Issue a challenge:

```python
from ident import issue_challenge

challenge = issue_challenge(
    "https://example.com",
    namespace="example.com-login-v1",
)

# Persist challenge.id, challenge.message, expiry, and unused state.
response = {
    "id": challenge.id,
    "message": challenge.message,
    "bundle": challenge.bundle,
    "signing_uri": challenge.signing_uri(),
}
```

The browser may render the URI as an external-application link:

```html
<a href="ident-ssh:/v1?bundle=...">Sign with SSH key</a>
```

Verify the returned JSON proof against the exact stored challenge:

```python
from ident import parse_bundle, verify_proof

challenge = parse_bundle(
    stored_bundle,
    accepted_namespaces={"example.com-login-v1"},
)
fingerprint = verify_proof(challenge, submitted_proof)

# In one transaction:
#   reject if used/expired
#   mark challenge used by fingerprint
#   create or recover principal `ssh:<fingerprint>`
```

See [the protocol specification](docs/protocol.md) and
[website integration checklist](docs/website-integration.md).

## Terminal use

```bash
ident issue \
  --origin https://example.com \
  --namespace example.com-login-v1

ident sign --bundle '<bundle>' --key ~/.ssh/id_ed25519 > proof.json

ident verify --bundle '<bundle>' --proof proof.json
```

## Desktop signer

### No SSH key yet

When no configured or discoverable SSH identity is available, the graphical signer can create a local Ed25519 identity. It shows the exact origin and storage directory first, asks for a local label, stores the private key under Ident's protected configuration directory, and immediately continues through the normal approval/response flow. The key is scoped locally to that origin × namespace × action. It has no separate passphrase in this first convenience mode, so the operating-system account and filesystem protect it; back it up securely because possession of the file controls the resulting website principal.


When several identities are usable, the first permitted identity is visibly selected. Double-click it, press Enter, or choose OK; selecting another row changes what OK will use.

Configure one origin-scoped identity:

```bash
ident-ssh-signer --configure \
  personal \
  "My personal identity" \
  ~/.ssh/id_ed25519 \
  https://example.com \
  example.com-login-v1 \
  authenticate
```

Install the `ident-ssh:` URI handler on Linux or Windows:

```bash
ident-ssh-signer --install-handler
```

For many existing SSH users, this is sufficient: the signer will discover
keypairs under `~/.ssh` and ask which one to use. Explicit configuration is
still useful for pinning a friendly label and restricting a key to one
origin/namespace/action.

Then a website link opens the local signer. The signer permits a configured key only when its policy explicitly matches all three coordinates:

```text
origin × SSHSIG namespace × action
```

It also discovers usable keypairs represented by `*.pub` files under
`~/.ssh`. Discovery happens entirely on the local machine: filenames,
comments, and the set of available keys are never sent to the website. When
more than one configured or discovered identity is usable, the signer asks
which one to use and displays each SHA-256 fingerprint. A discovered key is
used for that one approval; it is not silently remembered as an origin binding.

It shows the origin, action, namespace, label, and SHA-256 fingerprint before
signing. Approval and response remain in one window: **Yes** transforms the
origin/identity review into a selected response field with **Copy** and
**Cancel**. Copy writes the response to the clipboard and closes the window;
the selected literal remains manually copyable if clipboard integration fails.

### Linux

The Python installer writes a FreeDesktop URI-handler entry. Release builds
also contain a standalone executable. Wayland uses `wl-copy`; X11 falls back
to `xsel` or `xclip`.

### Windows

`--install-handler` registers `ident-ssh` under the current user's
`HKCU\\Software\\Classes`. A standalone `.exe` is produced by release CI.

### macOS

Release CI produces an application bundle whose `Info.plist` declares the
`ident-ssh` URL scheme. The command-line package remains usable without the
scheme handler.

## Cross-platform builds

A tagged release builds:

- Linux x86-64 standalone signer;
- Windows x86-64 `.exe`;
- macOS application bundle.

The build workflow is under `.github/workflows/release.yml`. The artifacts are
unsigned research builds until platform signing/notarization is configured.

## Compatibility

The signer accepts both:

```text
ident-ssh:/v1
org.mutualmind.ssh-sign:/v1
```

and can sign any explicitly configured namespace, including the early
`mutual-mind-auth-v1` deployment.

The old Ident 1.x RSA message-recovery format is not used for new login. Its
historical verifier is retained only behind the optional `legacy` dependency;
see [Legacy v1](docs/legacy-v1.md).

## License

MIT.
