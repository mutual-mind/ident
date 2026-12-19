# Changelog

## 2.2.0

- offer local Ed25519 identity creation when no usable SSH key exists;
- scope generated identities to the exact origin, SSHSIG namespace, and action;
- store generated private keys under Ident's mode-0700 configuration directory with mode 0600;
- show the storage and recovery boundary before creation, then continue through the ordinary origin/fingerprint approval flow;
- write a local recovery notice without exposing the key or key inventory to the website.

## 2.1.3

- keep approval and response in one graphical window;
- transform Yes/No into a selected response with Copy/Cancel after signing;
- copy only when Copy is pressed, while leaving the response manually selectable;
- retain the existing terminal and headless confirmation paths.

## 2.1.2

- preselect the first permitted identity in graphical key choosers;
- accept an identity by double-click, Enter, or the OK button in list-based choosers;
- prefer a compact native list chooser on Linux, with KDE and Tk fallbacks.

## 2.1.1

- display the generated authentication response in a selected native text field;
- keep the response copied to the clipboard while preserving a visible manual-copy path;
- emit compact one-line proof JSON suitable for the two-field website interface.

## 2.1.0

- discover usable SSH keypairs represented under `~/.ssh`;
- let the signer choose among configured and discovered identities locally;
- support signing without a pre-existing Ident configuration file;
- keep every discovered key and filename private to the local broker.

## 2.0.1

- use native `kdialog` approval and notification on KDE/Wayland systems;
- return clean signer errors from installed console entry points instead of tracebacks.

## 2.0.0

- replace deprecated RSA message recovery with OpenSSH SSHSIG;
- bind challenges to an HTTPS origin, protocol namespace, action, nonce, and expiry;
- add a generic `ident-ssh:` desktop signing broker;
- scope local identities by origin × namespace × action;
- support Linux, Windows, and macOS release builds;
- expose Python APIs and CLI commands for challenge issue, proof generation, and verification;
- retain the 1.x scripts under `legacy/v1/` for historical reference.

## 1.0.3

Historical RSA challenge-response and manifest-signing implementation.
