# Website integration checklist

## Required

- HTTPS origin, except loopback development.
- Relying-party-specific SSHSIG namespace.
- At least 256 bits of nonce entropy.
- Short expiry.
- Exact challenge-message persistence.
- Atomic one-time consumption.
- Origin and action validation before signature verification.
- Constant access policy regardless of whether a fingerprint already exists,
  to avoid exposing an account directory.
- Rate limits on challenge issue and proof submission.
- Session cookies with `Secure`, `HttpOnly`, and an appropriate `SameSite`
  policy.

## Recommended

- Display the expected origin and fingerprint again after login.
- Let one principal bind several credentials rather than making the first SSH
  fingerprint the permanent ontology of the being.
- Keep authentication separate from authorization.
- Provide key revocation, rotation, and recovery.
- Do not silently merge principals by email address or display name.
- Offer an inspectable terminal path alongside the desktop broker.

## Browser flow

1. Fetch a challenge from the site.
2. Link to `ident-ssh:/v1?bundle=...`.
3. Local signer validates and signs.
4. Proof is copied to the clipboard.
5. User pastes proof into the browser and submits.
6. Site verifies and issues its own session.

The explicit paste is intentional in v1: the signer has no browser cookies and
does not operate a localhost callback server. A later browser extension may
provide a narrower direct return channel without changing the protocol.

## Local key discovery

The desktop signer may discover keypairs from the user's `~/.ssh` directory.
This is a local usability feature, not a website API. The relying party never
receives a key inventory; it receives only the one public key selected for the
current proof. Sites must not infer that a selected key is the user's only or
primary identity.
