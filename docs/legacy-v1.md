# Legacy Ident 1.x

The original Ident experiment signed short challenge strings with an RSA
private-key operation through `openssl rsautl`, concatenating a base64 public
key after a colon. It established the central idea:

```text
random challenge + private-key proof + supplied public key = passwordless user
```

That construction is retained in Git history and for historical data
recognition only. It is not suitable for new website login because:

- `openssl rsautl` is deprecated;
- shell interpolation made robust input handling difficult;
- the proof did not bind origin, action, expiry, or a protocol namespace;
- RSA-only assumptions excluded ordinary Ed25519 SSH identities.

Ident 2 uses OpenSSH SSHSIG and a structured, origin-bound one-time challenge.
The old manifest-signing utilities remain available from repository history.
