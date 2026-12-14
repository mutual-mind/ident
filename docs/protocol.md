# Ident SSHSIG authentication protocol v1

## Purpose

Ident authenticates control of an SSH key to an HTTPS relying party without a
password or central identity provider.

It does not define civil identity, authorization, relationship depth,
reputation, recovery policy, or notification transport.

## Challenge

The relying party creates a cryptographically random challenge ID and nonce,
then stores the challenge as unused. The exact UTF-8 message is:

```text
<namespace>
action=<action>
origin=<canonical HTTPS origin>
challenge_id=<opaque identifier>
nonce=<high-entropy random value>
issued_at=<Unix seconds>
expires_at=<Unix seconds>
```

Requirements:

- namespace is controlled by the relying protocol;
- origin is HTTPS, except explicit loopback development;
- challenge ID and nonce are unpredictable;
- lifetime is short, normally 300 s and never above 3600 s;
- every field occurs exactly once;
- the server stores the exact message rather than reconstructing it later.

The bundle is base64url JSON:

```json
{
  "schema_version": "ident.challenge-bundle.v1",
  "id": "auth_...",
  "message": "...exact UTF-8 message..."
}
```

## Local approval and signature

The desktop signer parses and validates the bundle before selecting a key. An
identity is eligible only when its local configuration permits the exact:

```text
origin × namespace × action
```

The user is shown those values plus the identity label and SSH SHA-256
fingerprint.

The signature is produced by:

```text
ssh-keygen -Y sign -f <key> -n <namespace>
```

## Proof

```json
{
  "schema_version": "ident.sshsig-proof.v1",
  "challenge_id": "auth_...",
  "namespace": "example.com-login-v1",
  "public_key": "ssh-ed25519 AAAA...",
  "signature": "-----BEGIN SSH SIGNATURE-----\n..."
}
```

The private key is never transmitted.

## Verification

The relying party:

1. loads the exact stored challenge by ID;
2. rejects missing, used, expired, wrong-origin, wrong-action, or
   wrong-namespace challenges;
3. verifies the SSHSIG over the exact stored message using the submitted public
   key and namespace;
4. derives the OpenSSH SHA-256 fingerprint;
5. atomically marks the challenge consumed by that fingerprint;
6. creates or recovers the corresponding principal.

The consumption transition must be atomic. Cryptographic validity alone does
not prevent replay.

## Principal identifier

A conventional local principal identifier is:

```text
ssh:SHA256:<OpenSSH fingerprint>
```

A site may use another stable internal ID and attach the SSH fingerprint as a
credential. This is preferable when a principal can rotate keys or bind
multiple credentials.

## Privacy

Reusing one SSH key across sites creates a correlatable identifier. Public
beings may choose that intentionally. Others should use service- or
relationship-specific keys. Ident imposes neither choice.
