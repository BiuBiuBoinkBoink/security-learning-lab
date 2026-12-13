# Lab 05 — JWT forgery: `alg:none` and weak-secret cracking

**Goal:** forge an admin session token two different ways against a
misconfigured JWT auth server, then show the hardened server rejecting both.
JWTs are built and verified by hand from the standard library, so the attack
surface is visible. All offline, deterministic.

```
python demo.py
```

## A JWT in one line

```
base64url(header) . base64url(payload) . base64url(signature)
```

For HS256 the signature is `HMAC-SHA256(secret, "header.payload")`. The server
is supposed to recompute that and compare. Both attacks target *how* servers
get that comparison wrong.

## Attack 1 — `alg: none`

The spec defines a `none` algorithm for unsigned tokens. If the server reads
the algorithm **from the token's own header** and acts on it, an attacker just:

1. decodes the token (no secret needed — it's only base64),
2. edits the claims (`"role":"user"` → `"role":"admin"`),
3. sets `"alg":"none"` and drops the signature (empty third segment),
4. sends it back.

`VulnerableServer.verify` sees `alg:none` and returns the claims unchecked →
instant admin. The forged token ends in a bare `.` with nothing after it.

**Fix:** the server decides the algorithm, not the token. `SecureServer`
rejects anything whose header isn't exactly `HS256`.

## Attack 2 — crack the weak secret, then forge

If the HMAC secret is a guessable string, the signature is no protection.
Signing is offline, so an attacker re-signs a captured token with each word in
a list until the signature matches — that reveals the secret. Here it's
`s3cr3t`, found in a 10-word list; real attacks run `rockyou.txt` through
hashcat (mode 16500) at millions of guesses per second.

With the secret known, the attacker mints a **correctly signed** admin token.
No server-side bug is even required — the token is genuinely valid.

**Fix:** a long, random secret (`SecureServer` uses 256 bits from
`secrets.token_bytes`). The same wordlist attack against its tokens returns
`None`. Store the secret in a secret manager, not in code or a repo.

## What the demo proves

| | Vulnerable server | Secure server |
|---|---|---|
| `alg:none` forgery | **accepted** (admin) | rejected — alg not allowed |
| weak-secret forgery | **accepted** (admin) | n/a — secret isn't weak |
| wordlist crack | secret recovered | not found |

## The secure checklist (`auth_server.py:SecureServer`)

1. **Pin the algorithm** server-side — never trust the header's `alg` (kills `alg:none` and RS256→HS256 confusion).
2. **Strong random secret**, from a secret store, rotated.
3. **Constant-time signature compare** (`hmac.compare_digest`) — don't leak via timing.
4. **Enforce `exp`** — the vulnerable server never checks expiry; the secure one does.

## Real-world references

- CVE-2015-9235 and a wave of library bugs that accepted `alg:none`.
- The RS256→HS256 "algorithm confusion" class (verify with a key the server thinks is public, but as an HMAC secret).
- OWASP: *Broken Authentication* / JWT testing guide.

## Ties to the rest of the repo

- **Lab 03** used a bearer token for its LLM API. This lab is what happens when
  that token is a JWT and the verification is sloppy — the auth you added in
  Lab 03 is only as strong as how you check it.
