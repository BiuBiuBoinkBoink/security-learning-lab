# Lab 02 — CBC padding oracle attack

**Goal:** decrypt an AES-CBC token without the key, using only a server that
reveals whether the padding was valid, and then show why authenticated
encryption (AES-GCM) shuts the attack down.

```
python padding_oracle.py
```

## The setup

The server issues an encrypted session token (`IV || AES-128-CBC(PKCS#7(token))`).
When the token comes back, the server decrypts it, and *something* differs
depending on whether the padding was valid: an error message, a 500 vs 403, or
a timing difference. That difference is the **oracle**: one bit per request.

## Why one bit is enough

CBC decryption of block `C[i]` is:

```
P[i] = D_k(C[i]) XOR C[i-1]
```

The attacker can't compute `D_k(C[i])` (call it the *intermediate* value `I`),
but does control `C[i-1]`. So:

1. Send `forged_prev || C[i]`, trying all 256 values of the last byte of `forged_prev`.
2. When the server says "padding OK", the last plaintext byte was almost certainly `0x01`.
   So `I[15] = guess XOR 0x01`.
3. Set the last byte so it decrypts to `0x02`, then brute-force byte 14 until the
   padding `\x02\x02` is valid. Repeat until all 16 bytes of `I` are known.
4. Real plaintext = `I XOR real C[i-1]`. Repeat for every block.

Cost: at most 256 queries per byte, ~128 on average. The demo recovers a 54-byte
token in roughly 7–8k queries in under a second.

### The edge case most write-ups skip

On the first byte, a "valid" answer could also come from the plaintext happening
to end in `\x02\x02` (or `\x03\x03\x03`...). `recover_block` checks this by
changing the second-to-last byte and asking again: a genuine `\x01` stays valid,
a lucky `\x02\x02` does not. `tests/test_padding_oracle.py` covers this case.

## The fix

| Mitigation | Effect |
|---|---|
| **AEAD (AES-GCM, ChaCha20-Poly1305)** | Tampered ciphertext fails the auth tag before any padding is checked. No oracle. ✅ What `FixedServer` does. |
| Encrypt-then-MAC (CBC + HMAC over IV‖ciphertext) | Same effect if the MAC is checked first, in constant time. |
| Identical error responses | Necessary but not enough on its own: timing differences can still leak (see Lucky Thirteen). |

In part 2 of the demo the same attack code runs against `FixedServer`. Every
forged token is rejected, the oracle never says "yes", and the attack gives up
after 256 queries.

## Real-world history

- **2002** — Serge Vaudenay publishes the attack against CBC padding in SSL/IPsec/WTLS.
- **2010** — ASP.NET padding oracle (CVE-2010-3332, MS10-070) let attackers decrypt
  ViewState and download `web.config`.
- **2013** — Lucky Thirteen: a *timing* padding oracle in TLS CBC suites.
- **2014** — POODLE (CVE-2014-3566): a padding oracle in SSL 3.0, which pushed the web off SSLv3.
- TLS 1.3 removed CBC cipher suites entirely. Only AEAD ciphers remain.

## What I'd explore next

- Use the same oracle to **encrypt** arbitrary plaintext (forge `role=admin` tokens) by
  working backwards from a chosen final block.
- Turn the in-process oracle into a small Flask app and attack it over HTTP, then make
  the oracle timing-only.
