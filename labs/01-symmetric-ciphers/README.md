# Lab 01 — Symmetric ciphers: AES vs 3DES vs Blowfish

```
python symmetric_demo.py
```

- Encrypts the same message with AES-256, 3DES and Blowfish in CBC mode and compares
  key size, block size and speed.
- **Wrong-IV demo:** decrypting CBC ciphertext with the wrong IV breaks only the
  *first* block. Every later block uses the previous ciphertext block as its "IV".

## Takeaways

- 3DES and Blowfish have 64-bit blocks, which makes them vulnerable to birthday attacks
  after ~32 GB under one key (Sweet32, CVE-2016-2183). Use AES.
- CBC decryption of each block depends only on the key, that block and the previous
  ciphertext block. An attacker who controls the previous block controls the XOR
  applied to the plaintext. That is the core idea behind [Lab 02](../02-cbc-padding-oracle/).
- CBC on its own gives **confidentiality only**, not integrity.
