# security-learning-lab

Hands-on demos from working through security/pentesting concepts, using
aw-junaid/Hacking-Tools as a jumping-off point for what to learn next.

## Contents

- `symmetric_demo.py` -- AES-256 vs 3DES vs Blowfish encrypt/decrypt round
  trip, plus a demo showing what happens when you decrypt CBC-mode
  ciphertext with the wrong IV (only the first block breaks).

Run with:

```
pip install pycryptodome
python symmetric_demo.py
```
