"""
Symmetric encryption demo: AES, 3DES, Blowfish.

Same idea every time: one key locks AND unlocks the data.
This script encrypts the same message with all three ciphers so you can
compare key size, block size, and speed side by side.
"""

import time

from Crypto.Cipher import AES, DES3, Blowfish
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

PLAINTEXT = b"Privasi client invoice #4471 total RM 8,200 due 2026-09-01"


def run_cipher(name, cipher_module, key_size, block_size):
    key = get_random_bytes(key_size)
    iv = get_random_bytes(block_size)

    t0 = time.perf_counter()
    cipher_enc = cipher_module.new(key, cipher_module.MODE_CBC, iv)
    ciphertext = cipher_enc.encrypt(pad(PLAINTEXT, block_size))
    t1 = time.perf_counter()

    cipher_dec = cipher_module.new(key, cipher_module.MODE_CBC, iv)
    recovered = unpad(cipher_dec.decrypt(ciphertext), block_size)
    t2 = time.perf_counter()

    ok = recovered == PLAINTEXT

    print(f"--- {name} ---")
    print(f"key size:    {key_size * 8} bits")
    print(f"block size:  {block_size * 8} bits")
    print(f"key (hex):   {key.hex()}")
    print(f"iv (hex):    {iv.hex()}")
    print(f"ciphertext:  {ciphertext.hex()}")
    print(f"decrypted:   {recovered.decode()}")
    print(f"round-trip ok: {ok}")
    print(f"encrypt time: {(t1 - t0) * 1e6:.1f} us   decrypt time: {(t2 - t1) * 1e6:.1f} us")
    print()
    return ok


def run_wrong_iv_demo():
    block_size = 16
    key = get_random_bytes(32)
    real_iv = get_random_bytes(block_size)
    wrong_iv = get_random_bytes(block_size)

    ciphertext = AES.new(key, AES.MODE_CBC, real_iv).encrypt(pad(PLAINTEXT, block_size))

    print("--- Wrong IV demo (AES-256, same key, same ciphertext) ---")
    print(f"real iv:  {real_iv.hex()}")
    print(f"wrong iv: {wrong_iv.hex()}")
    print()

    wrong_plain = AES.new(key, AES.MODE_CBC, wrong_iv).decrypt(ciphertext)
    print("decrypted with WRONG iv, shown block by block:")
    for i in range(0, len(wrong_plain), block_size):
        block = wrong_plain[i:i + block_size]
        tag = "GARBAGE (this is the block IV protects)" if i == 0 else "clean plaintext"
        print(f"  block {i // block_size}: {block.decode('latin-1')!r}   <- {tag}")

    right_plain = unpad(AES.new(key, AES.MODE_CBC, real_iv).decrypt(ciphertext), block_size)
    print(f"\ndecrypted with CORRECT iv: {right_plain.decode()}")


if __name__ == "__main__":
    print(f"plaintext: {PLAINTEXT.decode()}\n")

    run_cipher("AES-256", AES, key_size=32, block_size=16)
    run_cipher("3DES", DES3, key_size=24, block_size=8)
    run_cipher("Blowfish-128", Blowfish, key_size=16, block_size=8)

    run_wrong_iv_demo()
