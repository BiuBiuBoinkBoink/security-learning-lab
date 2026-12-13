import pytest
from Crypto.Cipher import AES, DES3, Blowfish
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

import symmetric_demo


@pytest.mark.parametrize(
    "module,key_size,block_size",
    [(AES, 32, 16), (DES3, 24, 8), (Blowfish, 16, 8)],
)
def test_round_trip(module, key_size, block_size, capsys):
    assert symmetric_demo.run_cipher("t", module, key_size, block_size) is True


def test_wrong_iv_only_breaks_first_block():
    key, iv, wrong_iv = get_random_bytes(32), get_random_bytes(16), get_random_bytes(16)
    padded = pad(symmetric_demo.PLAINTEXT, 16)
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(padded)
    out = AES.new(key, AES.MODE_CBC, wrong_iv).decrypt(ct)
    assert out[:16] != padded[:16]
    assert out[16:] == padded[16:]
