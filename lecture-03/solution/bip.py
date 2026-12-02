"""第 3 讲参考答案。"""
import hashlib
import hmac
import importlib.util
import unicodedata
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "ecc", Path(__file__).resolve().parents[2] / "lecture-01" / "solution" / "ecc.py")
ecc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecc)

HARDENED = 2**31


def compressed_pubkey(k):
    x, y = ecc.mul(k, ecc.G, ecc.P)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def mnemonic_to_seed(mnemonic, passphrase=""):
    password = unicodedata.normalize("NFKD", mnemonic).encode("utf-8")
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", password, salt, 2048)


def ckd_priv(k, c, i):
    if i >= HARDENED:
        data = b"\x00" + k.to_bytes(32, "big") + i.to_bytes(4, "big")
    else:
        data = compressed_pubkey(k) + i.to_bytes(4, "big")
    I = hmac.new(c, data, hashlib.sha512).digest()
    IL, IR = int.from_bytes(I[:32], "big"), I[32:]
    # IL ≥ n 或结果为 0 的概率约 2⁻¹²⁷，BIP-32 规定这时跳到下一个编号，这里从略
    return (IL + k) % ecc.N, IR


def derive_path(seed, path):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(I[:32], "big"), I[32:]
    parts = path.split("/")
    assert parts[0] == "m"
    for p in parts[1:]:
        if p[-1] in "'hH":
            i = int(p[:-1]) + HARDENED
        else:
            i = int(p)
        k, c = ckd_priv(k, c, i)
    return k, c


def recover_parent(K_par, c_par, k_child, i):
    if i >= HARDENED:
        raise ValueError("硬化编号的 HMAC 输入含父私钥，只有公钥算不出 IL")
    I = hmac.new(c_par, K_par + i.to_bytes(4, "big"), hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], "big")
    return (k_child - IL) % ecc.N
