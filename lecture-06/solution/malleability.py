"""第 6 讲参考答案。"""
import hashlib
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "ecdsa", Path(__file__).resolve().parents[2] / "lecture-04" / "solution" / "ecdsa.py")
ecdsa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecdsa)
ecc = ecdsa.ecc

TOY = ecdsa.TOY
SECP256K1 = ecdsa.SECP256K1


def twin(r, s, v, curve=SECP256K1):
    n = curve[1]
    return (r, n - s, 55 - v)


def is_low_s(s, curve=SECP256K1):
    return s <= curve[1] // 2


def safe_recover(z, r, s, v, curve=SECP256K1):
    p, n, G = curve
    if v not in (27, 28):
        return None
    if not (1 <= r <= n - 1 and 1 <= s <= n - 1):
        return None
    if not is_low_s(s, curve):
        return None
    try:
        Q = ecdsa.recover_pubkey(z, r, s, v - 27, curve)
    except ValueError:
        return None
    return Q            # 无穷远点本身就是 None


def order_hash(order, curve=SECP256K1):
    return int.from_bytes(hashlib.sha256(order).digest(), "big") % curve[1]


def ecrecover_like(z, r, s, v, curve=SECP256K1):
    p, n, G = curve
    if v not in (27, 28) or not (1 <= r < n and 1 <= s < n):
        return None
    try:
        return ecdsa.recover_pubkey(z, r, s, v - 27, curve)
    except ValueError:
        return None


class Vault:
    def __init__(self, signer, curve=SECP256K1):
        self.signer = signer
        self.curve = curve
        self.used = set()
        self.paid = []

    def claim(self, order, sig):
        r, s, v = sig
        Q = ecrecover_like(order_hash(order, self.curve), r, s, v, self.curve)
        if Q is None or Q != self.signer:
            return False
        if sig in self.used:
            return False
        self.used.add(sig)
        self.paid.append(order)
        return True


def replay(order, sig, curve=SECP256K1):
    r, s, v = sig
    return twin(r, s, v, curve)


class FixedVault(Vault):
    def claim(self, order, sig):
        r, s, v = sig
        z = order_hash(order, self.curve)
        Q = safe_recover(z, r, s, v, self.curve)
        if Q is None or Q != self.signer:
            return False
        if z in self.used:
            return False
        self.used.add(z)
        self.paid.append(order)
        return True
