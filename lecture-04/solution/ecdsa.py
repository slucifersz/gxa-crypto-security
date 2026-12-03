"""第 4 讲参考答案。"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "ecc", Path(__file__).resolve().parents[2] / "lecture-01" / "solution" / "ecc.py")
ecc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecc)

TOY = (43, 31, (2, 12))
SECP256K1 = (ecc.P, ecc.N, ecc.G)


def lift_x(x, parity, p):
    y = pow((x ** 3 + 7) % p, (p + 1) // 4, p)
    if (y * y - x ** 3 - 7) % p:
        raise ValueError("x 不在曲线上")
    if y % 2 != parity:
        y = p - y
    return (x, y)


def sign(d, z, k, curve=SECP256K1):
    p, n, G = curve
    R = ecc.mul(k, G, p)
    r = R[0] % n
    s = ecc.inv(k, n) * (z + r * d) % n
    if r == 0 or s == 0:
        raise ValueError("r 或 s 为 0，换一个 k")
    return r, s


def verify(Q, z, r, s, curve=SECP256K1):
    p, n, G = curve
    if not (1 <= r < n and 1 <= s < n):
        return False
    w = ecc.inv(s, n)
    X = ecc.add(ecc.mul(z * w % n, G, p), ecc.mul(r * w % n, Q, p), p)
    return X is not None and X[0] % n == r


def recover_key(z1, r1, s1, z2, r2, s2, curve=SECP256K1):
    p, n, G = curve
    if r1 != r2:
        raise ValueError("r 不同，不是同一个 k")
    if (s1 - s2) % n == 0:
        raise ValueError("s1 = s2，没有新信息")
    k = (z1 - z2) * ecc.inv((s1 - s2) % n, n) % n
    return (s1 * k - z1) * ecc.inv(r1, n) % n


def recover_pubkey(z, r, s, v, curve=SECP256K1):
    p, n, G = curve
    R = lift_x(r, v, p)
    sR = ecc.mul(s, R, p)
    minus_zG = ecc.mul((-z) % n, G, p)
    return ecc.mul(ecc.inv(r, n), ecc.add(sR, minus_zG, p), p)
