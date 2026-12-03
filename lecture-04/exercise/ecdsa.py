"""第 4 讲练习：把每个 raise NotImplementedError 换成你的代码。

判分：uv run pytest lecture-04/tests

只在本仓库给出的测试数据上练习，不要拿别人的签名试。
"""
import importlib.util
from pathlib import Path

# 要用第 1 讲你自己写的 inv(a, p)、add(A, B, p)、mul(k, A, p)
_spec = importlib.util.spec_from_file_location(
    "ecc", Path(__file__).resolve().parents[2] / "lecture-01" / "exercise" / "ecc.py")
ecc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecc)

# 曲线写成 (p, n, G)：模数 p、阶 n、起点 G。方程都是 y² = x³ + 7。
TOY = (43, 31, (2, 12))              # 讲解里手算用的小曲线，阶 31 是质数
SECP256K1 = (ecc.P, ecc.N, ecc.G)    # 真实曲线


def lift_x(x, parity, p):
    """已经写好：已知横坐标 x，取纵坐标奇偶为 parity（0 偶 1 奇）的那个点。

    只适用于 p ≡ 3 (mod 4)，小曲线（43）和 secp256k1 都满足。
    """
    y = pow((x ** 3 + 7) % p, (p + 1) // 4, p)
    if (y * y - x ** 3 - 7) % p:
        raise ValueError("x 不在曲线上")
    if y % 2 != parity:
        y = p - y
    return (x, y)


def sign(d, z, k, curve=SECP256K1):
    """ECDSA 签名：私钥 d、消息哈希 z、nonce k → (r, s)。

    R = k·G，r = R 的横坐标 mod n，s = k⁻¹(z + r·d) mod n。
    注意：逆元和取模都是模 n，不是模 p。
    """
    raise NotImplementedError


def verify(Q, z, r, s, curve=SECP256K1):
    """ECDSA 验签：公钥 Q、消息哈希 z、签名 (r, s) → True / False。

    先检查 1 ≤ r, s ≤ n − 1，不满足直接返回 False。
    w = s⁻¹，u₁ = z·w，u₂ = r·w（都模 n），X = u₁·G + u₂·Q，
    X 不是无穷远点且 X 的横坐标 mod n 等于 r 时返回 True。
    """
    raise NotImplementedError


def recover_key(z1, r1, s1, z2, r2, s2, curve=SECP256K1):
    """两条用同一个 k 签出的签名 → 私钥 d。

    k = (z1 − z2)(s1 − s2)⁻¹ mod n，d = r⁻¹(s1·k − z1) mod n。
    r1 ≠ r2 时抛出 ValueError（不是同一个 k）。
    """
    raise NotImplementedError


def recover_pubkey(z, r, s, v, curve=SECP256K1):
    """进阶：由 z、r、s 和恢复标识 v（0 或 1）求出签名者的公钥 Q。

    R = lift_x(r, v, p)，Q = r⁻¹(s·R − z·G)。
    −z·G 可以写成 ((−z) mod n)·G。只考虑横坐标就是 r 的情况。
    """
    raise NotImplementedError
