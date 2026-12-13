"""第 6 讲练习：把每个 raise NotImplementedError 换成你的代码。

判分：uv run pytest lecture-06/tests

只在本仓库给出的测试数据上练习，不要拿别人的签名试。
"""
import hashlib
import importlib.util
from pathlib import Path

# 要用第 4 讲你自己写的 recover_pubkey（它又用到第 1 讲的 ecc.py）
_spec = importlib.util.spec_from_file_location(
    "ecdsa", Path(__file__).resolve().parents[2] / "lecture-04" / "exercise" / "ecdsa.py")
ecdsa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecdsa)
ecc = ecdsa.ecc

TOY = ecdsa.TOY              # (43, 31, (2, 12))：讲解里的小曲线
SECP256K1 = ecdsa.SECP256K1

# 本讲的 v 用以太坊 ecrecover 的写法：27 表示 R 的纵坐标是偶数，28 表示奇数。
# 第 4 讲的 recover_pubkey 用的是 0 / 1，换算是 v − 27。


def twin(r, s, v, curve=SECP256K1):
    """返回 (r, s, v) 的孪生签名 (r, n − s, v′)。

    v′ 是另一种奇偶：27 变 28，28 变 27。
    """
    raise NotImplementedError


def is_low_s(s, curve=SECP256K1):
    """s ≤ ⌊n/2⌋ 时返回 True（low-s，EIP-2 的规则）。"""
    raise NotImplementedError


def safe_recover(z, r, s, v, curve=SECP256K1):
    """由消息哈希 z 和签名 (r, s, v) 恢复签名者公钥；任何问题都返回 None。

    必须拒绝（返回 None）：
    - v 不是 27 或 28；
    - r 或 s 不在 [1, n − 1] 内；
    - s 是高 s（不满足 is_low_s）；
    - r 不是曲线上某个点的横坐标（ecdsa.lift_x 会抛出 ValueError）；
    - 恢复出来的是无穷远点 O（在 ecc.py 里写作 None）。
    通过以上检查后，用第 4 讲的 ecdsa.recover_pubkey(z, r, s, v − 27, curve)。
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# 进阶题：用签名字节当去重标记的“金库”
# ---------------------------------------------------------------------------

def order_hash(order, curve=SECP256K1):
    """已经写好：订单（bytes）的 SHA-256，转成整数后模 n，作为被签的 z。"""
    return int.from_bytes(hashlib.sha256(order).digest(), "big") % curve[1]


def ecrecover_like(z, r, s, v, curve=SECP256K1):
    """已经写好：照以太坊 ecrecover 的检查写的恢复函数。

    检查 v ∈ {27, 28}、1 ≤ r, s ≤ n − 1，失败返回 None。
    和 ecrecover 一样，它不检查 low-s，高 s 照样通过。
    """
    p, n, G = curve
    if v not in (27, 28) or not (1 <= r < n and 1 <= s < n):
        return None
    try:
        return ecdsa.recover_pubkey(z, r, s, v - 27, curve)
    except ValueError:
        return None


class Vault:
    """已经写好：有漏洞的金库。签名者签过的订单可以领一次钱。

    它记住用过的“签名”，而不是用过的订单。
    """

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
    """进阶：sig 已经在 Vault 里领过一次钱。

    返回另一个签名，让 Vault 对同一张 order 再付一次。不能用私钥。
    """
    raise NotImplementedError


class FixedVault(Vault):
    """进阶：改好的金库。"""

    def claim(self, order, sig):
        """用 safe_recover 验签，签名者对得上才继续。

        用过的记录改成订单的哈希 order_hash(order)，而不是签名。
        同一张订单无论换成什么签名，都只能领一次。领到返回 True，否则 False，
        领到时把 order 加进 self.paid。
        """
        raise NotImplementedError
