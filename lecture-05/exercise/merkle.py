"""第 5 讲练习：把每个 raise NotImplementedError 换成你的代码。

判分：uv run pytest lecture-05/tests

只使用本仓库给出的测试数据。
"""
import hashlib


def sha256(b):
    return hashlib.sha256(b).digest()


# ---------- 必做题

def leaf_hash(data):
    """RFC 6962 的叶子哈希：SHA-256(0x00 ‖ data)，返回 32 字节。"""
    raise NotImplementedError


def node_hash(left, right):
    """RFC 6962 的节点哈希：SHA-256(0x01 ‖ left ‖ right)，返回 32 字节。"""
    raise NotImplementedError


def merkle_root(leaves):
    """RFC 6962 §2.1：一组叶子（bytes 列表）的根。

    空列表的根是 SHA-256(b"")；一个叶子的根是 leaf_hash(它)；
    n ≥ 2 时取小于 n 的最大 2 的幂 k，根 = node_hash(左边 k 个的根, 右边其余的根)。
    """
    raise NotImplementedError


def verify_inclusion(leaf, index, size, path, root):
    """RFC 9162 §2.1.3.2：验证 leaf 是大小为 size 的树里第 index 个叶子。

    leaf 是原始数据（不是哈希），path 是从下往上的兄弟哈希列表。
    1. index ≥ size 返回 False。
    2. fn = index，sn = size − 1，r = leaf_hash(leaf)。
    3. 对 path 里的每个 p：
       a. sn 已经是 0：返回 False（路径太长）。
       b. fn 是奇数，或 fn == sn：r = node_hash(p, r)；
          如果 fn 是偶数，就把 fn、sn 一起右移，直到 fn 是奇数或 fn 为 0。
          否则：r = node_hash(r, p)。
       c. fn、sn 各右移一位。
    4. sn == 0 且 r == root 时返回 True（sn ≠ 0 说明路径太短）。
    """
    raise NotImplementedError


# ---------- 已经写好的辅助函数

def inclusion_path(leaves, index):
    """已经写好：RFC 6962 §2.1.1 的成员证明路径。用到你写的 merkle_root。"""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError("index 超出范围")
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if index < k:
        return inclusion_path(leaves[:k], index) + [merkle_root(leaves[k:])]
    return inclusion_path(leaves[k:], index - k) + [merkle_root(leaves[:k])]


# 讲解里的朴素树：叶子 H(tx)，节点 H(左 ‖ 右)，不加前缀。根以 9db1 开头。
TX = [b"tx0", b"tx1", b"tx2", b"tx3"]


def plain_leaf(data):
    return sha256(data)


def plain_node(left, right):
    return sha256(left + right)


PLAIN_ROOT = plain_node(plain_node(plain_leaf(TX[0]), plain_leaf(TX[1])),
                        plain_node(plain_leaf(TX[2]), plain_leaf(TX[3])))


def plain_verify(data, index, path, root):
    """已经写好：不加前缀、也不看树大小的验证。路径有几项就走几层。"""
    r = plain_leaf(data)
    for p in path:
        r = plain_node(p, r) if index & 1 else plain_node(r, p)
        index >>= 1
    return r == root


# ---------- 进阶题

def forge_plain():
    """进阶：返回 (data, index, path)，让 plain_verify(data, index, path, PLAIN_ROOT) 为 True，
    而 data 不是 tx0–tx3 中的任何一个。
    """
    raise NotImplementedError
