"""第 5 讲参考答案。"""
import hashlib


def sha256(b):
    return hashlib.sha256(b).digest()


# ---------- 必做题

def leaf_hash(data):
    return sha256(b"\x00" + data)


def node_hash(left, right):
    return sha256(b"\x01" + left + right)


def _split(n):
    """小于 n 的最大 2 的幂（n ≥ 2）。"""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves):
    n = len(leaves)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaf_hash(leaves[0])
    k = _split(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def verify_inclusion(leaf, index, size, path, root):
    if index < 0 or index >= size:
        return False
    fn, sn = index, size - 1
    r = leaf_hash(leaf)
    for p in path:
        if sn == 0:
            return False                      # 路径太长
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:   # 跳过右边没有兄弟的层
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root              # sn ≠ 0 说明路径太短


# ---------- 已经给好的辅助函数（练习文件里同样提供）

def inclusion_path(leaves, index):
    """RFC 6962 §2.1.1 的 PATH(m, D[n])：从下往上的兄弟哈希列表。"""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError("index 超出范围")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_path(leaves[:k], index) + [merkle_root(leaves[k:])]
    return inclusion_path(leaves[k:], index - k) + [merkle_root(leaves[:k])]


TX = [b"tx0", b"tx1", b"tx2", b"tx3"]


def plain_leaf(data):
    return sha256(data)


def plain_node(left, right):
    return sha256(left + right)


PLAIN_ROOT = plain_node(plain_node(plain_leaf(TX[0]), plain_leaf(TX[1])),
                        plain_node(plain_leaf(TX[2]), plain_leaf(TX[3])))


def plain_verify(data, index, path, root):
    """不加前缀、也不看树大小的验证：路径有几项就走几层。"""
    r = plain_leaf(data)
    for p in path:
        r = plain_node(p, r) if index & 1 else plain_node(r, p)
        index >>= 1
    return r == root


# ---------- 进阶题

def forge_plain():
    x = plain_leaf(TX[0]) + plain_leaf(TX[1])                # 64 字节，H(x) 就是 N01
    n23 = plain_node(plain_leaf(TX[2]), plain_leaf(TX[3]))
    return x, 0, [n23]
