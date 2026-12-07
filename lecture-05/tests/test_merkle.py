"""第 5 讲判分。默认测 exercise/；设 GXA_SOLUTION=1 测参考答案。

叶子 tx0–tx3 是课程自己的示意数据。成员证明路径由参考答案生成。
"""
import importlib.util
import os
from pathlib import Path

import pytest

_root = Path(__file__).parent.parent


def _load(which):
    spec = importlib.util.spec_from_file_location(f"merkle_{which}", _root / which / "merkle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


merkle = _load("solution" if os.environ.get("GXA_SOLUTION") else "exercise")
ref = _load("solution")          # 只用来生成路径

TX = [b"tx0", b"tx1", b"tx2", b"tx3"]
LEAF = [bytes.fromhex(h) for h in (
    "a91327b97f480f98a384156722f60b982456b1cc3ed6f0c31de3f18824907837",
    "b535c0e48504d10cdffe509a5b533a4d2aeba18efd5103e92d510baa1821ebbc",
    "8f968b0e4dc16ea8cfd5a00660c8d7fe37949172a64cec693d98fe5e640b0fa6",
    "dd92b2355c6a1ab7cb2af661b69ab3b018a3899afef119404585041d56506b8b")]
M01 = bytes.fromhex("e7f5de3cc43cc9ff4cbef41b922f3c341e2509204dfe188027df39185797ba6c")
M23 = bytes.fromhex("fb92ff714c9a1812e77aaa665621077f4d2fc2e8e19a436da07ad247f3cf7a44")
ROOT = bytes.fromhex("f7ef01f2494a1ec991f6314065b11deb28b3b95b21db6d076ddd71201aadfc98")
PLAIN_ROOT = bytes.fromhex("9db19fd4038d720fb19dec0f50cd6afbafe918851ddbb718773abff9783faeb0")

# 叶子 tx0 … tx(n−1) 的根，n = 0 … 8
ROOTS = [bytes.fromhex(h) for h in (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "a91327b97f480f98a384156722f60b982456b1cc3ed6f0c31de3f18824907837",
    "e7f5de3cc43cc9ff4cbef41b922f3c341e2509204dfe188027df39185797ba6c",
    "e52026eebb267b65f2d684eb8bea5aefc48d0224008bae3108ff4d29ccdd189e",
    "f7ef01f2494a1ec991f6314065b11deb28b3b95b21db6d076ddd71201aadfc98",
    "410e561afb28190ea4a953dc541c5ee3965b9abc09724adfe1467fd55dfc1949",
    "22d405655dfc7327edb78dcc0e3872ea12fb51884704e907f9f1873602d7198a",
    "025331e8d58758d6d655b817aa923ba264937e79a7a364c19ced83819e9cf91d",
    "807a99ec8905538b7cb3ae8a446b76b0696bd98b06aabaf5b5cf56475451229c")]


def txs(n):
    return [b"tx%d" % i for i in range(n)]


def test_1_leaf_hash():
    assert [merkle.leaf_hash(t) for t in TX] == LEAF


def test_2_node_hash():
    assert merkle.node_hash(LEAF[0], LEAF[1]) == M01
    assert merkle.node_hash(LEAF[2], LEAF[3]) == M23
    assert merkle.node_hash(M01, M23) == ROOT
    assert merkle.node_hash(LEAF[1], LEAF[0]) != M01      # 左右不能交换


def test_3_merkle_root_four():
    assert merkle.merkle_root(TX) == ROOT


def test_4_merkle_root_sizes():
    for n in range(9):
        assert merkle.merkle_root(txs(n)) == ROOTS[n], f"{n} 个叶子"


def test_5_verify_inclusion_tx2():
    # 讲解里的例子：tx2 的证明是 [tx3 的叶子哈希, M01]
    assert merkle.verify_inclusion(b"tx2", 2, 4, [LEAF[3], M01], ROOT)
    assert not merkle.verify_inclusion(b"tx2", 2, 4, [M01, LEAF[3]], ROOT)    # 顺序错
    assert not merkle.verify_inclusion(b"tx9", 2, 4, [LEAF[3], M01], ROOT)    # 叶子改了
    assert not merkle.verify_inclusion(b"tx2", 3, 4, [LEAF[3], M01], ROOT)    # 索引改了


def test_6_verify_inclusion_all():
    for n in range(1, 9):
        leaves = txs(n)
        for i in range(n):
            path = ref.inclusion_path(leaves, i)
            assert merkle.verify_inclusion(leaves[i], i, n, path, ROOTS[n]), f"n={n}, i={i}"


def test_7_verify_inclusion_rejects():
    for n in range(1, 9):
        leaves = txs(n)
        for i in range(n):
            path = ref.inclusion_path(leaves, i)
            assert not merkle.verify_inclusion(leaves[i], i, n, path + [ROOTS[n]], ROOTS[n]), "路径太长"
            if path:
                assert not merkle.verify_inclusion(leaves[i], i, n, path[:-1], ROOTS[n]), "路径太短"
            for j in range(n):
                if j != i:
                    assert not merkle.verify_inclusion(leaves[i], j, n, path, ROOTS[n]), "索引不对"
    assert not merkle.verify_inclusion(b"tx0", 4, 4, [LEAF[1], M23], ROOT)   # index ≥ size
    assert not merkle.verify_inclusion(b"tx0", 0, 0, [], ROOTS[0])


def test_8_rfc_rejects_internal_node_as_leaf():
    # 把 M01 的 64 字节输入（去掉前缀）当成叶子，加了前缀以后对不上
    x = LEAF[0] + LEAF[1]
    assert not merkle.verify_inclusion(x, 0, 4, [M23], ROOT)
    assert not merkle.verify_inclusion(x, 0, 2, [M23], ROOT)


# 进阶题
def test_9_forge_plain():
    data, index, path = merkle.forge_plain()
    assert data not in TX
    assert ref.plain_verify(data, index, path, PLAIN_ROOT)


def test_10_same_forgery_rejected_by_rfc():
    data, index, path = merkle.forge_plain()
    assert not merkle.verify_inclusion(data, index, 4, path, ROOT)
