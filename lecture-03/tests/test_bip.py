"""第 3 讲判分。默认测 exercise/；设 GXA_SOLUTION=1 测参考答案。

abandon 助记词是 BIP-39 公开的测试值，任何人都能算出它的私钥，切勿往这些地址里存资产。
BIP-32、BIP-39 的期望值直接抄自官方文档，用下面的 base58 解码取出私钥和链码。
"""
import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

_which = "solution" if os.environ.get("GXA_SOLUTION") else "exercise"
_spec = importlib.util.spec_from_file_location("bip", Path(__file__).parent.parent / _which / "bip.py")
bip = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bip)

H = bip.HARDENED
ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def decode_ext(s):
    """xprv / xpub 字符串 → (key, 链码)。xprv 的 key 是整数私钥，xpub 的 key 是 33 字节压缩公钥。"""
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes(82, "big")
    data, check = raw[:78], raw[78:]
    assert hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4] == check
    chain, key = data[13:45], data[45:78]
    if s.startswith("xprv"):
        return int.from_bytes(key[1:], "big"), chain
    return key, chain


# BIP-32 测试向量 1，https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
V1_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
V1 = {
    "m": "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    "m/0'": "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
    "m/0'/1": "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
    "m/0'/1/2'": "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
    "m/0'/1/2'/2/1000000000": "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
}
V1_XPUB_M0H = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"

# BIP-39 官方测试向量（passphrase 都是 TREZOR），https://github.com/trezor/python-mnemonic/blob/master/vectors.json
TREZOR = [
    (ABANDON,
     "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
     "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF"),
    ("void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing "
     "screen patrol group space point ten exist slush involve unfold",
     "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
     "xprv9s21ZrQH143K39rnQJknpH1WEPFJrzmAqqasiDcVrNuk926oizzJDDQkdiTvNPr2FYDYzWgiMiC63YmfPAa2oPyNB23r2g7d1yiK6WpqaQS"),
]


def test_1_mnemonic_to_seed():
    seed = bip.mnemonic_to_seed(ABANDON)
    assert isinstance(seed, bytes) and len(seed) == 64
    assert seed.hex() == ("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                          "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4")
    # 不检查校验和：乱写的单词也能得出一个种子
    assert len(bip.mnemonic_to_seed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo")) == 64


def test_2_trezor_vectors():
    for words, seed_hex, xprv in TREZOR:
        seed = bip.mnemonic_to_seed(words, "TREZOR")
        assert seed.hex() == seed_hex
        assert bip.derive_path(seed, "m") == decode_ext(xprv)


def test_3_nfkd():
    # é 可以是一个字符 U+00E9，也可以是 e + 组合重音 U+0301；NFKD 之后两者字节相同
    assert bip.mnemonic_to_seed(ABANDON, "café") == bip.mnemonic_to_seed(ABANDON, "café")


def test_4_ckd_priv():
    k, c = decode_ext(V1["m"])
    k1, c1 = bip.ckd_priv(k, c, 0 + H)          # 硬化：0x00 + 私钥
    assert (k1, c1) == decode_ext(V1["m/0'"])
    assert bip.ckd_priv(k1, c1, 1) == decode_ext(V1["m/0'/1"])   # 普通：压缩公钥


def test_5_bip32_vector1():
    for path, xprv in V1.items():
        assert bip.derive_path(V1_SEED, path) == decode_ext(xprv), path
    assert bip.derive_path(V1_SEED, "m/0H/1") == decode_ext(V1["m/0'/1"])   # H 和 ' 都表示硬化


def test_6_abandon_addresses():
    seed = bip.mnemonic_to_seed(ABANDON)
    expect = ["0x9858effd232b4033e47d90003d41ec34ecaeda94",
              "0x6fac4d18c912343bf86fa7049364dd4e424ab9c0",
              "0xb6716976a3ebe8d39aceb04372f22ff8e6802d7a"]
    for j, addr in enumerate(expect):
        k, _ = bip.derive_path(seed, f"m/44'/60'/0'/0/{j}")
        assert bip.ecc.address(k) == addr


def test_7_recover_parent():
    # 进阶：BIP-32 测试向量 1 里 m/0' 的扩展公钥 + m/0'/1 的私钥 → m/0' 的私钥
    K, c = decode_ext(V1_XPUB_M0H)
    k_child, _ = decode_ext(V1["m/0'/1"])
    assert bip.recover_parent(K, c, k_child, 1) == decode_ext(V1["m/0'"])[0]
    with pytest.raises(ValueError):
        bip.recover_parent(K, c, k_child, 1 + H)


def test_8_leaked_branch():
    # 进阶：泄露了 m/44'/60'/0'/0 的扩展公钥和第一个地址的私钥 → 反推出整条分支，算出第二个地址
    K = bytes.fromhex("02ccf96184b4d342c523936910e0222be7131654842db75bb1a5cbc772fe21b2d6")
    c = bytes.fromhex("c879d136f02003dc804811e42390714ea06448aeaee158c62d65f12a421d988f")
    k0 = 0x1AB42CC412B618BDEA3A599E3C9BAE199EBF030895B039E9DB1E30DAFB12B727
    k_par = bip.recover_parent(K, c, k0, 0)
    assert bip.compressed_pubkey(k_par) == K
    k1, _ = bip.ckd_priv(k_par, c, 1)
    assert bip.ecc.address(k1) == "0x6fac4d18c912343bf86fa7049364dd4e424ab9c0"
