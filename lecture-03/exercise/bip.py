"""第 3 讲练习：把每个 raise NotImplementedError 换成你的代码。

判分：uv run pytest lecture-03/tests

只在本仓库给出的测试数据上练习，不要拿别人的钱包试。
"""
import hashlib
import hmac
import importlib.util
import unicodedata
from pathlib import Path

# 要用第 1 讲你自己写的 mul(k, A, p) 和 address(priv)
_spec = importlib.util.spec_from_file_location(
    "ecc", Path(__file__).resolve().parents[2] / "lecture-01" / "exercise" / "ecc.py")
ecc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecc)

HARDENED = 2**31   # 编号 ≥ 2³¹ 是硬化派生，路径里写成 44'


def compressed_pubkey(k):
    """已经写好：私钥 k → 33 字节压缩公钥（0x02/0x03 + x）。用到第 1 讲的 mul。"""
    x, y = ecc.mul(k, ecc.G, ecc.P)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def mnemonic_to_seed(mnemonic, passphrase=""):
    """BIP-39：助记词（空格分隔的字符串）+ passphrase → 64 字节种子。

    PBKDF2-HMAC-SHA512，2048 轮，口令 = 助记词，盐 = "mnemonic" + passphrase。
    两者都先做 NFKD 规范化，再按 UTF-8 编码。不检查校验和。
    返回 bytes。
    """
    raise NotImplementedError


def ckd_priv(k, c, i):
    """BIP-32：父私钥 k（整数）、父链码 c（32 字节）、编号 i → (子私钥, 子链码)。

    i < 2³¹（普通）：I = HMAC-SHA512(c, 压缩公钥(k) || i 的 4 字节大端)
    i ≥ 2³¹（硬化）：I = HMAC-SHA512(c, 0x00 || k 的 32 字节大端 || i 的 4 字节大端)
    左 32 字节 IL、右 32 字节 IR：子私钥 = (IL + k) mod n，子链码 = IR。
    返回 (int, bytes)。
    """
    raise NotImplementedError


def derive_path(seed, path):
    """从种子出发沿路径派生，返回 (私钥, 链码)。

    主密钥：I = HMAC-SHA512(b"Bitcoin seed", seed)，左半是主私钥，右半是主链码。
    路径形如 "m/44'/60'/0'/0/0"；"m" 本身表示主密钥。
    带 ' 的一层是硬化编号，要加上 HARDENED。
    """
    raise NotImplementedError


def recover_parent(K_par, c_par, k_child, i):
    """进阶：已知父扩展公钥（33 字节压缩公钥 K_par、链码 c_par）和一个普通子私钥 k_child，求父私钥。

    i 是这个子私钥的编号。i 是硬化编号时这条路走不通，抛出 ValueError。
    返回整数。
    """
    raise NotImplementedError
