"""第 4 讲判分。默认测 exercise/；设 GXA_SOLUTION=1 测参考答案。

secp256k1 的测试私钥是课程自己生成的公开值：d = SHA-256("GXA lecture 4 test key") mod n，
nonce 故意固定为 k = SHA-256("GXA lecture 4 repeated nonce") mod n。任何人都能算出它，切勿往对应地址里存资产。
消息哈希 z 是两条短消息的 Keccak-256，只是示意，不是真实的交易格式。
"""
import importlib.util
import os
from pathlib import Path

import pytest

_which = "solution" if os.environ.get("GXA_SOLUTION") else "exercise"
_spec = importlib.util.spec_from_file_location("ecdsa", Path(__file__).parent.parent / _which / "ecdsa.py")
ecdsa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecdsa)

TOY = ecdsa.TOY
TOY_Q = (25, 18)            # 小曲线上私钥 7 的公钥 7G

# secp256k1 测试数据（讲解第 14 段）
D = 0x5c906ea093b6d113d4cd26e4a471092a9100d174fff3f098282f5cdb7ff46c12
Q = (0xb19ad91508846b349da075d790cf390c2274ca03b6d8757574ab45bdf42894fc,
     0x7d53f4b9c437dfbd5fef9c978322af927a27e5c3b45014b8eab9933452424e06)
Z1 = 0x6196cbc90ae9ff08e06d07e41b98a8561c32bc59b3e216dfd959cb62dec67e7b   # Keccak-256("Send 1 ETH to Alice")
Z2 = 0x09e3caf4e4feea43b0025cf00cf1cbfe09da1248b1392e76884aaf085918491a   # Keccak-256("Send 1 ETH to Bob")
R = 0x833f7ed511d6f3384afdf1496b24ef651efedb5978823e5bbe2af29a69696256
S1 = 0xcca58000c891a10c503cddce42ddcdba9c043178dac089f916f4a1942a2b40a1
S2 = 0xfc646e6c265e7ba75dc842e4f08f9b858e9091fad90b8af8ea9a38f4006a9b61
K = 0x359237667efe8bc76e0cff5fb071369f2400134c3deda04e22487daee5324903


def test_1_sign_toy():
    assert ecdsa.sign(7, 10, 5, TOY) == (12, 25)
    assert ecdsa.sign(7, 20, 5, TOY) == (12, 27)
    assert ecdsa.sign(7, 10, 10, TOY)[0] == 11   # 10G = (42, 7)，r = 42 mod 31


def test_2_verify_toy():
    assert ecdsa.verify(TOY_Q, 10, 12, 25, TOY)
    assert ecdsa.verify(TOY_Q, 20, 12, 27, TOY)
    assert ecdsa.verify(TOY_Q, 10, 12, 6, TOY)        # 孪生签名 (r, n − s) 也有效
    assert not ecdsa.verify(TOY_Q, 10, 12, 26, TOY)   # s 改了
    assert not ecdsa.verify(TOY_Q, 11, 12, 25, TOY)   # 消息改了
    assert not ecdsa.verify(TOY_Q, 10, 0, 25, TOY)    # r 超出范围
    assert not ecdsa.verify(TOY_Q, 10, 12, 31, TOY)   # s 超出范围


def test_3_secp256k1_sign_verify():
    assert ecdsa.sign(D, Z1, K) == (R, S1)
    assert ecdsa.sign(D, Z2, K) == (R, S2)
    assert ecdsa.verify(Q, Z1, R, S1)
    assert ecdsa.verify(Q, Z2, R, S2)
    assert not ecdsa.verify(Q, Z1, R, S2)


def test_4_recover_key_toy():
    assert ecdsa.recover_key(10, 12, 25, 20, 12, 27, TOY) == 7


def test_5_recover_key_secp256k1():
    assert ecdsa.recover_key(Z1, R, S1, Z2, R, S2) == D


def test_6_recover_key_needs_same_r():
    with pytest.raises(ValueError):
        ecdsa.recover_key(10, 12, 25, 20, 11, 27, TOY)


# 进阶题
def test_7_recover_pubkey_toy():
    assert ecdsa.recover_pubkey(10, 12, 25, 0, TOY) == TOY_Q        # R = (12, 12)，y 偶
    assert ecdsa.recover_pubkey(10, 12, 25, 1, TOY) == (37, 36)     # 选错了点，得到无关的 12G


def test_8_recover_pubkey_secp256k1():
    assert ecdsa.recover_pubkey(Z1, R, S1, 1) == Q
    assert ecdsa.recover_pubkey(Z1, R, S1, 0) != Q
