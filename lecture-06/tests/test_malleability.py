"""第 6 讲判分。默认测 exercise/；设 GXA_SOLUTION=1 测参考答案。

练习依赖第 4 讲的 recover_pubkey（以及第 1 讲的 ecc.py），先把那两讲做完。

secp256k1 的测试私钥是课程自己生成的公开值：d = SHA-256("GXA lecture 6 test key") mod n，
nonce k = SHA-256("GXA lecture 6 nonce " ‖ 订单) mod n。任何人都能算出它，切勿往对应地址里存资产。
订单是课程自己的示意数据，不是真实的交易格式。
"""
import importlib.util
import os
from pathlib import Path

_which = "solution" if os.environ.get("GXA_SOLUTION") else "exercise"
_spec = importlib.util.spec_from_file_location("malleability", Path(__file__).parent.parent / _which / "malleability.py")
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)

TOY = m.TOY
TOY_N = 31
TOY_Q = (25, 18)            # 小曲线上私钥 7 的公钥 7G
SECP_N = m.SECP256K1[1]

D = 0x927c939962a8fb330901062359933911de97c37e9afc1b51c6f800a163707530
Q = (0xb45f4d2856ebbeb34f89b6e842946e4ee12db4a7fbca4c05bee1df853ae6593e,
     0x1dbb331e39b1fad433a16492d1008687313ecc0aa653f24c36b5a3bfec624204)

ORDER7 = b"order 7: pay B 100 tokens"
Z7 = 0xe1a4e61af2dc7d28625e3b9ece6f2b258d7b0c25a057db4e1d37a6b154fa0fca
SIG7 = (0xf694934a8da5a59b4ba6c323ac0687b0827d277999e2148cff934083c5918a4b,
        0x18100af672faabdb3470d3a50e3cc6a7456b8f6dc2500cae79208d4c4198cf86, 28)   # low-s

ORDER8 = b"order 8: pay C 50 tokens"
Z8 = 0xc4d3b8c085bcb4485844092791498e291dab0d7404246ba1aa7afc6ccfde6565
SIG8 = (0x9892e1e83118cbf62ebed1f041aac30ad9a4ff04194637af9fd5825aa986ab5c,
        0xb019d9a578deb77e7ef7b553aad3b5a24f7257c31a3e45db9ede8f9d5dce2d9a, 28)   # 高 s


def test_1_twin_toy():
    # 讲解里的例子：(12, 25) 的孪生是 (12, 6)，v 从 27 变成 28
    assert m.twin(12, 25, 27, TOY) == (12, 6, 28)
    assert m.twin(12, 6, 28, TOY) == (12, 25, 27)


def test_2_twin_secp256k1():
    r, s, v = SIG7
    t = m.twin(r, s, v)
    assert t == (r, SECP_N - s, 27)
    assert m.twin(*t) == SIG7
    # 孪生签名恢复出同一个签名者
    assert m.ecrecover_like(Z7, *t) == Q
    assert m.ecrecover_like(Z7, *SIG7) == Q


def test_3_is_low_s():
    assert not m.is_low_s(25, TOY)          # 31/2 = 15.5
    assert m.is_low_s(6, TOY)
    assert m.is_low_s(15, TOY)
    assert not m.is_low_s(16, TOY)
    assert m.is_low_s(SECP_N // 2)
    assert not m.is_low_s(SECP_N // 2 + 1)
    assert m.is_low_s(SIG7[1])
    assert not m.is_low_s(SIG8[1])


def test_4_safe_recover_toy():
    assert m.safe_recover(10, 12, 6, 28, TOY) == TOY_Q       # low-s 的那一个通过
    assert m.safe_recover(10, 12, 25, 27, TOY) is None       # 高 s 被拒绝


def test_5_safe_recover_rejects_zero_signature():
    assert m.safe_recover(10, 0, 0, 27, TOY) is None
    assert m.safe_recover(20, 0, 0, 28, TOY) is None
    assert m.safe_recover(Z7, 0, 0, 27) is None


def test_6_safe_recover_rejects_bad_ranges():
    assert m.safe_recover(10, 12, 6, 29, TOY) is None        # v 不是 27/28
    assert m.safe_recover(10, 12, 6, 1, TOY) is None         # 第 4 讲的 0/1 写法也不收
    assert m.safe_recover(10, 31, 6, 28, TOY) is None        # r = n
    assert m.safe_recover(10, 12, 31, 28, TOY) is None       # s = n
    assert m.safe_recover(10, 12, 0, 28, TOY) is None        # s = 0
    assert m.safe_recover(10, 1, 6, 28, TOY) is None         # x = 1 不在曲线上


def test_7_safe_recover_never_returns_infinity():
    # R = (12, 12) = 5G，s = 2，z = 10：s·R − z·G = O，恢复结果是无穷远点
    assert m.safe_recover(10, 12, 2, 27, TOY) is None


def test_8_safe_recover_secp256k1():
    assert m.safe_recover(Z7, *SIG7) == Q
    assert m.safe_recover(Z7, *m.twin(*SIG7)) is None        # 孪生是高 s
    assert m.safe_recover(Z8, *SIG8) is None                 # 原签名就是高 s
    assert m.safe_recover(Z8, *m.twin(*SIG8)) == Q           # 它的孪生是 low-s


# 进阶题
def test_9_replay_pays_twice():
    for order, sig in ((ORDER7, SIG7), (ORDER8, SIG8)):
        vault = m.Vault(Q)
        assert vault.claim(order, sig)
        assert not vault.claim(order, sig)                   # 原样再交一次会被拒绝
        sig2 = m.replay(order, sig)
        assert sig2 != sig
        assert vault.claim(order, sig2)                      # 换成另一个签名，同一张订单又领了一次
        assert vault.paid == [order, order]


def test_10_fixed_vault():
    vault = m.FixedVault(Q)
    assert vault.claim(ORDER7, SIG7)
    assert not vault.claim(ORDER7, SIG7)
    assert not vault.claim(ORDER7, m.twin(*SIG7))
    assert not vault.claim(ORDER8, SIG8)                     # 高 s，被 safe_recover 拒绝
    assert vault.claim(ORDER8, m.twin(*SIG8))                # low-s 的那一个
    assert not vault.claim(ORDER8, SIG8)
    assert not vault.claim(b"order 9: pay D 1 token", SIG7)  # 签名对不上订单
    assert vault.paid == [ORDER7, ORDER8]
