"""第 7 讲判分。默认测 exercise/；设 GXA_SOLUTION=1 测参考答案。

练习依赖第 4 讲的 recover_pubkey（以及第 1 讲的 ecc.py），先把那两讲做完。

必做题用的是以太坊主网上的真实数据：spWETH 合约 0x59cd…71db 在交易
0xf7c00f18…d8fb（区块 20,847,274）里收到的 permit 参数和签名，都是公开的链上数据。

进阶题的测试私钥是课程自己生成的公开值：d = SHA-256("GXA lecture 7 test key") mod n，
nonce k = SHA-256("GXA lecture 7 nonce " ‖ 标签) mod n。任何人都能算出它，切勿往对应地址里存资产。
金库地址和收款地址是课程自己编的示意值。
"""
import importlib.util
import os
from pathlib import Path

_which = "solution" if os.environ.get("GXA_SOLUTION") else "exercise"
_spec = importlib.util.spec_from_file_location("eip712", Path(__file__).parent.parent / _which / "eip712.py")
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)

# spWETH（Spark WETH）合约与那份 permit
TOKEN = "0x59cd1c87501baa753d0b5b5ab5d8416a45cd71db"
OWNER = "0xaa1582084c4f588ef9be86f5ea1a919f86a3ee57"
SPENDER = "0x33fff906795804fb77b0b11dffcf275cae08016c"
MAX = 2 ** 256 - 1
SIG = (0xb94b85b3f682719c5812dbb0d3645454ea92a8aa4876589a24405232d93ae946,
       0x32f8c894504b5c674c63f92d164ab986f3932579d31b1c3bc2de3c61ee3b7dd4, 28)

PERMIT_TYPEHASH = "6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9"
DOMAIN_TYPEHASH = "8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f"
DOMAIN_SEPARATOR = "d848de3210737d850ae3fdf133027eeaac087731cb11cd11e31ef206a545229d"   # 合约自己报告的值
STRUCT_HASH = "bb65912b06a3377e1a07656f4e2b4a7a88f3729ac53f6f580412c76971b794ff"
DIGEST = "2237563ea7c2dcbc1cb72897efbdc19e70ee7b153029d5d093a62748a4e3933d"

# 进阶题
SIGNER = "0x7152e4db83c9f118e560f3c8442002434886c203"
VAULT = "0x7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"
TO = "0x00000000000000000000000000000000000b0b00"
NAIVE_SIG = (0x4dd0e74ad8d1cd9f2cf0683a5dec30abd4aa741a2e0c1a8b30e4ac38f588ff9a,
             0xec36da5e918b7dde588fceecdd4ec25707dc8ba94dec5903bc7ca6da7308ce33, 27)
DEADLINE = 2_000_000_000
NOW = 1_700_000_000
FIXED_SIG0 = (0xd0371e6e12f434734388b7c1ef8a9aaebfe979c087207a5f3b5f8a00681d8447,
              0x4e56b4952c66de3f643640be212949ab646a6890927c151f7f15d522c5eec234, 27)   # nonce 0、链 1
FIXED_SIG1 = (0x2711db99114e675b8e2ffb517e0aa63da01c5cf419271d57a07cb55ab6c66c3e,
              0xe91699c023c8deae2ee26b07108b4e2960a947f30c8c50d56c95215c6411aca5, 28)   # nonce 1、链 1


def _spweth_digest(nonce=0, chain_id=1, version="1"):
    dom = m.domain_separator("Spark WETH", version, chain_id, TOKEN)
    return m.typed_digest(dom, m.permit_struct_hash(OWNER, SPENDER, MAX, nonce, MAX))


def test_1_type_hash():
    assert m.type_hash(m.PERMIT_TYPE).hex() == PERMIT_TYPEHASH
    assert m.type_hash(m.DOMAIN_TYPE).hex() == DOMAIN_TYPEHASH
    # 类型字符串里多一个空格，结果就完全不同
    assert m.type_hash(m.PERMIT_TYPE.replace(",", ", ")).hex() != PERMIT_TYPEHASH


def test_2_domain_separator_spweth():
    dom = m.domain_separator("Spark WETH", "1", 1, TOKEN)
    assert isinstance(dom, bytes) and len(dom) == 32
    assert dom.hex() == DOMAIN_SEPARATOR
    # 版本、链 ID、合约地址任何一项不同，域分隔符都不同
    assert m.domain_separator("Spark WETH", "2", 1, TOKEN).hex() != DOMAIN_SEPARATOR
    assert m.domain_separator("Spark WETH", "1", 10, TOKEN).hex() != DOMAIN_SEPARATOR
    assert m.domain_separator("Spark WETH", "1", 1, OWNER).hex() != DOMAIN_SEPARATOR
    # 地址大小写不影响编码
    assert m.domain_separator("Spark WETH", "1", 1, TOKEN.upper().replace("0X", "0x")).hex() == DOMAIN_SEPARATOR


def test_3_permit_struct_hash():
    st = m.permit_struct_hash(OWNER, SPENDER, MAX, 0, MAX)
    assert isinstance(st, bytes) and len(st) == 32
    assert st.hex() == STRUCT_HASH
    assert m.permit_struct_hash(OWNER, SPENDER, MAX, 1, MAX).hex() != STRUCT_HASH


def test_4_typed_digest_prefix():
    zero = bytes(32)
    assert m.typed_digest(zero, zero) == m.keccak256(b"\x19\x01" + zero + zero)
    assert m.typed_digest(zero, zero) != m.keccak256(zero + zero)


def test_5_spweth_digest():
    assert _spweth_digest().hex() == DIGEST


def test_6_recover_owner():
    # 用这份摘要恢复出受害者地址，说明整条链路算对了
    assert m.recover_address(_spweth_digest(), *SIG) == OWNER


def test_7_context_changes_signer():
    # 同一组 r、s、v，换 nonce 或换链 ID，恢复出来的就不是 owner
    assert m.recover_address(_spweth_digest(nonce=1), *SIG) != OWNER
    assert m.recover_address(_spweth_digest(chain_id=10), *SIG) != OWNER
    assert m.recover_address(_spweth_digest(version="2"), *SIG) != OWNER


# 进阶题
def test_8_replay():
    eth = m.NaiveVault(1, VAULT, SIGNER, 1000)
    op = m.NaiveVault(10, VAULT, SIGNER, 1000)        # 同一地址、同一签名者，在另一条链上
    assert m.replay(eth, op, TO, 100, NAIVE_SIG) == [True, True, True]
    assert eth.balance == 800 and op.balance == 900
    assert eth.paid == [(TO, 100), (TO, 100)] and op.paid == [(TO, 100)]


def test_9_fixed_vault():
    eth = m.FixedVault(1, VAULT, SIGNER, 1000)
    op = m.FixedVault(10, VAULT, SIGNER, 1000)
    assert eth.claim(TO, 100, DEADLINE, FIXED_SIG0, NOW)
    assert not eth.claim(TO, 100, DEADLINE, FIXED_SIG0, NOW)       # 同一签名再交一次
    assert not op.claim(TO, 100, DEADLINE, FIXED_SIG0, NOW)        # 换一条链
    assert not eth.claim(TO, 100, DEADLINE, NAIVE_SIG, NOW)        # 旧金库的签名不能用
    assert eth.claim(TO, 100, DEADLINE, FIXED_SIG1, NOW)           # 签名者为 nonce 1 重新签的可以
    assert eth.balance == 800 and op.balance == 1000
    assert eth.paid == [(TO, 100), (TO, 100)] and op.paid == []


def test_10_fixed_vault_deadline_and_amount():
    v = m.FixedVault(1, VAULT, SIGNER, 1000)
    assert not v.claim(TO, 100, DEADLINE, FIXED_SIG0, DEADLINE + 1)   # 过期
    assert not v.claim(TO, 101, DEADLINE, FIXED_SIG0, NOW)            # 金额对不上签名
    assert not v.claim(TO, 100, DEADLINE - 1, FIXED_SIG0, NOW)        # 截止时间对不上签名
    assert v.nonce == 0
    assert v.claim(TO, 100, DEADLINE, FIXED_SIG0, NOW)
    assert v.nonce == 1
