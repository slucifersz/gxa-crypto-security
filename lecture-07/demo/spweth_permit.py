"""第 7 讲课上演示：复算 2024-09-28 那份 spWETH permit 的签名摘要。

运行：uv run python lecture-07/demo/spweth_permit.py

数据来自以太坊主网交易 0xf7c00f18…d8fb（区块 20,847,274）里对 spWETH 合约的 permit 调用。
用的是参考答案 solution/eip712.py；自己做完练习以后，可以把下面的 solution 改成 exercise 再跑一遍。
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "eip712", Path(__file__).resolve().parents[1] / "solution" / "eip712.py")
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)

TOKEN = "0x59cd1c87501baa753d0b5b5ab5d8416a45cd71db"
OWNER = "0xaa1582084c4f588ef9be86f5ea1a919f86a3ee57"
SPENDER = "0x33fff906795804fb77b0b11dffcf275cae08016c"
MAX = 2 ** 256 - 1
R = 0xb94b85b3f682719c5812dbb0d3645454ea92a8aa4876589a24405232d93ae946
S = 0x32f8c894504b5c674c63f92d164ab986f3932579d31b1c3bc2de3c61ee3b7dd4
V = 28


def main():
    print("1. 域：name = Spark WETH，version = 1，chainId = 1，verifyingContract =", TOKEN)
    dom = m.domain_separator("Spark WETH", "1", 1, TOKEN)
    print("   域分隔符        0x" + dom.hex(), "（合约 DOMAIN_SEPARATOR() 报告 0xd848…229d）")

    print("2. 消息：owner =", OWNER)
    print("         spender =", SPENDER)
    print("         value = deadline = 2^256 − 1，nonce = 0")
    print("   PERMIT_TYPEHASH 0x" + m.type_hash(m.PERMIT_TYPE).hex())
    st = m.permit_struct_hash(OWNER, SPENDER, MAX, 0, MAX)
    print("   hashStruct      0x" + st.hex())

    dg = m.typed_digest(dom, st)
    print("3. 摘要 = keccak256(0x19 0x01 ‖ 域分隔符 ‖ hashStruct)")
    print("   摘要            0x" + dg.hex())

    print("4. 用交易里的 (r, s, v) 恢复签名者：", m.recover_address(dg, R, S, V))
    print("   与 owner 相同：", m.recover_address(dg, R, S, V) == OWNER)

    print()
    print("换一个上下文，同一组 r、s、v 恢复出的就不是 owner：")
    for label, chain, nonce in (("链 ID 改成 10", 10, 0), ("nonce 改成 1", 1, 1)):
        d = m.typed_digest(m.domain_separator("Spark WETH", "1", chain, TOKEN),
                           m.permit_struct_hash(OWNER, SPENDER, MAX, nonce, MAX))
        print(f"   {label}：摘要 0x{d.hex()[:8]}…，恢复出 {m.recover_address(d, R, S, V)}")


if __name__ == "__main__":
    main()
