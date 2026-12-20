"""第 7 讲练习：把每个 raise NotImplementedError 换成你的代码。

判分：uv run pytest lecture-07/tests

只在本仓库给出的测试数据上练习，不要拿别人的签名试。
"""
import importlib.util
from pathlib import Path

from Crypto.Hash import keccak

# 要用第 4 讲你自己写的 recover_pubkey（它又用到第 1 讲的 ecc.py）
_spec = importlib.util.spec_from_file_location(
    "ecdsa", Path(__file__).resolve().parents[2] / "lecture-04" / "exercise" / "ecdsa.py")
ecdsa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecdsa)
ecc = ecdsa.ecc

SECP256K1 = ecdsa.SECP256K1

PERMIT_TYPE = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"


def keccak256(data):
    """已经写好：以太坊用的 Keccak-256。不要换成 hashlib.sha3_256，两者的填充不同，结果不一样。"""
    return keccak.new(digest_bits=256, data=data).digest()


# ---------------------------------------------------------------------------
# 必做题
# ---------------------------------------------------------------------------

def type_hash(type_string):
    """类型字符串（str）的 Keccak-256，返回 32 字节的 bytes。

    例：type_hash(PERMIT_TYPE) 以 6e71edae 开头。
    """
    raise NotImplementedError


def domain_separator(name, version, chain_id, verifying_contract):
    """EIP-712 的域分隔符，返回 32 字节的 bytes。

    keccak256( type_hash(DOMAIN_TYPE) ‖ keccak256(name) ‖ keccak256(version)
               ‖ chain_id 的 32 字节大端 ‖ verifying_contract 的 32 字节编码 )

    - name、version 是字符串，长短不定，先取它们（UTF-8 字节）的 Keccak 哈希；
    - 整数编成 32 字节大端：x.to_bytes(32, "big")；
    - 地址是 "0x" 开头的 40 个十六进制字符，即 20 字节，前面补 12 个零字节凑成 32 字节。
    """
    raise NotImplementedError


def permit_struct_hash(owner, spender, value, nonce, deadline):
    """EIP-2612 permit 消息的 hashStruct，返回 32 字节的 bytes。

    keccak256( type_hash(PERMIT_TYPE) ‖ owner ‖ spender ‖ value ‖ nonce ‖ deadline )
    每个字段都编成 32 字节，编法同上。
    """
    raise NotImplementedError


def typed_digest(domain_sep, struct_hash):
    """最终被签的摘要：keccak256( 0x19 ‖ 0x01 ‖ domain_sep ‖ struct_hash )，返回 32 字节的 bytes。"""
    raise NotImplementedError


# ---------------------------------------------------------------------------
# 已经写好：由摘要和签名恢复地址
# ---------------------------------------------------------------------------

def pubkey_address(Q):
    """公钥 → 以太坊地址（小写，带 0x）。就是第 1 讲 address 的后半段。"""
    x, y = Q
    return "0x" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[-20:].hex()


def recover_address(digest, r, s, v):
    """由 32 字节摘要和签名 (r, s, v) 恢复签名者地址；签名不合格返回 None。

    v 按以太坊的写法：27 表示 R 的纵坐标是偶数，28 表示奇数。
    """
    if v not in (27, 28):
        return None
    n = SECP256K1[1]
    if not (1 <= r < n and 1 <= s < n):
        return None
    try:
        Q = ecdsa.recover_pubkey(int.from_bytes(digest, "big"), r, s, v - 27)
    except ValueError:
        return None
    if Q is None:
        return None
    return pubkey_address(Q)


# ---------------------------------------------------------------------------
# 进阶题：摘要里既没有链 ID 也没有 nonce 的金库
# ---------------------------------------------------------------------------

CLAIM_TYPE = "Claim(address to,uint256 amount)"
NAIVE_DOMAIN_TYPE = "EIP712Domain(string name,address verifyingContract)"


def _enc_address(addr):
    return bytes(12) + bytes.fromhex(addr[2:])


def naive_digest(vault_address, to, amount):
    """已经写好：NaiveVault 的摘要。域里只有名字和合约地址，消息里只有收款人和金额。"""
    dom = keccak256(keccak256(NAIVE_DOMAIN_TYPE.encode()) + keccak256(b"NaiveVault") + _enc_address(vault_address))
    st = keccak256(keccak256(CLAIM_TYPE.encode()) + _enc_address(to) + amount.to_bytes(32, "big"))
    return keccak256(b"\x19\x01" + dom + st)


class NaiveVault:
    """已经写好：有漏洞的金库。签名者对得上就付钱。

    chain_id 记下了，但摘要里没用它；也没有 nonce，同一个签名永远有效。
    """

    def __init__(self, chain_id, address, signer, balance):
        self.chain_id = chain_id
        self.address = address
        self.signer = signer
        self.balance = balance
        self.paid = []

    def claim(self, to, amount, sig):
        r, s, v = sig
        if recover_address(naive_digest(self.address, to, amount), r, s, v) != self.signer:
            return False
        if amount > self.balance:
            return False
        self.balance -= amount
        self.paid.append((to, amount))
        return True


def replay(eth_vault, op_vault, to, amount, sig):
    """进阶：sig 是签名者为“付给 to 共 amount”签的一次授权。

    eth_vault 在链 1 上，op_vault 在链 10 上，两者地址和签名者都相同。
    用这一个签名在 eth_vault 上领两次，再到 op_vault 上领一次，
    按顺序返回三次 claim 的结果（一个含三个布尔值的 list）。
    """
    raise NotImplementedError


FIXED_CLAIM_TYPE = "Claim(address to,uint256 amount,uint256 nonce,uint256 deadline)"


class FixedVault(NaiveVault):
    """进阶：改好的金库。域里有链 ID 和合约地址，消息里有 nonce 和截止时间。"""

    def __init__(self, chain_id, address, signer, balance):
        super().__init__(chain_id, address, signer, balance)
        self.nonce = 0

    def digest(self, to, amount, deadline):
        """返回这次领取要签的摘要（32 字节）。

        域：domain_separator("FixedVault", "1", self.chain_id, self.address)
        消息：keccak256( type_hash(FIXED_CLAIM_TYPE) ‖ to ‖ amount ‖ self.nonce ‖ deadline )，每项 32 字节
        摘要：typed_digest(域, 消息)
        """
        raise NotImplementedError

    def claim(self, to, amount, deadline, sig, now):
        """now 晚于 deadline 返回 False；签名者对不上 self.signer 返回 False；余额不够返回 False。

        通过以后：self.nonce 加一，扣余额，把 (to, amount) 加进 self.paid，返回 True。
        """
        raise NotImplementedError
