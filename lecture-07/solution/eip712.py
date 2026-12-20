"""第 7 讲参考答案。"""
import importlib.util
from pathlib import Path

from Crypto.Hash import keccak

_spec = importlib.util.spec_from_file_location(
    "ecdsa", Path(__file__).resolve().parents[2] / "lecture-04" / "solution" / "ecdsa.py")
ecdsa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecdsa)
ecc = ecdsa.ecc

SECP256K1 = ecdsa.SECP256K1

PERMIT_TYPE = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"


def keccak256(data):
    return keccak.new(digest_bits=256, data=data).digest()


def enc_uint(x):
    return x.to_bytes(32, "big")


def enc_address(addr):
    return bytes(12) + bytes.fromhex(addr[2:])


def type_hash(type_string):
    return keccak256(type_string.encode())


def domain_separator(name, version, chain_id, verifying_contract):
    return keccak256(type_hash(DOMAIN_TYPE)
                     + keccak256(name.encode())
                     + keccak256(version.encode())
                     + enc_uint(chain_id)
                     + enc_address(verifying_contract))


def permit_struct_hash(owner, spender, value, nonce, deadline):
    return keccak256(type_hash(PERMIT_TYPE)
                     + enc_address(owner)
                     + enc_address(spender)
                     + enc_uint(value)
                     + enc_uint(nonce)
                     + enc_uint(deadline))


def typed_digest(domain_sep, struct_hash):
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)


def pubkey_address(Q):
    x, y = Q
    return "0x" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[-20:].hex()


def recover_address(digest, r, s, v):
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
# 进阶题
# ---------------------------------------------------------------------------

CLAIM_TYPE = "Claim(address to,uint256 amount)"
NAIVE_DOMAIN_TYPE = "EIP712Domain(string name,address verifyingContract)"


def naive_digest(vault_address, to, amount):
    dom = keccak256(type_hash(NAIVE_DOMAIN_TYPE) + keccak256(b"NaiveVault") + enc_address(vault_address))
    st = keccak256(type_hash(CLAIM_TYPE) + enc_address(to) + enc_uint(amount))
    return typed_digest(dom, st)


class NaiveVault:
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
    return [eth_vault.claim(to, amount, sig),
            eth_vault.claim(to, amount, sig),
            op_vault.claim(to, amount, sig)]


FIXED_CLAIM_TYPE = "Claim(address to,uint256 amount,uint256 nonce,uint256 deadline)"


class FixedVault(NaiveVault):
    def __init__(self, chain_id, address, signer, balance):
        super().__init__(chain_id, address, signer, balance)
        self.nonce = 0

    def digest(self, to, amount, deadline):
        dom = domain_separator("FixedVault", "1", self.chain_id, self.address)
        st = keccak256(type_hash(FIXED_CLAIM_TYPE) + enc_address(to) + enc_uint(amount)
                       + enc_uint(self.nonce) + enc_uint(deadline))
        return typed_digest(dom, st)

    def claim(self, to, amount, deadline, sig, now):
        if now > deadline:
            return False
        r, s, v = sig
        if recover_address(self.digest(to, amount, deadline), r, s, v) != self.signer:
            return False
        if amount > self.balance:
            return False
        self.nonce += 1
        self.balance -= amount
        self.paid.append((to, amount))
        return True
