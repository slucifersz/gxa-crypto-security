"""第 2 讲参考答案。"""
import importlib.util
import random
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "ecc", Path(__file__).resolve().parents[2] / "lecture-01" / "solution" / "ecc.py")
ecc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecc)


def key_from_seed(t):
    # 和讲解里的 random.seed(t) 再 random.getrandbits(256) 结果相同；
    # 用单独的 Random 对象，不改动全局的 random 状态
    return random.Random(t).getrandbits(256)


def find_seed(target_key, start, end):
    for t in range(start, end + 1):
        if key_from_seed(t) == target_key:
            return t
    return None


def find_seed_by_address(target_address, start, end):
    target_address = target_address.lower()
    for t in range(start, end + 1):
        k = key_from_seed(t)
        if not 1 <= k < ecc.N:   # 概率约 2⁻¹²⁸，不是合法私钥就跳过
            continue
        if ecc.address(k) == target_address:
            return t
    return None
