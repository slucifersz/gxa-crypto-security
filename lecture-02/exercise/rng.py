"""第 2 讲练习：把每个 raise NotImplementedError 换成你的代码。

判分：uv run pytest lecture-02/tests

只在本仓库给出的测试数据上练习，不要拿别人的钱包试。
"""
import importlib.util
from pathlib import Path

# 进阶题要用第 1 讲你自己写的 address(priv)
_spec = importlib.util.spec_from_file_location(
    "ecc", Path(__file__).resolve().parents[2] / "lecture-01" / "exercise" / "ecc.py")
ecc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ecc)


def key_from_seed(t):
    """重现有漏洞的测试程序：用时间戳 t 给 Python 的 random 播种，再取 256 位当私钥。

    返回一个整数。
    """
    raise NotImplementedError


def find_seed(target_key, start, end):
    """在 start 到 end 之间（两端都算）逐个试时间戳，返回使 key_from_seed(t) == target_key 的 t。

    找不到返回 None。
    """
    raise NotImplementedError


def find_seed_by_address(target_address, start, end):
    """进阶：只知道地址（小写，带 0x），在 start 到 end 之间（两端都算）找出时间戳 t。

    用 ecc.address 把每个候选私钥算成地址再比较。找不到返回 None。
    """
    raise NotImplementedError
