"""第 2 讲判分。默认测 exercise/；设 GXA_SOLUTION=1 测参考答案。

下面的私钥和地址都是课程用 key_from_seed 生成的测试数据，不对应任何真实钱包。
"""
import importlib.util
import os
from pathlib import Path

_which = "solution" if os.environ.get("GXA_SOLUTION") else "exercise"
_spec = importlib.util.spec_from_file_location("rng", Path(__file__).parent.parent / _which / "rng.py")
rng = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rng)

DAY = 86_400


def test_1_key_from_seed():
    # 固定测试向量：时间戳 1700000000（2023-11-14 22:13:20 UTC）
    assert rng.key_from_seed(1_700_000_000) == 0xB1C07668D1797B7FF63CBED91E68977D6B4B2D0C310F9FCB579CFC715210160B
    assert rng.key_from_seed(1_690_000_000) == 0x4B05FD272972E66165CF749FACD1A0A4F5E098200447D3BE0EB0C27AEB8F9729
    k = rng.key_from_seed(12345)
    assert isinstance(k, int) and 0 <= k < 2**256
    assert rng.key_from_seed(12345) == k          # 同一个种子，同一个私钥


def test_2_find_seed():
    target = 0xBFEECF7BC9CC01B735A47AC6F6838F748DB4987F012C01AE4E371D0B2A419C6A
    assert rng.find_seed(target, 1_691_234_000, 1_691_235_000) == 1_691_234_567


def test_3_window_ends():
    target = 0x4B05FD272972E66165CF749FACD1A0A4F5E098200447D3BE0EB0C27AEB8F9729   # t = 1690000000
    assert rng.find_seed(target, 1_690_000_000, 1_690_000_100) == 1_690_000_000   # 在左端
    assert rng.find_seed(target, 1_689_999_900, 1_690_000_000) == 1_690_000_000   # 在右端
    assert rng.find_seed(target, 1_690_000_001, 1_690_000_100) is None            # 不在窗内


def test_4_one_day():
    # 时间窗是一整天，私钥在最后一秒生成
    target = 0x0A7AE50AF576A28199A6ED069639FE67A9B5642FE00A9BF2F381284030A50DA3
    assert rng.find_seed(target, 1_700_000_000, 1_700_000_000 + DAY - 1) == 1_700_086_399


def test_5_by_address():
    # 进阶：只给地址。要先完成第 1 讲的 address
    addr = "0xf5784da31b5091dd80e25e53434e1f0ee04f66d4"
    assert rng.find_seed_by_address(addr, 1_704_067_200, 1_704_067_319) == 1_704_067_297
