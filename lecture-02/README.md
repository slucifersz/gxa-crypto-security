# 第 2 讲：随机数与熵

- 事故：Profanity / Wintermute 2022、Milk Sad 2023
- 语言：Python

## 练习

一个测试程序用 Unix 时间戳（秒）给 Python 的 `random` 播种，再取 256 位当私钥：

```python
random.seed(t)
k = random.getrandbits(256)
```

题目会告诉你私钥是在哪个时间窗里生成的。打开 `exercise/rng.py`，把每个 `raise NotImplementedError` 换成你的代码：

1. `key_from_seed(t)`：对给定的时间戳 t 重现上面的过程，返回私钥
2. `find_seed(target_key, start, end)`：在 start 到 end 之间（两端都算）逐个试时间戳，找出生成 `target_key` 的那个 t；找不到返回 `None`
3. 进阶：`find_seed_by_address(target_address, start, end)`：只给地址，不给私钥。用第 1 讲你写的 `address` 把每个候选私钥算成地址再比较

一天只有 86,400 秒，第 2 题搜完一整天不到一秒。第 3 题每个候选都要做一次椭圆曲线标量乘法，慢得多，所以测试只给了 120 秒的时间窗。

进阶题会导入 `lecture-01/exercise/ecc.py`，要先做完第 1 讲的 `address`。

**只在本仓库给出的测试数据上练习，不要拿别人的钱包试。**

### 测试检查什么

| 测试 | 内容 |
|---|---|
| `test_1_key_from_seed` | 固定测试向量：给定时间戳，私钥必须完全一致 |
| `test_2_find_seed` | 在一段时间窗里找出准确的种子 |
| `test_3_window_ends` | 种子恰好在时间窗左端、右端，以及不在窗内（返回 `None`） |
| `test_4_one_day` | 时间窗是一整天，私钥在最后一秒生成 |
| `test_5_by_address` | 进阶：只给地址 |

### 和讲解的对应

函数名 `key_from_seed`、`find_seed` 和讲解一致。讲解没有给进阶题的函数名，仓库里是 `find_seed_by_address`。

`random.seed(t)` 之后调 `random.getrandbits(256)`，和 `random.Random(t).getrandbits(256)` 结果相同。参考答案用后一种写法，不改动全局的 `random` 状态。

## 判分

```bash
uv run pytest lecture-02/tests
```

参考答案在 `solution/`，做完再看。用 `GXA_SOLUTION=1 uv run pytest lecture-02/tests` 可以检查参考答案。
