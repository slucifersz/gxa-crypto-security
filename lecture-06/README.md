# 第 6 讲：验签错误与签名可塑性

- 事故：Wormhole 2022
- 语言：Python

## 练习

打开 `exercise/malleability.py`，把每个 `raise NotImplementedError` 换成你的代码。练习要用第 4 讲你写的 `recover_pubkey`（它又用到第 1 讲的 `ecc.py`），先把那两讲做完。

本讲的 `v` 按以太坊 `ecrecover` 的写法：27 表示 R 的纵坐标是偶数，28 表示奇数。第 4 讲的 `recover_pubkey` 用 0 / 1，换算是 `v − 27`。

必做：

1. `twin(r, s, v)`：返回孪生签名 `(r, n − s, v′)`，`v′` 是另一种奇偶（27 ↔ 28）。
2. `is_low_s(s)`：`s ≤ ⌊n/2⌋` 时返回 `True`。
3. `safe_recover(z, r, s, v)`：恢复签名者公钥，任何问题都返回 `None`：`v` 不是 27 或 28，`r`、`s` 不在 [1, n − 1] 内，高 s，`r` 不是曲线上点的横坐标，恢复结果是无穷远点。

进阶：

4. `replay(order, sig)`：文件里给了一个有漏洞的金库 `Vault`，它用签名本身当“已用”标记，验签用的 `ecrecover_like` 和以太坊的 `ecrecover` 一样不检查 low-s。`sig` 已经领过一次钱，返回另一个签名，让同一张订单再领一次。不能用私钥。
5. `FixedVault.claim(order, sig)`：改好的金库。用 `safe_recover` 验签，用过的记录改成订单的哈希 `order_hash(order)`，同一张订单换成什么签名都只能领一次。

`order_hash`、`ecrecover_like`、`Vault` 已经写好。

### 测试检查什么

| 测试 | 内容 |
|---|---|
| `test_1_twin_toy` | 讲解里的例子：小曲线上 (12, 25, 27) 的孪生是 (12, 6, 28) |
| `test_2_twin_secp256k1` | secp256k1 上的孪生签名恢复出同一个签名者；孪生两次回到原签名 |
| `test_3_is_low_s` | 小曲线上 15 是低、16 是高（n/2 = 15.5）；secp256k1 的 ⌊n/2⌋ 和 ⌊n/2⌋ + 1 |
| `test_4_safe_recover_toy` | (12, 6, 28) 恢复出 Q = (25, 18)；(12, 25, 27) 是高 s，返回 `None` |
| `test_5_safe_recover_rejects_zero_signature` | (0, 0) 对任何消息都返回 `None` |
| `test_6_safe_recover_rejects_bad_ranges` | `v` 为 29 或 1、`r = n`、`s = n`、`s = 0`、横坐标不在曲线上，都返回 `None` |
| `test_7_safe_recover_never_returns_infinity` | 恢复结果是无穷远点时返回 `None` |
| `test_8_safe_recover_secp256k1` | 一对孪生签名里只有 low-s 的那一个通过 |
| `test_9_replay_pays_twice` | 进阶：同一张订单在 `Vault` 里领两次 |
| `test_10_fixed_vault` | 进阶：`FixedVault` 对同一张订单只付一次，高 s 和对不上订单的签名都拒绝 |

测试私钥、nonce 和订单都是课程自己生成的公开数据，任何人都能算出私钥，不要往对应地址里存资产。

### 和讲解的对应

函数名 `twin`、`is_low_s`、`safe_recover`、`claim` 和讲解一致。讲解里没有的：

- `replay` 是进阶题第一步的函数名，讲解里只说“用孪生签名把同一张订单领两次”。
- 讲解里说 `safe_recover` 输入 z、r、s、v；“永不返回零值”在 Python 里就是不返回无穷远点，失败一律返回 `None`。
- `order_hash`、`ecrecover_like`、`Vault` 是给好的辅助代码。

## 判分

```bash
uv run pytest lecture-06/tests
```

参考答案在 `solution/`，做完再看。用 `GXA_SOLUTION=1 uv run pytest lecture-06/tests` 可以检查参考答案。
