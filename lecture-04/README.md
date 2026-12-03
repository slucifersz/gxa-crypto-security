# 第 4 讲：ECDSA 与 nonce 重用

- 事故：PS3 2010、Anyswap 2021
- 语言：Python

## 练习

打开 `exercise/ecdsa.py`，把每个 `raise NotImplementedError` 换成你的代码。要用到第 1 讲你写的 `inv`、`add`、`mul`，所以要先做完第 1 讲的第 1–3 题。

曲线写成 `(p, n, G)` 三元组，每个函数最后一个参数 `curve` 默认是 `SECP256K1`。讲解里手算用的小曲线是 `TOY = (43, 31, (2, 12))`，即 y² = x³ + 7 (mod 43)，阶 31。

必做：

1. `sign(d, z, k, curve)`：返回 `(r, s)`。R = k·G，r = R 的横坐标 mod n，s = k⁻¹(z + r·d) mod n。
2. `verify(Q, z, r, s, curve)`：返回 `True` / `False`。先检查 1 ≤ r, s ≤ n − 1；再算 u₁ = z·s⁻¹、u₂ = r·s⁻¹，看 u₁·G + u₂·Q 的横坐标 mod n 是否等于 r。
3. `recover_key(z1, r1, s1, z2, r2, s2, curve)`：两条用同一个 k 签出的签名 → 私钥 d。k = (z1 − z2)(s1 − s2)⁻¹，d = r⁻¹(s1·k − z1)，都模 n。`r1 ≠ r2` 时抛出 `ValueError`。

**除法一律是乘以模 n 的逆元，不是模 p。** 这是本讲最容易写错的地方：点的坐标在模 p 下算，签名里的 r、s、k、d 在模 n 下算。

进阶：

4. `recover_pubkey(z, r, s, v, curve)`：由签名和恢复标识 v（0 表示 R 的纵坐标为偶数，1 表示奇数）求出公钥。Q = r⁻¹(s·R − z·G)。由横坐标求点的 `lift_x(x, parity, p)` 已经写好。

**secp256k1 的测试私钥和 nonce 都是公开的，任何人都能算出它们。只在本仓库给出的测试数据上练习，不要拿别人的签名试，也不要往测试地址里存资产。**

### 测试检查什么

| 测试 | 内容 |
|---|---|
| `test_1_sign_toy` | 小曲线：d = 7、k = 5 时，z = 10 和 z = 20 的签名分别是 (12, 25) 和 (12, 27)；k = 10 时 r = 42 mod 31 = 11 |
| `test_2_verify_toy` | 小曲线：两条签名都通过；孪生签名 (12, 6) 也通过；改了 s 或消息、r 或 s 超出范围都不通过 |
| `test_3_secp256k1_sign_verify` | 课程测试私钥用固定的 k 签两条消息，r 都以 `833f7ed5` 开头 |
| `test_4_recover_key_toy` | 由 (12, 25) 和 (12, 27) 解出私钥 7 |
| `test_5_recover_key_secp256k1` | 由上面两条 secp256k1 签名解出测试私钥 |
| `test_6_recover_key_needs_same_r` | r 不同要报错 |
| `test_7_recover_pubkey_toy` | 进阶：v = 0 得到公钥 (25, 18)；v = 1 得到无关的 (37, 36) |
| `test_8_recover_pubkey_secp256k1` | 进阶：v = 1 恢复出测试公钥，v = 0 不是 |

测试私钥是 `SHA-256("GXA lecture 4 test key") mod n`，固定的 nonce 是 `SHA-256("GXA lecture 4 repeated nonce") mod n`，消息哈希是 `"Send 1 ETH to Alice"`、`"Send 1 ETH to Bob"` 的 Keccak-256。这些只是练习数据，不是真实的交易格式。

### 和讲解的对应

函数名 `sign`、`verify`、`recover_key`、`recover_pubkey` 和讲解一致。讲解里没有的：

- 每个函数多一个 `curve` 参数，用来在小曲线和 secp256k1 之间切换。
- `lift_x` 是给好的辅助函数，只处理 p ≡ 3 (mod 4) 的情况，两条曲线都满足。
- `recover_pubkey` 只考虑 R 的横坐标就是 r 的情况（SEC 1 里 j = 0），不处理 x = r + n。
- 以太坊交易要求 low-s（s ≤ n/2），测试里的 secp256k1 签名是高 s，因为它只用来演示 nonce 重用；`verify` 不要求 low-s。

## 判分

```bash
uv run pytest lecture-04/tests
```

参考答案在 `solution/`，做完再看。用 `GXA_SOLUTION=1 uv run pytest lecture-04/tests` 可以检查参考答案。
