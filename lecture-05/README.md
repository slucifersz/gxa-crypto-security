# 第 5 讲：哈希与 Merkle 证明

- 事故：BNB Bridge 2022
- 语言：Python

## 练习

打开 `exercise/merkle.py`，把每个 `raise NotImplementedError` 换成你的代码。SHA-256 用标准库的 `hashlib.sha256`，文件里已经包成了 `sha256(b)`。所有哈希都是 32 字节的 `bytes`，不是十六进制字符串。

必做：

1. `leaf_hash(data)`：SHA-256(0x00 ‖ data)。
2. `node_hash(left, right)`：SHA-256(0x01 ‖ left ‖ right)。
3. `merkle_root(leaves)`：按 RFC 6962 §2.1 算一组叶子的根。空列表的根是 SHA-256(b"")；一个叶子的根是它的叶子哈希；n ≥ 2 时取小于 n 的最大 2 的幂 k，左边 k 个、右边其余的各算一个根，再用 `node_hash` 合起来。叶子数不是 2 的幂时不复制最后一个哈希。
4. `verify_inclusion(leaf, index, size, path, root)`：按 RFC 9162 §2.1.3.2 验证成员证明。`leaf` 是原始数据，`path` 是从下往上的兄弟哈希。左右由 `index` 和 `size` 决定，路径太短、太长、`index ≥ size` 都返回 `False`。步骤写在函数的注释里。

进阶：

5. `forge_plain()`：文件里给了讲解中那棵不加前缀的朴素树（根以 `9db1` 开头）和它的验证函数 `plain_verify(data, index, path, root)`。它不看树的大小，路径有几项就走几层。返回一份伪造证明 `(data, index, path)`，让它通过 `plain_verify`，而 `data` 不是 tx0–tx3 中的任何一个。测试还会把同一份伪造送进你写的 `verify_inclusion`（树大小 4，根 `f7ef…`），它必须拒绝。

`inclusion_path(leaves, index)` 已经写好，可以用它给自己的树生成证明来调试。

### 测试检查什么

| 测试 | 内容 |
|---|---|
| `test_1_leaf_hash` | tx0–tx3 的叶子哈希以 `a913`、`b535`、`8f96`、`dd92` 开头 |
| `test_2_node_hash` | M01 = `e7f5…`，M23 = `fb92…`，根 = `f7ef…`；左右交换结果不同 |
| `test_3_merkle_root_four` | `merkle_root([b"tx0", b"tx1", b"tx2", b"tx3"])` 以 `f7ef` 开头 |
| `test_4_merkle_root_sizes` | 叶子数 0 到 8 的根，包括 3、5、6、7 这些不是 2 的幂的情况 |
| `test_5_verify_inclusion_tx2` | 讲解里的例子：tx2 的证明 [tx3 的叶子哈希, M01] 通过；顺序、叶子、索引改了都不通过 |
| `test_6_verify_inclusion_all` | 叶子数 1 到 8，每个位置的正确证明都通过 |
| `test_7_verify_inclusion_rejects` | 路径多一项、少一项、换一个索引、`index ≥ size` 都不通过 |
| `test_8_rfc_rejects_internal_node_as_leaf` | 把 M01 的 64 字节输入当成叶子，加了前缀以后不通过 |
| `test_9_forge_plain` | 进阶：伪造通过 `plain_verify`，且数据不是 tx0–tx3 |
| `test_10_same_forgery_rejected_by_rfc` | 进阶：同一份伪造送进 `verify_inclusion` 不通过 |

叶子 `b"tx0"` … `b"tx7"` 是课程自己的示意数据，不是真实交易。

### 和讲解的对应

函数名 `leaf_hash`、`node_hash`、`merkle_root`、`verify_inclusion` 和讲解一致。讲解里没有的：

- `forge_plain` 是进阶题的函数名，讲解里只说“为不在树里的叶子伪造一份证明”。
- `inclusion_path`、`plain_verify` 是给好的辅助函数。
- 讲解第 12 段手算的是朴素树（根 `9db1…`），必做题用的是加前缀的树（根 `f7ef…`），两棵树的叶子都是 tx0–tx3。

## 判分

```bash
uv run pytest lecture-05/tests
```

参考答案在 `solution/`，做完再看。用 `GXA_SOLUTION=1 uv run pytest lecture-05/tests` 可以检查参考答案。
