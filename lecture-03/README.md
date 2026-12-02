# 第 3 讲：助记词、派生与 keystore

- 事故：Slope 钱包 2022
- 语言：Python

## 练习

打开 `exercise/bip.py`，把每个 `raise NotImplementedError` 换成你的代码。哈希用标准库 `hashlib` 和 `hmac`。

必做：

1. `mnemonic_to_seed(mnemonic, passphrase="")`：BIP-39，PBKDF2-HMAC-SHA512，2048 轮，盐是 `"mnemonic" + passphrase`，返回 64 字节种子。助记词和盐都要先做 NFKD 规范化。
2. `ckd_priv(k, c, i)`：BIP-32 的一步派生，返回 `(子私钥, 子链码)`。普通编号（i < 2³¹）用压缩公钥，硬化编号（i ≥ 2³¹）用 `0x00 + 私钥`。
3. `derive_path(seed, path)`：先用 `HMAC-SHA512(b"Bitcoin seed", seed)` 算主密钥，再沿 `"m/44'/60'/0'/0/0"` 这样的路径一路派生，返回 `(私钥, 链码)`。

压缩公钥已经写好，是 `compressed_pubkey(k)`，它用到第 1 讲的 `mul`。最后用第 1 讲的 `address` 把私钥变成地址，所以要先做完第 1 讲。

进阶：

4. `recover_parent(K_par, c_par, k_child, i)`：已知父扩展公钥（压缩公钥 `K_par` 和链码 `c_par`）和一个普通子私钥，求父私钥。`i` 是硬化编号时抛出 `ValueError`。

**abandon 助记词是公开的测试值，任何人都能算出它的私钥。只在本仓库给出的测试数据上练习，不要拿别人的钱包试，也不要往测试地址里存资产。**

### 测试检查什么

| 测试 | 内容 |
|---|---|
| `test_1_mnemonic_to_seed` | abandon 助记词、空 passphrase 的种子 `5eb00bbd…ce9e38e4`；乱写的单词也能得出种子（不检查校验和） |
| `test_2_trezor_vectors` | BIP-39 官方测试向量，passphrase 为 TREZOR：种子和主私钥 |
| `test_3_nfkd` | `é` 的两种写法得出同一个种子 |
| `test_4_ckd_priv` | BIP-32 测试向量 1：硬化一步、普通一步 |
| `test_5_bip32_vector1` | BIP-32 测试向量 1 的整条路径 `m/0'/1/2'/2/1000000000` |
| `test_6_abandon_addresses` | `m/44'/60'/0'/0/0`、`/1`、`/2` 三个地址，第一个是 `0x9858…Ea94` |
| `test_7_recover_parent` | 进阶：由 `m/0'` 的扩展公钥和 `m/0'/1` 的私钥反推 `m/0'` 的私钥；硬化编号要报错 |
| `test_8_leaked_branch` | 进阶：泄露 `m/44'/60'/0'/0` 的扩展公钥和第一个地址的私钥，反推整条分支，算出第二个地址 |

BIP-32 和 BIP-39 的期望值直接抄自官方文档里的 xprv / xpub 字符串，测试文件里有一个小的 base58 解码函数把私钥和链码取出来。

### 和讲解的对应

函数名 `mnemonic_to_seed`、`ckd_priv`、`derive_path`、`recover_parent` 和讲解一致。讲解里没有的：

- `compressed_pubkey(k)` 是给好的辅助函数。
- 路径里的硬化标记 `'` 和 `H` 都要认。
- 地址测试比较的是小写地址，和第 1 讲的 `address` 一样；讲解里的 `0x9858EfFD…EcaEda94` 是带大小写校验的写法（EIP-55），是同一个地址。
- BIP-32 规定 IL ≥ n 或子私钥为 0 时跳到下一个编号，概率约 2⁻¹²⁷，练习里不要求处理。

## 判分

```bash
uv run pytest lecture-03/tests
```

参考答案在 `solution/`，做完再看。用 `GXA_SOLUTION=1 uv run pytest lecture-03/tests` 可以检查参考答案。
