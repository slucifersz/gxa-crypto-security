# 第 7 讲：签名绑定的上下文：链 ID 与 EIP-712

- 事故：Optimism OP 事件 2022、spWETH permit 盗签 2024
- 语言：Python

## 练习

打开 `exercise/eip712.py`，把每个 `raise NotImplementedError` 换成你的代码。练习要用第 4 讲你写的 `recover_pubkey`（它又用到第 1 讲的 `ecc.py`），先把那两讲做完。

哈希一律用 Keccak-256，文件里给好了 `keccak256`（来自 `Crypto.Hash.keccak`）。不要用 `hashlib.sha3_256`：标准 SHA3 的填充和以太坊用的 Keccak 不同，结果对不上。

编码规则：

- 整数编成 32 字节大端；
- 地址是 20 字节，前面补 12 个零字节凑成 32 字节；
- 字符串长短不定，先取它的 Keccak 哈希，用哈希代替。

必做：

1. `type_hash(type_string)`：类型字符串的 Keccak 哈希。
2. `domain_separator(name, version, chain_id, verifying_contract)`：按 `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)` 编码域字段，再哈希。
3. `permit_struct_hash(owner, spender, value, nonce, deadline)`：按 EIP-2612 的 `Permit(...)` 编码 permit 字段，再哈希。
4. `typed_digest(domain_separator, struct_hash)`：`keccak256(0x19 0x01 ‖ 域分隔符 ‖ 结构体哈希)`。

测试用的是真实的 spWETH permit：以太坊主网交易 `0xf7c00f18175cdea49f8fdad6a1d45edeb318f18f3009f51ab9f4675171c1d8fb`（区块 20,847,274）里，spWETH 合约 `0x59cd…71db` 收到的 permit 参数和签名。你算出的摘要要以 `2237563e` 开头，用给好的 `recover_address` 恢复出的签名者是 `0xaa15…ee57`。

进阶：

5. `replay(eth_vault, op_vault, to, amount, sig)`：文件里给了一个有漏洞的金库 `NaiveVault`，它的摘要里既没有链 ID 也没有 nonce。两个金库地址和签名者相同，一个在链 1，一个在链 10。用同一个签名在链 1 上领两次，再到链 10 上领一次。
6. `FixedVault.digest` 和 `FixedVault.claim`：改好的金库。域里放链 ID 和合约地址，消息里放 nonce 和截止时间，每领一次 nonce 加一。同样的三次提交只有第一次通过。

`keccak256`、`pubkey_address`、`recover_address`、`naive_digest`、`NaiveVault` 已经写好。

### 测试检查什么

| 测试 | 内容 |
|---|---|
| `test_1_type_hash` | `Permit(...)` 的 typeHash 是 `0x6e71edae…26c9`，`EIP712Domain(...)` 的是 `0x8b73c3c6…400f`；多一个空格结果就不同 |
| `test_2_domain_separator_spweth` | spWETH 的域分隔符等于合约报告的 `0xd848de32…229d`；版本、链 ID、合约地址改任何一项都不同；地址大小写不影响 |
| `test_3_permit_struct_hash` | 那份 permit 的结构体哈希是 `0xbb65912b…94ff`；nonce 改成 1 就不同 |
| `test_4_typed_digest_prefix` | 摘要前面有 `0x19 0x01` 两个字节 |
| `test_5_spweth_digest` | 摘要是 `0x2237563e…933d` |
| `test_6_recover_owner` | 用交易里的 (r, s, v) 恢复出 `0xaa15…ee57` |
| `test_7_context_changes_signer` | 同一组 r、s、v，换 nonce、换链 ID、换版本，恢复出的都不是 owner |
| `test_8_replay` | 进阶：一个签名在 `NaiveVault` 上领了三次（链 1 两次，链 10 一次） |
| `test_9_fixed_vault` | 进阶：`FixedVault` 只让第一次通过；签名者为新 nonce 重新签的可以再领 |
| `test_10_fixed_vault_deadline_and_amount` | 进阶：过期、金额或截止时间对不上签名，都拒绝，nonce 不变 |

spWETH 的数据是公开的链上记录。进阶题的测试私钥、金库地址和收款地址是课程自己生成的公开值，任何人都能算出私钥，不要往对应地址里存资产。

### 和讲解的对应

函数名 `type_hash`、`domain_separator`、`permit_struct_hash`、`typed_digest` 和讲解一致。讲解里没有的：

- 进阶题第一步的函数名是 `replay`，讲解里只说“用同一个签名领两次、换链 ID 再领一次”。
- 讲解里的金库叫 NaiveVault 和 FixedVault；`FixedVault` 要写的是 `digest` 和 `claim` 两个方法。
- `recover_address`、`pubkey_address` 是给好的辅助代码，内部用的是第 4 讲的 `recover_pubkey`，`v` 按以太坊写法取 27 或 28。

## 演示

```bash
uv run python lecture-07/demo/spweth_permit.py
```

一步步复算那份 spWETH permit 的域分隔符、结构体哈希和摘要，并恢复出签名者；再把链 ID 或 nonce 改掉，看恢复结果怎样变。

## 判分

```bash
uv run pytest lecture-07/tests
```

参考答案在 `solution/`，做完再看。用 `GXA_SOLUTION=1 uv run pytest lecture-07/tests` 可以检查参考答案。
