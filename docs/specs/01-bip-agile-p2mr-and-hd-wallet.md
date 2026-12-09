# Spec 01: BIP-AgileHD 正交密钥派生与多叶 P2MR 见证协议规范

- **状态**: Draft v0.1.0
- **依赖规范**: `Spec 00`
- **关联标准**: BIP-32, BIP-39, BIP-341, BIP-350 (Bech32m), BIP-360 (P2MR)

## 1. Witness v2 `P2MR` 地址与见证结构

### 1.1 锁定脚本（ScriptPubKey）与地址编码
BitAgile 兼容 BIP-360 的 Witness Version 2 输出格式，彻底移除 Taproot (`P2TR`) 中的裸公钥直付路径（Key-Path Spend），链上输出仅包含 32 字节脚本树默克尔根 `M`：

- **ScriptPubKey**: `OP_2 <32-byte MerkleRoot M>`（总长 34 字节：`0x52 0x20 <M>`）
- **地址编码**: 采用 BIP-350 `Bech32m` 编码，主网人类可读前缀为 `bc1z...`（测试网/Signet/Regtest 对应 `tb1z...` / `bcrt1z...`）。
- **抗量子静态隐私性**：在 UTXO 未花费前，链上仅存在带标签 SHA-256 哈希值，零代数公钥暴露，天然抵御针对静态地址的长周期量子破解。

### 1.2 控制块（Control Block）与证明路径
花费 `P2MR` 输出时，输入见证栈（Witness Stack）结构定义为：

```text
[ <套件特定见证元素 1..k>, <Tapscript 字节码 S>, <Control Block C> ]
```

由于无需像 BIP-341 那样在控制块中携带 32 字节内部椭圆曲线公钥（Internal Pubkey），BitAgile 兼容紧凑控制块格式：
- **长度**: `1 + 32 * m` 字节（`m` 为该脚本叶在默克尔树中的深度，`0 <= m <= 128`；相比 Taproot 省去 32 字节无用椭圆曲线公钥）。
- **首字节**: `control_byte = leaf_version & 0xfe`（最低位保留为 0 或用于未来版本扩展标识）。
- **后续字节**: `m` 个 32 字节默克尔兄弟节点哈希 `h_1, h_2, ..., h_m`。
- **默克尔根重构校验**:
  1. 计算叶哈希：`k_0 = TaggedHash("TapLeaf/BitAgile", leaf_version || compact_size(len(S)) || S)`
  2. 对 `i = 1..m` 按字典序拼接哈希：`k_i = TaggedHash("TapBranch", min(k_{i-1}, h_i) || max(k_{i-1}, h_i))`
  3. 验证 `k_m == M`（严格常量时间比较）。

## 2. `leaf_version` 密码学套件注册表（Cipher Suite Registry）

BitAgile 将控制块中的偶数 `leaf_version` 字节编码为**一级密码学引擎分发表**，使协议外框不变即可并行承载多种验证引擎：

| `leaf_version` | 套件代号 | 困难问题假设 | 栈内子算法标识 (`alg_tag`) | 典型公钥 + 签名体积 |
| :--- | :--- | :--- | :--- | :--- |
| `0xc0` | `SUITE_CLASSICAL` | `secp256k1` ECDLP | BIP-342 默认 `OP_CHECKSIG` (Schnorr) | `32 B + 64 B = 96 B` |
| `0xc2` | `SUITE_LATTICE` | 结构化格 (NTRU / MLWE) | `0x01`: FN-DSA-512<br>`0x02`: FN-DSA-1024<br>`0x03`: ML-DSA-44<br>`0x04`: ML-DSA-65 | `897 B + 666 B = 1,563 B` (FN-512)<br>`1,312 B + 2,420 B = 3,732 B` (ML-44) |
| `0xc4` | `SUITE_HASH_NATIVE` | 纯对称哈希 (SHA-256) | `0x10`: SHRINCS 有状态/无状态混合<br>`0x11`: SHRIMPS 多设备有状态<br>`0x12`: SLH-DSA-SHA2-128s | `48 B + 548 B = 596 B` (SHRINCS 紧凑)<br>`48 B + 2,564 B = 2,612 B` (SHRIMPS)<br>`32 B + 7,856 B = 7,888 B` (SLH-128s) |
| `0xc6` | `SUITE_STARK_VM` | 对称哈希碰撞抗性 (FRI) | 由脚本叶内 `vk_hash` (32 B) 动态绑定任意链下 AIR 电路 | 电路承诺 `32 B` + 聚合分摊证明（批量下平均每输入 `≤ 150 B`） |
| `0xc8..0xfe` | `SUITE_RESERVED` | 预留扩展槽位 | 未激活前具备 `OP_SUCCESS` 语义（可供未来软分叉无损启用） | 待定 |

### 2.1 脚本叶最小模板规范
在 `0xc2` 与 `0xc4` 叶版本中，为减小脚本冗余，标准单签脚本叶格式统一为：
```text
<alg_tag: 1 byte> <pk_commitment: 32 bytes> OP_CHECKAGILESIG
```
其中 `pk_commitment = TaggedHash("BitAgile/PK", alg_tag || raw_public_key)`。完整原始公钥 `raw_public_key` 与签名 `signature` 仅在花费时放入见证栈 `[ <signature>, <raw_public_key> ]` 提交，确保脚本叶自身恒定为 35 字节。

在 `0xc6`（`SUITE_STARK_VM`）叶版本中，标准脚本叶格式为：
```text
<air_vk_hash: 32 bytes> <account_pubkey_hash: 32 bytes> OP_STARK_VERIFY
```
其中 `air_vk_hash` 唯一标识链下签名验证电路的算术约束规范，从而在不升级共识代码的情况下绑定任意新算法（详见 `Spec 03`）。

## 3. `BIP-AgileHD`：单助记词正交密钥树派生规范

为了不破坏用户备份 12/24 个 BIP-39 助记词的习惯，同时严防椭圆曲线非强化派生（Unhardened BIP-32）在公钥暴露后连带泄露兄弟密钥的问题，BitAgile 规定**全路径强化派生（All-Hardened Derivation）+ 算法域分离熵扩展**：

### 3.1 标准强化派生路径
从 BIP-39 64 字节主种子 `S` 出发，采用基于纯 HMAC-SHA512 的强化密钥树（不依赖 `secp256k1` 群加法实现父子派生）：

```text
m / 360' / coin_type' / account' / suite_family' / role' / address_index'
```

各层级定义：
- `360'`: BitAgile 抗量子敏捷协议固定 Purpose。
- `coin_type'`: `0'` 为 Bitcoin 主网，`1'` 为 Testnet / Signet / Regtest。
- `account'`: 账户索引（`0'`, `1'`, ...）。
- `suite_family'`: 正交密码学族标识：
  - `0'`: `secp256k1` 经典 Schnorr 分支
  - `1'`: 结构化格密码分支（`FN-DSA` / `ML-DSA`）
  - `2'`: 纯对称哈希签名分支（`SHRIMPS` / `SLH-DSA`）
  - `3'`: `STARK_VM` 链下电路绑定密钥分支（如 SQIsign 或新兴候选方案）
- `role'`: `0'` 外部收款地址，`1'` 内部找零地址，`2'` 紧急熔断救援目标地址。
- `address_index'`: 地址序号（`0'`, `1'`, ...）。

### 3.2 确定性密钥生成器域分离（Domain-Separated DRBG）
由于格密码（如 `FN-DSA` 高斯采样建钥）与哈希签名需要远超 32 字节的随机熵流，在到达叶节点熵 `leaf_entropy_32` 后，统一通过 `SHAKE256`（或 `HKDF-SHA512`）带算法标签扩展为确定性字节流供对应 `KeyGen` 消费：

```text
stream = SHAKE256("BitAgile-KeyGen-v1" || suite_id_byte || alg_tag_byte || leaf_entropy_32)
(pk, sk) = Suite::keygen_from_drbg(stream)
```

任何符合规范的实现对同一助记词与路径必须产出逐比特一致的 `(pk, sk)`，从而保证跨钱包恢复的 100% 确定性。

### 3.3 默认三叶平衡默克尔树布局
对每个 `address_index'`，钱包默认构造一棵深度为 1 或 2 的霍夫曼最优默克尔树（高频低成本分支置于深度 1，低频逃生分支置于深度 2）：

```text
                 [ P2MR Merkle Root M ]
                    /              \
         (深度 1: 日常主力叶)       [ Branch_Backup ]
          0xc0 Schnorr (现阶段)       /            \
          或 0xc2 FN-DSA (迁移后)  (深度 2: 正交主力)  (深度 2: 终极逃生)
                                  0xc2 FN-DSA/ML-DSA  0xc4 SHRIMPS + 0xc6 STARK
```
- 在 `secp256k1` 处于 `S0` 安全期时，日常花费走深度 1 左叶，控制块仅 `1 + 32 = 33` 字节，总见证开销与传统单签几乎等价。
- 当 `0xc0` 进入 `S2` 熔断后，钱包自动切入右子树深度 2 分支，控制块仅增加 32 字节（总 65 字节），收款地址 `M` 全程无需改变。

## 4. 有状态哈希分支（`SHRIMPS`）防回滚工程约束

当唤醒 `0xc4` 中的有状态紧凑哈希签名（`SHRINCS` / `SHRIMPS`）时，一次性签名（WOTS+ / XMSS 子树）计数器的回滚重用会导致伪造风险。钱包必须执行以下四条强制安全策略：

1. **单地址单次花费原则（UTXO-Once Policy）**：钱包正常不会复用地址；只要每个 `address_index'` 仅花费一次，计数器恒为 `0`，从根源上消除状态同步问题。
2. **多设备槽位硬隔离（`device_slot_id`）**：针对地址被外部重复打款的被动复用场景，启用 `SHRIMPS` 参数集（预设上限 `N_dev = 1024` 个独立设备槽位）。每台新初始化或从助记词恢复的钱包设备在首次解锁时随机生成并持久化唯一的 `device_slot_id in [0, 1023]`，不同设备各自拥有互不重叠的签名叶区间，无需跨设备同步状态。
3. **先写状态后吐签名（Write-Ahead Monotonic Lock）**：`sign()` 接口必须在签名字节返回内存前，将单调递增的 `(address_index, device_slot_id, next_counter)` 通过原子 `fsync` 写入加密状态库并校验世代号（Generation UUID）。
4. **状态丢失自动降级无状态路径**：若钱包检测到本地计数器数据库损坏或世代号校验失败，必须永久锁死该密钥的有状态紧凑路径，自动回退至同一密钥种子派生的无状态 `SLH-DSA` / `SHRINCS-Stateless`（约 5,777 B）路径花费，确保**状态丢失仅损失手续费效率，绝不损失资金安全**。

## 5. 无感故障转移选择器（`FailoverSelector`）路由算法

钱包在构造交易见证前，结合本地缓存并经多源开发者多签认证的**套件健康度策略清单（Suite Health Manifest）**执行确定性选路：

1. 枚举当前待花费 UTXO 默克尔树中的所有可用叶 `L_i`。
2. 剔除当前网络状态下处于 `DisabledS2` 的叶。
3. 若剩余可用叶包含 `ActiveS0` 分支，按预期虚拟字节成本 `vbytes(L_i) = (witness_bytes(L_i) + control_block_bytes(L_i)) / 4` 升序排列，若启用了批量 `STARK` 聚合服务且分摊后成本更低则优先路由至 `0xc6`，否则选择成本最低的 `ActiveS0` 叶。
4. 若某 UTXO 仅剩 `IsolatedS1` 叶可用，钱包自动触发**“顺带自愈找零”**：正常满足用户的支付输出（若接收方已是合格 `P2MR` 地址），同时强制将找零输出构造为剔除了该 `S1` 脆弱算法的新一代三叶 `P2MR` 地址。
