# Spec 03: 免分叉密码学虚拟化与跨输入签名聚合规范 (`STARK Crypto-VM`)

- **状态**: Draft v0.1.0
- **依赖规范**: `Spec 00`, `Spec 01`, `Spec 02`
- **参考技术栈**: Plonky3 / Circle STARKs (Mersenne-31 / KoalaBear 有限域 + SHA-256 / Blake3 FRI)

## 1. 核心设计哲学：把“改共识代码”变成“换链下电路”

比特币协议演进最大的瓶颈是共识层变更的高昂治理成本。如果在共识代码中依次硬编码 `OP_CHECKFALCON`、`OP_CHECKDILITHIUM`、`OP_CHECKSQISIGN`，每当一种算法的参数需要调优或出现新弱点，全网数万节点都必须协同升级二进制程序。

BitAgile 在 `leaf_version = 0xc6` (`SUITE_STARK_VM`) 中引入**密码学证明虚拟化（Proof-Virtualized Cryptography）**：
1. **共识层永久只认一件事**：验证一个基于纯对称哈希函数的透明零知识/简洁有效性证明（STARK，无需可信设置 Trusted Setup，且自身具备后量子安全性）。
2. **具体密码学算法退化为“数据”**：任何新兴签名算法（不论基于格、编码理论、多变量还是超奇异同源）的验证逻辑都被编译成标准化的算术约束表（AIR）及其 32 字节验证密钥承诺 `air_vk_hash`。
3. **即插即用**：钱包只需在生成新地址或找零时将新算法对应的 `air_vk_hash` 编入 `P2MR` 的 `0xc6` 脚本叶中，无需等待任何矿工或全节点升级即可立即获得该最新算法的保护。

## 2. 链上固定验证微内核规范 (`OP_STARK_VERIFY`)

为保证比特币核心共识代码的极简性、可形式化验证性与十年尺度稳定性，`OP_STARK_VERIFY` 拒绝复杂的通用图灵完备虚拟机，仅固化一个参数锁定的**确定性代数证明验证器（Fixed-Profile FRI Verifier）**：

### 2.1 锁定密码学参数集（Consensus Profile `BA-STARK-v1`）
- **基础有限域**: 31 位素数域 KoalaBear（$p = 2^{31} - 2^{24} + 1$，支持 2-adic 高效基-2 NTT）或 Mersenne-31（$p = 2^{31} - 1$，Circle FFT），扩域阶数 $d = 4$（提供 $> 124$-bit 代数扩域挑战空间）。
- **对称哈希与随机预言机**: 严格采用比特币原生 `SHA-256`（带标签域分离 Fiat-Shamir Transcript）或经过硬件加速审计的 `Blake3-256`，**不引入未经十年以上实战检验的代数哈希（如 Poseidon/Rescue）作为链上默克尔根承诺**，确保链上微内核的安全性 100% 归约至传统对称哈希函数。
- **安全强度目标**: 经典安全性 $\ge 128$ bits，后量子（Grover 模型下）安全性 $\ge 100$ bits（含 Grinding 工作量因子 $16$ bits + FRI 查询轮数 $Q$ 满足总伪造概率 $\le 2^{-128}$）。
- **证明体积硬上限**: 单个 `OP_STARK_VERIFY` 证明字节长度严格限制为 `MAX_STARK_PROOF_BYTES = 65,536`（64 KB），超出直接判定脚本无效，杜绝内存分配溢出攻击。

### 2.2 操作码栈执行语义
当执行 `0xc6` 脚本叶 `<air_vk_hash> <account_pk_hash> OP_STARK_VERIFY` 时：
- **见证栈输入**: `[ <proof_bytes>, <public_inputs_header> ]`
- **执行校验步骤**:
  1. 从当前交易上下文确定性计算标准签名摘要 `sighash`（与 BIP-341 `SigHash` 兼容，承诺全部输入输出及当前叶哈希）。
  2. 组装公开声明元组：`statement = (air_vk_hash, account_pk_hash, sighash)`。
  3. 若 `public_inputs_header` 声明本证明为**交易级跨输入聚合证明（CISA-PQ Mode）**，则提取本交易所有路由至 `0xc6` 的输入列表 `[(air_vk_hash_0, pk_hash_0), ..., (air_vk_hash_{n-1}, pk_hash_{n-1})]` 作为联合公开输入，只需在输入 `0` 提交一次 `<proof_bytes>`，其余被聚合输入仅提交 1 字节空见证引用符 `0x00` 指向输入 `0`。
  4. 调用纯整数无浮点运算的 `ba_stark_verify(vk_descriptor, statement, proof_bytes)`：
     - 若返回 `true`，弹出栈元素并压入真值 `0x01`。
     - 若返回 `false`，立即中止脚本执行并返回 `SCRIPT_ERR_STARK_VERIFY_FAILED`（遵循 `CHECKSIG` 快速失败规则以阻断无效证明探测）。

## 3. “算法即电路（Algorithm-as-AIR）”插件接入规范

任何第三方密码学团队要为 BitAgile 新增一种最前沿的签名算法 `NewSig`（例如未来的改进型同源签名或抗 AI 格签名），仅需完成以下三步纯链下交付，**零共识协调成本**：

1. **编写验证电路**：使用 BitAgile SDK（基于 `Plonky3` AIR 接口）实现 `NewSig::verify_in_circuit(pk, msg_hash, sig)`，约束固定轨迹宽度上限 `W <= 64` 列、最大约束次数 `degree <= 3`，以适配链上通用固定形状验证器（Universal Shape Verifier）。
2. **编译确定性电路指纹**：运行电路编译器导出固定预处理承诺默克尔根 `preprocessed_commit`，计算 `air_vk_hash = TaggedHash("BitAgile/AIR-VK-v1", log_blowup || trace_width || preprocessed_commit)`。
3. **发布钱包插件包**：将 `(air_vk_hash, prover_wasm_or_native_bin)` 发布至开源注册表。用户在钱包中勾选启用该算法插件后，新生成的找零地址即自动在 `0xc6` 叶内写入该 `air_vk_hash`。

## 4. 跨输入后量子签名聚合（CISA-PQ）与区块吞吐收益模型

后量子迁移最尖锐的经济矛盾是：单笔无状态后量子签名（`1.5 KB ~ 7.8 KB`）会导致单区块可容纳交易数暴跌 70% 至 95%。`0xc6` 微内核天然打通**两级聚合压缩**：

### 4.1 交易内跨输入聚合（Transaction-Level Aggregation）
当一笔交易合并花费 $N$ 个属于同一用户或 CoinJoin 参与者的 UTXO（例如交易所归集或大额支付，$N \in [4, 64]$）时：
- **非聚合模式（原生 `0xc2` ML-DSA-44）**: 见证开销线性增长，$W_{\text{raw}}(N) \approx N \times (1,312 + 2,420 + 65) = 3,797 \cdot N$ 字节；当 $N = 32$ 时高达 **121.5 KB**。
- **`0xc6` STARK 聚合模式**: 链下递归/批量证明器将 32 次签名验证合并为单个约 `28 KB ~ 38 KB` 的固定大小 STARK 证明，分摊至每个输入的见证体积降至 **约 950 ~ 1,200 字节**（相比原生 ML-DSA 节省 **68% 以上** 区块权重，且 $N$ 越大边际成本越趋近于 0）。

### 4.2 区块级中继聚合预留接口（Block-Level Relay Aggregation）
`BA-STARK-v1` 的公开输入承诺树采用可结合默克尔森林（Composable Merkle Forest）结构，向前兼容未来矿工/中继节点在打包区块时将数百笔独立交易的 `0xc6` 证明二次递归折叠为**单个区块级根证明（约 45 KB）**：
- 在一个包含 2,000 个后量子输入的区块中，二次折叠后平均每个输入的链上永久存储开销仅为 $\frac{45,000}{2,000} \approx \mathbf{22.5\text{ Bytes}}$——**比今天不抗量子的 64 字节 Schnorr 签名还要小 64%！**

## 5. 实现安全红线（Verifier Determinism Rules）

1. **零浮点数指令**：`OP_STARK_VERIFY` 内核必须 100% 采用显式位宽无符号整数（`uint32_t` / `uint64_t`）算术实现，严禁任何 `float` / `double` 指令或依赖平台舍入模式的操作，杜绝 x86_64 与 ARM64 节点间因浮点精度差异产生共识分裂。
2. **严格有界内存分配**：验证器单次调用的工作内存峰值必须静态锁定在 `4 MB` 以内（可通过预分配栈/Arena 缓冲区复用），禁止根据未校验的 `proof_bytes` 头部声明长度直接调用不可信 `malloc/Vec::with_capacity`。
3. **非延展性约束（Non-Malleability）**：证明字节流必须采用规范化编码（域元素严格检查 `< p`，拒绝非规范同余表示；尾部多余零字节严格报错），防止第三方篡改见证字节改变 `wtxid`。
