# BitAgile: Forkless Cryptographic Agility & Non-Confiscatory PQC Failover for Bitcoin

BitAgile 为比特币（Bitcoin）提供一套**协议保持不变、用户零感知迁移、且无需重复共识分叉即可持续用最新密码学算法动态补强**的密码学敏捷（Cryptographic Agility）中间件与协议规范。

## 核心设计目标

1. **无感抗量子（PQC）渐进迁移**：基于扩展 Witness v2 `Pay-to-Merkle-Root (P2MR)` 地址容器与单一助记词正交密钥派生（`BIP-AgileHD`），在同一收款地址下静默预埋多种正交数学假设分支（椭圆曲线 + 结构化格密码 + 纯哈希签名 + 零知识证明虚拟化叶）。日常保持低手续费，威胁触发时钱包自动切换花费路径，用户无需提前搬迁 UTXO 或更换地址。
2. **协议不变的免分叉算法热插拔**：通过固定不变的链上轻量哈希证明验证微内核（`OP_STARK_VERIFY`），将新兴密码学签名算法下沉为链下可插拔算术电路（AIR 插件），无需再经历耗时数年的共识软分叉即可热挂载未来新算法，并顺带实现跨输入后量子签名聚合（CISA-PQ）。
3. **非没收式三态平滑熔断（`S0 -> S1 -> S2`）**：解决同质化货币网络的“木桶短板效应”。当任意底层算法暴露理论弱点或破译风险时，通过“单向迁出隔离（`S1`）”与“裸签名熔断 + 正交叶/零知识种子原像救援（`S2`）”切除全网安全隐患，同时坚守绝不冻结或没收合法持币者资产的产权底线。

## 方案技术规范索引 (`docs/specs/`)

| 规范编号与文档 | 核心覆盖范围 |
| :--- | :--- |
| [`00-architecture-overview.md`](./docs/specs/00-architecture-overview.md) | 总体威胁模型、五大架构不变量、分层架构图，以及与 BIP-360 / SHRINCS / BIP-361 的生态互补边界 |
| [`01-bip-agile-p2mr-and-hd-wallet.md`](./docs/specs/01-bip-agile-p2mr-and-hd-wallet.md) | Witness v2 `P2MR` 输出结构、`leaf_version` 算法套件注册表、`BIP-AgileHD` 单种子正交派生与防状态回滚钱包路由规范 |
| [`02-lifecycle-circuit-breaker.md`](./docs/specs/02-lifecycle-circuit-breaker.md) | `S0 / S1 / S2` 三态算法生命周期熔断状态机、双维动态 `sigops` 防 DoS 权重计费模型，以及遗留地址 `Seed-Lifting` 零知识救援协议 |
| [`03-stark-crypto-vm.md`](./docs/specs/03-stark-crypto-vm.md) | `OP_STARK_VERIFY` 链上固定验证微内核、“算法即电路（Algorithm-as-AIR）”免分叉接入协议与跨输入签名聚合字节预算模型 |
| [`04-mvp-engineering-spec.md`](./docs/specs/04-mvp-engineering-spec.md) | 第一阶段 MVP 代码模块划分（Rust 核心 Workspace + 极简 Bitcoin Core C++ 验证钩子）、核心 Trait/FFI 契约、混沌测试与量化验收指标 |

## 仓库目录规划

```text
BitAgile/
├── docs/
│   └── specs/                 # 协议与工程架构规范文档（当前阶段交付物）
├── crates/                    # Phase 1 MVP Rust 核心工作区（待初始化）
│   ├── agile-primitives/      # 统一密码学套件抽象（secp256k1 / FN-DSA / ML-DSA / SHRIMPS）
│   ├── agile-p2mr-wallet/     # BIP-AgileHD 正交密钥树、P2MR 构造与无感故障转移选择器
│   └── stark-crypto-vm/       # 基于 Plonky3 的免分叉签名电路适配器与聚合证明器
├── bitcoin-core-hook/         # 极简 C++ Witness v2 验证与熔断状态机补丁（待初始化）
└── tests/                     # 确定性测试向量与算法破译混沌演练脚本（待初始化）
```
