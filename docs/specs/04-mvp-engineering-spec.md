# Spec 04: 第一阶段 MVP 工程模块、接口契约与测试验收规范

- **状态**: Draft v0.1.0
- **依赖规范**: `Spec 00`, `Spec 01`, `Spec 02`, `Spec 03`
- **目标交付周期**: 12 周（4 个双周/三周工程冲刺）

## 1. MVP 工程边界（Scope & Non-Goals）

### 1.1 本阶段必须交付（In-Scope）
1. **Rust 核心密码学敏捷工作区（`crates/*`）**：完整实现 `BIP-AgileHD` 单种子正交密钥派生、Witness v2 `P2MR` 三叶默克尔树构造、防回滚计数器持久化状态锁，以及根据 `S0/S1/S2` 状态自动切流的 `FailoverSelector`。
2. **三类正交真实密码学后端集成**：
   - `0xc0`: `secp256k1` Schnorr（基于 `secp256k1` crate）
   - `0xc2`: 格密码 `ML-DSA-44` 与 `FN-DSA-512`（基于经过审计的纯 Rust 实现或 `oqs` 绑定）
   - `0xc4`: 纯 SHA-256 对称哈希多设备有状态/无状态回退签名原型（`SHRIMPS-Lite` / `SLH-DSA-SHA2-128s`）
3. **免分叉 STARK 虚拟化原型（`crates/stark-crypto-vm`）**：基于 `Plonky3` 实现固定 `BA-STARK-v1` 验证微内核，演示链下热接入一种验证核未硬编码的新哈希/格签名电路，并跑出 1 至 32 输入跨输入聚合基准。
4. **极简 Bitcoin Core Regtest 集成钩子与混沌演练套件**：通过 `< 600` 行 C++ 补丁与 C-FFI 静态库挂载 Witness v2 验证与 `S0/S1/S2` 熔断规则，在本地 Regtest 网络跑通连续三次密码学破译故障自动切流闭环。

### 1.2 本阶段暂不包含（Out-of-Scope，留待 Phase 2）
- 区块级矿工跨交易二次递归折叠的 P2P 内存池中继协议扩展。
- 面向 Ledger / Jade 等嵌入式 MCU 硬件钱包的固件移植。
- 闪电网络（BOLT）通道内后量子无交互门限签名替换。

## 2. 代码仓库模块拓扑

```text
BitAgile/
├── Cargo.toml                        # Rust Workspace 根配置 (Edition 2021/2024, resolver = "2")
├── docs/specs/                       # 00 ~ 04 核心技术规范
├── crates/
│   ├── agile-primitives/             # 原语抽象层：Trait 定义、错误类型、椭圆曲线/格/哈希后端实现
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── suite.rs              # AgileCryptoSuite Trait 与 HardnessAssumption 枚举
│   │       ├── schnorr_secp.rs       # 0xc0 实现
│   │       ├── lattice_pqc.rs        # 0xc2 FN-DSA-512 / ML-DSA-44 实现
│   │       └── hash_shrimps.rs       # 0xc4 纯哈希有状态 + SLH-DSA 无状态回退实现
│   ├── agile-p2mr-wallet/            # 钱包与路由层：BIP-AgileHD、P2MR 树构造、状态锁与切流路由
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── hd_derivation.rs      # 全硬化路径 + SHAKE256 域分离确定性建钥
│   │       ├── p2mr_tree.rs          # TapLeaf/BitAgile 默克尔树与紧凑 Control Block 编解码
│   │       ├── counter_store.rs      # 先写日志 (WAL) 防回滚单调计数器存储
│   │       └── failover_router.rs    # S0/S1/S2 感知选路器与 S1 自愈找零构造器
│   ├── stark-crypto-vm/              # 虚拟化层：Plonky3 固定验证微内核与可插拔 AIR 签名电路
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── verifier_kernel.rs    # 严格无浮点、4MB 内存封顶的 BA-STARK-v1 验证核
│   │       ├── air_plugin.rs         # Algorithm-as-AIR 电路注册与 vk_hash 计算接口
│   │       └── cisa_aggregator.rs    # 1..32 跨输入批量证明生成器
│   └── bitagile-ffi/                 # C-FFI 边界层：编译为 libbitagile_verify.a 供 C++ 节点调用
│       └── src/lib.rs                # extern "C" catch_unwind 零 Panic 安全验证接口
├── bitcoin-core-hook/
│   ├── bitagile_verify_patch.diff    # 针对 Bitcoin Core interpreter.cpp 的极简补丁
│   └── include/bitagile_ffi.h        # C++ 头文件声明
└── tests/
    ├── vectors/                      # 跨语言确定性 JSON 测试向量（建钥、默克尔根、熔断判定）
    └── sim_algo_compromise.py        # 全链路“三次算法破译危机”自动化混沌回归与基准输出脚本
```

## 3. 核心接口契约与安全编码红线

### 3.1 Rust 核心抽象契约
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardnessAssumption {
    EllipticCurveDlp,
    StructuredLattice,
    SymmetricHashOnly,
    StarkVirtualized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SuiteLifecycleState {
    ActiveS0,
    IsolatedS1,
    DisabledS2,
}

#[derive(Debug, thiserror::Error)]
pub enum AgileError {
    #[error("cryptographic suite {0:#04x} is disabled (S2 circuit breaker tripped)")]
    SuiteDisabled(u8),
    #[error("S1 isolated spend requires all outputs to target upgraded P2MR scripts")]
    InvalidS1DrainOutput,
    #[error("stateful hash counter rollback or corrupted generation lock detected")]
    CounterRollbackDetected,
    #[error("orthogonality violation: P2MR tree requires >= 2 distinct hardness assumptions")]
    InsufficientOrthogonality,
    #[error("witness or STARK proof verification failed")]
    VerificationFailed,
}
```

### 3.2 C-FFI 共识安全边界契约（`bitagile-ffi`）
任何暴露给 C++ 共识验证器的接口必须严格遵守以下五条硬性红线：
1. **`catch_unwind` 全覆盖**：所有 `#[no_mangle] pub extern "C"` 函数体最外层必须由 `std::panic::catch_unwind` 包裹，发生任何异常一律捕获并返回错误码 `-1`，**严禁跨越 FFI 边界展开栈帧（UB）**。
2. **零不可信预分配**：对传入的原始指针 `(ptr, len)` 先校验非空与协议硬上限（如 `len <= 65536`），再构造只读切片 `&[u8]`。
3. **常量时间敏感比较**：公钥承诺比对、默克尔根比对统一使用 `subtle::ConstantTimeEq`。
4. **平台无关纯整数验证**：在 CI 中同时在 `x86_64` 与 `aarch64` 架构编译运行测试向量，验证结果与消耗的 `VCU` 计数必须 100% 一致。
5. **正交性强制构造检查**：`P2mrTreeBuilder::build()` 在组装脚本叶时自动检查所有叶的 `HardnessAssumption` 集合基数；若去重后少于 2 种正交假设（除非显式调用仅限单测的 `build_unchecked`），直接返回 `Err(AgileError::InsufficientOrthogonality)`。

## 4. 四阶段冲刺计划与量化验收门禁（Acceptance Gates）

| 冲刺阶段 | 核心交付模块 | 自动化验收门禁（Pass/Fail Criteria） |
| :--- | :--- | :--- |
| **Sprint 1 (W1–W3)**<br>原语封装与多叶钱包内核 | `agile-primitives`<br>`agile-p2mr-wallet` | 1. 同一 BIP-39 测试助记词连续运行 1,000 次产出的 `bc1z...` 地址与三套正交公私钥逐字节一致；<br>2. 模拟计数器文件回滚攻击时，钱包 100% 触发 `CounterRollbackDetected` 并自动无缝降级至无状态哈希花费分支；<br>3. 单叶构造违反双正交假设时编译/构造门禁准确拦截。 |
| **Sprint 2 (W4–W7)**<br>`STARK Crypto-VM` 免分叉验证核 | `stark-crypto-vm` | 1. 在**不修改 `verifier_kernel.rs` 一行代码**的前提下，新增第二个自定义签名 AIR 插件，生成的证明通过同一验证核校验（篡改任意 1 bit 100% 拒绝）；<br>2. 单证明峰值内存实测 `<= 4 MB`，单次验证耗时在 Apple Silicon / x86 单核上 `<= 5 ms`；<br>3. 16 输入聚合相比单笔未聚合证明总见证字节下降 `>= 60%`。 |
| **Sprint 3 (W8–W10)**<br>C-FFI 与 Regtest 熔断集成 | `bitagile-ffi`<br>`bitcoin-core-hook` | 1. `cargo test`、AddressSanitizer 与 UndefinedBehaviorSanitizer 扫描 FFI 边界零告警、零内存泄漏；<br>2. Regtest 节点准确执行 `S1` 单向迁出拦截（尝试从 `S1` 输入找零回旧 `P2WPKH` 被共识层以 `InvalidS1DrainOutput` 拒绝，转入新 `P2MR` 顺利出块）。 |
| **Sprint 4 (W11–W12)**<br>黑天鹅混沌演练与基准白皮书 | `tests/sim_algo_compromise.py` | 1. 自动化脚本连续注入三次算法破译事件（`0xc0` 降级 `S1` → `0xc0` 熔断 `S2` → `0xc2` 格密码紧急熔断 `S2` 并切换至 `0xc4` 哈希叶与 `0xc6` 新电路叶），测试账户在收款地址零变更下 100% 资金安全转移；<br>2. 自动导出包含见证体积、区块 TPS 折算、`VCU` 耗时曲线的 Markdown/CSV 完整基准报告。 |
