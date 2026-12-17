# 技术债记录

> 本文档**只记录**已知的技术债与拆分计划，**不执行重构**。
> 用户明确要求：「应在功能稳定后按 IPC 领域逐步拆分，不要现在一次性大重构」。
> 因此下文只给出**实测数据**、**建议拆分顺序**与**前置条件**，供后续排期。

## 1. 背景

部分文件规模已进入「单文件难以安全维护」的区间：单个文件内混合了多个 IPC 领域的
命令、状态与测试，任何一次局部改动都需要在数千行里定位，review 成本与回归风险都
随之上升。本条目把这一现状量化并给出可执行的拆分路线。

## 2. 实测规模（`wc -l`，非估算）

测量命令：

```bash
find src src-tauri/src -type f \( -name '*.rs' -o -name '*.ts' -o -name '*.svelte' \) \
  -exec wc -l {} + | sort -rn | head -22
```

超标文件（≥1000 行）实测行数：

| 文件 | 行数 | 说明 |
| --- | ---: | --- |
| `src-tauri/src/api.rs` | **10243** | Tauri 命令面；其中 `#[cfg(test)]` 从 5214 行起（约 5030 行测试，约 5213 行生产代码），共 **77** 个 `#[tauri::command]` |
| `src-tauri/src/session/sftp.rs` | **3387** | SFTP 后端（ticket/暂存、传输管理器、demo VFS、生产后端） |
| `src/services/tauriClient.ts` | **3045** | 前端 IPC 客户端；**129** 个 `export` |
| `src-tauri/src/session/transport.rs` | **2454** | SSH 传输层 |
| `src/components/SettingsModal.svelte` | **2425** | 设置模态（四个标签页 + 服务商配置） |
| `src/components/SftpPanel.svelte` | **2290** | SFTP 面板 |
| `src-tauri/src/assistant/providers/mod.rs` | **2240** | AI 提供商分发 |
| `src-tauri/src/session/manager.rs` | **1796** | 会话管理器 |
| `src-tauri/src/security/tests.rs` | 1653 | 安全模块测试 |
| `src/components/ConnectionManager.svelte` | 1595 | 主机列表 |
| `src/components/AiAssistantPanel.svelte` | 1585 | AI 助手面板 |
| `src-tauri/src/assistant/proposal_envelope.rs` | 1469 | 操作提案封装 |
| `src-tauri/src/assistant/policy.rs` | 1373 | AI 策略 |
| `src-tauri/src/settings/store.rs` | 1239 | 设置存储 |
| `src-tauri/src/security/broker.rs` | 1192 | 安全代理 |
| `src/components/TerminalPanel.svelte` | 1153 | 终端面板 |
| `src-tauri/src/security/capability.rs` | 1092 | 能力模型 |
| `src-tauri/src/security/audit.rs` | 1045 | 审计 |
| `src-tauri/src/session/port_forward.rs` | 866 | 端口转发 |

重点：`api.rs`（10k 行）、`tauriClient.ts`（3k 行）、`SettingsModal.svelte` /
`SftpPanel.svelte`（均 >2k 行）。

## 3. `api.rs` 的 IPC 领域现状

`api.rs` 内已用分节注释划分了领域，但物理上仍在同一文件：

| 起始行 | 领域 |
| ---: | --- |
| ~1 | `AppState`、启动装配、共享辅助函数 |
| 1894 | Host Management Commands |
| 2662 | Host Groups |
| 2991 | Session & Terminal Commands |
| 3377 | SFTP Commands |
| 4128 | Port Forwarding Commands |
| 4155 | Remote Host Tools Commands (Process & Docker) |
| 4661 | Settings & Provider Configuration Commands |
| 4821 | AI Assistant Commands |
| 5137 | AI Conversation History (host-scoped) |
| 5214 | `#[cfg(test)]`（约 5030 行） |

`tauriClient.ts` 的分节与之一一对应（Security Broker、Host Management、Host Groups、
Sessions & Terminal、SFTP、Port Forwarding、AI 等），因此前后端可按**同一套 IPC 领域**
同步拆分，避免两边边界不一致。

## 4. 建议拆分顺序（按 IPC 领域，由易到难）

目标形态：后端 `src/api/mod.rs` 保留 `AppState` 与共享辅助，每个领域一个
`src/api/<domain>.rs`，在 `mod.rs` 重导出并在 `lib.rs` 的 `generate_handler!` 中登记；
前端 `src/services/ipc/<domain>.ts` 各自成文件，由 `tauriClient.ts` 做**桶式重导出**
（保持既有 import 路径不变，避免改动 129 处调用点）。

顺序与理由：

1. **AI Conversation History (host-scoped)** —— 最小、最自洽、调用方最少；用它先跑通
   「抽文件 + 重导出 + 登记 handler」的整套模式，改动面最小。
2. **Port Forwarding Commands** —— 体量小，且**刚刚补上真实流量的 Docker E2E 覆盖**
   （本地隧道、保留位诚实性、拆除释放、并发/冲突），是当前**验证最充分**的领域之一，
   拆分后行为可被 E2E 直接守住。
3. **Remote Host Tools Commands (Process & Docker)** —— 自洽、有单元测试，边界清晰。
4. **Host Groups** —— 小，且只委托给 hosts 存储层，耦合低。
5. **Settings & Provider Configuration Commands** —— 中等；服务商五态模型刚加固
   （含跨重启持久化的 store 测试），拆分可被现有测试守住。
6. **SFTP Commands** —— 中等偏大；Docker E2E 已覆盖 SFTP 往返/中断清理/权限/Unicode。
7. **AI Assistant Commands** —— 中等，但**安全敏感**（提案封装/策略/审计），应在前面
   领域拆分稳定、测试基线固定后再动。
8. **Session & Terminal Commands** —— 大、有状态，牵涉 PTY/事件流。
9. **Host Management Commands** —— 最大、调用方最多。
10. **`AppState` / 共享辅助** —— **最后**再抽（所有领域都依赖它；过早改动会放大冲突面）。

同一条顺序适用于前端：`tauriClient.ts` 按相同领域拆到 `src/services/ipc/*`；组件层
`SettingsModal.svelte`（四个标签页天然可拆）与 `SftpPanel.svelte` 在对应领域后端拆分
稳定后再拆，顺序与后端一致。

**为什么是这个顺序**：把「测试覆盖最好、耦合最少、体量最小」的领域排在前面 —— 既用
最小的 diff 建立拆分范式，又让每一步都有可执行的回归防线；把「核心状态、最多调用方、
安全敏感」的留到后面，此时范式与门禁都已就绪。

## 5. 拆分的前置条件

**已具备（本阶段补齐）：**

- **真实 E2E 覆盖**：Docker 套件覆盖 SSH 认证/主机密钥、PTY（回显/中断/尺寸/Unicode/
  断连）、SFTP（往返/中断清理/权限/Unicode）；本轮**新增端口转发真实流量 E2E**
  （`tests/e2e_docker.rs`，`tests/e2e/run.sh` 一键运行并出报告）。
- **前端测试**：`vitest run`（15 文件 / 148 用例）。
- **门禁**：`svelte-check` 0 errors、`cargo fmt --check`、`cargo clippy -- -D warnings`、
  `cargo test --locked`、`npm audit`、`cargo audit` 已接入 CI（见 `.github/workflows/ci.yml`）。
  其中 `cargo audit` 对 1 条已知公告显式登记豁免（见 `src-tauri/.cargo/audit.toml` 与 §7），
  新公告仍会使门禁失败。

**仍缺（拆分前应补）：**

- **命令面契约测试**：多数测试直接调用 `*_impl` 函数，未穿过真实 Tauri 命令层。拆分后
  若某命令漏登记到 `generate_handler!`，现有测试**不会**发现。需要一条守卫：断言
  `lib.rs` 登记的命令集合与「所有 `#[tauri::command]` 函数」一致（或与前端
  `tauriClient.ts` 调用的命令名集合一致），即前后端 IPC 命令名**防漂移**。
- **命令名稳定性**：命令名是 IPC 契约，拆分必须保持字符串不变；上面那条守卫同时覆盖
  这一点。
- **可选：覆盖率度量**：目前无覆盖率工具；若要引入，建议先只做「记录基线、不设阈值」，
  待拆分开始后再按模块设阈值，避免为达标而写无效测试。

## 6. 明确不做

- **现在不重构**：按用户指示，等功能稳定后按上述顺序逐步拆分。
- 本条目**不修改任何源码**，仅登记债务与路线。

## 7. 依赖审计债务（RustSec）

`cargo audit` 已作为**阻断式**门禁接入 CI。首次真实运行发现 **4 条漏洞公告**（另有 7 条
"allowed warnings"：unmaintained / unsound，不阻断）。其中 **3 条已真正修复**，**仅剩 1 条**
（上游无修复版本）显式登记豁免：

| 公告 | crate / 版本 | 严重度 | 现状与处置 |
| --- | --- | --- | --- |
| RUSTSEC-2026-0285 | `rustls` 0.23.44 | 中 5.3 | ✅ **已修复**：`cargo update -p rustls` → 0.23.45（仅锁 1 个包）。`rustls` 只由 `reqwest` 引入，与 `russh` 无关 |
| RUSTSEC-2026-0154 | `russh` 0.45.0 | **高 7.5** | ✅ **已修复**：升级 `russh` 0.45 → 0.60.3（见提交「升级 russh 0.45 → 0.60.3 …」） |
| RUSTSEC-2026-0153 | `russh-cryptovec` 0.7.3 | **高 7.5** | ✅ **已修复**：随 `russh` 0.60.3 一并升到 `russh-cryptovec` 0.60.3 |
| RUSTSEC-2023-0071 | `rsa` 0.9.10 | 中 5.9 | ⚠️ **仍豁免**：Marvin 时序侧信道；上游「No fixed upgrade is available」 |

豁免登记位置：`src-tauri/.cargo/audit.toml`（`cargo-audit` 从 `<cwd>/.cargo/audit.toml`
自动读取；CI 的 `working-directory` 为 `src-tauri`）。当前豁免 **1 条**。**这不是"消除"漏洞**
—— 任何**新增**公告仍会让 `cargo audit` 退出码非 0，从而挡住 CI。

后续处置：

1. `russh` 升到 0.60.3 后，SSH 核心路径上的两条 HIGH 已清除。**`rsa` 0.9.10 仍无法消除**：
   升级后 `cargo tree -i rsa@0.9.10` 显示它**仅**由本仓库自身的 `ssh-key 0.6` 引入
   （`russh` 0.60.3 已改用 `rsa` 0.10.0-rc 链），故升级 `russh` 清不掉它。只能继续豁免并
   跟踪上游，或评估是否可移除 `ssh-key` 0.6 这条依赖路径。
2. `russh` 0.60.3 引入了**一批预发布版加密 crate**（`rsa 0.10.0-rc.16`、
   `curve25519-dalek 5.0.0-pre.6`、`ed25519-dalek 3.0.0-pre.6`、`p256/p384/p521 0.14.0-rc.7`
   等）与分叉 crate `internal-russh-forked-ssh-key` —— semver 不稳定，属**长期供应链维护
   风险**，需持续跟踪上游何时转正。

## 8. 复核方式

每次拆分后，从项目根目录按 [Windows 原生测试步骤](../README.md#windows-native-test-setup)
先准备本轮专属构建目录、文件样本和目录联接，再执行格式检查、Clippy 和 Rust 测试。
默认的 Rust 测试会将 Docker 用例列为忽略。真实联调需另行准备隔离环境。
依赖审计和前端验证可在项目根目录执行。

```bash
(cd src-tauri && cargo audit)
npm run test && npm run check && npm audit
```

[Docker 联调脚本](../tests/e2e/README.md)需要专用的 Compose 环境，
主机指纹轮换会重建其数据卷。五项原子保存用例还需匹配当前任务的清单和远端标记。
