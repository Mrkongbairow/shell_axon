# SOCKS5 动态端口转发协议核心实现与演进进度 — 2026-11-18

当前阶段：私有 SOCKS5 协议核心与流协商适配器已由 Codex 独立验证，当前 34 项定向测试全部通过；新增到期边界回归也已在修复前实现上实际检出问题。动态转发尚未接入 SSH 通道、监听器、持久化与界面，仍未对外开放。各历史阶段与失败记录保留，最新验证见第 12 节。

---

## 1. 源码修改范围与私有协议核心边界 (Source Scope & Private Boundary)

- **修改文件**：仅限 `D:\irain\shell_axon\src-tauri\src\session\mod.rs`（在按字母排序的位置仅添加一行 `pub(crate) mod socks5;` 声明，其余字节完全保留）。
- **新增文件**：
  1. `D:\irain\shell_axon\src-tauri\src\session\socks5.rs`（纯私有 SOCKS5 数据协议解析与响应编码模块）。
  2. `D:\irain\shell_axon\docs\SOCKS5_DYNAMIC_FORWARD_PROGRESS.md`（本进度与架构说明文档）。
- **设计约束与纯度保证**：
  - **纯标准库实现**（`std`-only）：零外部依赖，不引入 `tokio`、`russh`、`serde` 等 crate，无 `crate::` 跨模块相对导入，亦无 `super::` 依赖；
  - **支持独立编译与测试**：文件可直接通过 `rustc --crate-type lib socks5.rs` 与 `rustc --test socks5.rs` 脱离 Cargo 全局上下文独立编译与测试；
  - **无副作用与零系统资源依赖**：不涉及任何网络 Socket、IO 流、DNS 解析、异步任务、线程、时钟或文件系统调用；
  - **零借用膨胀与管道安全**：所有解析函数仅借用输入字节切片 `&[u8]`，不进行整帧拷贝或无界缓冲分配；超出当前帧的尾部字节被明确视为合法的后续管道载荷（pipelined payload）保留，不被截断、扫描或丢弃；
  - **明确的有界总帧长类型**：对于不完整输入，返回强类型 `ParseOutcome::NeedMore { required_total }`，给出确定且有界的目标总帧长度，绝不返回歧义的相对字节数。

---

## 2. 协议子集规范与主机名字符策略 (Protocol Subset & RFC 1928 Policy)

参考标准：RFC 1928 ([SOCKS Protocol Version 5](https://www.rfc-editor.org/info/rfc1928))。

本切片实现明确限定为**受限的 CONNECT 命令 / 无认证子集**，并不声称对 RFC 1928 的完整实现（如 BIND、UDP ASSOCIATE 或 GSSAPI/用户名密码认证）：

1. **握手协商（Greeting）**：
   - 协议版本固定为 `VER = 0x05`，携带 `1..=255` 个认证方法（握手帧最大 257 字节）；
   - 仅当客户端提供了 `0x00`（No Authentication Required）时协商成功（选择 `0x00`）；若未提供则选择 `0xFF`（No Acceptable Methods）；
   - 客户端提供 0 个认证方法被视为终端协议错误（`ProtocolError::EmptyMethods`）。
2. **请求解析（CONNECT Request）**：
   - 头部要求 `VER = 5`、`CMD = 1`（CONNECT）、`RSV = 0`；
   - 命令代码 `0x02`（BIND）与 `0x03`（UDP ASSOCIATE）以及其他未知命令直接拒绝，映射为终端错误 `ProtocolError::UnsupportedCommand`（对应响应码 `0x07`）；
   - 保留字节 `RSV != 0` 立即拒绝，映射为 `ProtocolError::InvalidReserved`；
   - 地址类型支持 IPv4（4 字节）、域名（1 字节长度 + 域名字节）、IPv6（16 字节），其余未知类型映射为 `ProtocolError::UnsupportedAddressType`（对应响应码 `0x08`）；
   - 请求帧最大长度严格限制为 262 字节（4 字节头部 + 1 字节长度 + 255 字节域名 + 2 字节端口）；
   - 目标端口 `0` 明确拒绝（`ProtocolError::ZeroPort`），合法范围为 `1..=65535`。
3. **显式有界项目主机名策略（Explicit Hostname Policy）**：
   - 域名长度限制为 `1..=255` 字节，长度为 0 直接拒绝（`ProtocolError::EmptyHostname`）；
   - 仅允许 ASCII 字母（`a-z`, `A-Z`）、ASCII 数字（`0-9`）、英文点号（`.`）、连字符（`-`）与下划线（`_`）；
   - 严格拒绝空格、控制字符（`\0..\x1F`, `\x7F`）、嵌入式 NUL（`\0` 绝不视作终止符）、非 ASCII 字节（`>= 0x80`）及其他标点符号；
   - 已经编码的 IDNA A-label（如 `xn--...`）由 ASCII 字符构成，天然合规通过；原始 Unicode 域名支持超出当前协议切片范围；
   - 不增加 DNS 标签长度/标准化/解析逻辑，亦不拒绝私有网络 IP（如 `127.0.0.1`、`10.0.0.1`、`192.168.1.1` 等均正常放行）。
4. **响应编码与无特权语义（Response Encoding & No Side Effects）**：
   - 提供类型化方法选择编码（`05 00` 或 `05 FF`）；
   - 提供针对信任响应状态码（`Success 0`、`GeneralFailure 1`、`ConnectionRefused 5`、`CommandNotSupported 7`、`AddressTypeNotSupported 8`）与标准 `SocketAddr`（IPv4 / IPv6）的有界编码；
   - 编码过程纯数据处理，不授予任何连接权限：**生产运行时适配器必须且仅能在通过 SSH `direct-tcpip` 成功开启远端通道之后，方可向客户端发送成功响应（`0x00`），绝不可在解析请求后立即发送成功**。

---

## 3. 测试覆盖与 Worker 离线状态 (Test Coverage & Offline Status)

在 `src-tauri/src/session/socks5.rs` 内部的 `#[cfg(test)] mod tests` 中编写了 19 项纯确定性、无异步、无系统调用的单元测试：

1. `test_greeting_offered_no_auth_positions`：验证单方法、首位、末位、中间位置包含 `0x00` 时均正确识别；
2. `test_greeting_unsupported_methods`：验证不含 `0x00` 的多组合握手均正确选择 `0xFF`；
3. `test_greeting_zero_methods_and_bad_version`：验证方法数为 0 及非法协议版本（4, 6, 0, 255）立即触发终端协议错误；
4. `test_greeting_255_methods_boundary`：验证 255 个方法边界下 256 字节返回 `NeedMore(257)` 与 257 字节完整解析；
5. `test_connect_ipv4_exact_host_and_port`：验证 IPv4 目标提取、标准字符串转换与端口对齐；
6. `test_connect_ipv6_exact_host_and_port`：验证 IPv6 目标提取、规范化且**无中括号**的主机名字符串输出；
7. `test_connect_domain_exact_host_and_port`：验证未解析域名的精确提取与端口解析；
8. `test_connect_domain_mixed_case_unresolved_preserved`：验证混合大小写域名保留原始字符且未发生 DNS 解析；
9. `test_connect_port_boundaries_and_zero_rejection`：验证端口 1 与 65535 正常放行，端口 0 在 IPv4/IPv6/域名下均被终端拒绝；
10. `test_connect_header_invalid_known_fields`：验证非法 VER、BIND/UDP/未知 CMD、非零 RSV、未知 ATYP 的即时终端拦截；
11. `test_domain_length_boundaries_0_and_255`：验证域名长度为 0 的终端拦截与 255 字节满载边界（261 字节返回 `NeedMore(262)`，262 字节成功）；
12. `test_domain_invalid_byte_classes`：验证嵌入式 NUL、空格、制表符、换行、非 ASCII 字节、非法标点符号的严格拦截，及合规字符与 IDNA A-label 的正常放行；
13. `test_strict_prefixes_yield_bounded_need_more_no_panic`：验证合法 Greeting、IPv4、IPv6、域名帧的每个严格前缀均返回有界的 `NeedMore` 且绝不发生 panic；
14. `test_pipelined_payload_leaves_suffix_exact`：验证握手+请求连续帧及请求+1024 字节载荷的精确消耗，后缀字节完全保留且不被误当作帧长；
15. `test_method_selection_reply_literal_bytes`：独立比对方法选择字节字面量；
16. `test_connect_response_ipv4_literal_bytes`：独立比对 IPv4 全部 5 种状态码的字面量字节；
17. `test_connect_response_ipv6_literal_bytes`：独立比对 IPv6 状态码字面量字节；
18. `test_protocol_error_to_reply_code`：验证协议错误类型到 SOCKS5 响应状态码的确定性映射；
19. `test_private_network_ips_not_rejected`：验证私网与本地 IP 地址未被意外拦截或修改。

**检查状态**：Worker 环境未运行编译命令、未执行测试套件（`checks: NOT_RUN`）。交付后由 Codex 独立执行 `rustfmt --check` 与离线 `rustc` 编译/测试验证。

---

## 4. 生产环境状态与冻结边界 (Production Status & Frozen Scope)

- **生产环境本地端口转发（Local）**：现有 Local 转发行为与测试基线保持完全一致，不发生任何漂移；
- **远端转发（Remote）与动态转发（Dynamic）**：在现有运行态中保持拦截和拒绝状态（`PortForwardType::Remote` 与 `PortForwardType::Dynamic` 不对外开放）；
- **前端界面与 IPC 接口**：保持完全冻结，未开启 SOCKS5/动态转发选项或表单项；
- **历史二进制与试运行交付**：保留试运行版本 `output/trial-port-forward-edit-20261118-01/shellaxon.exe`（SHA256: `E0106C4D2F6CB890A016B7846441E9F7101A6ED8475AA66843611E5A0E2A9746`），该版本不包含任何 SOCKS 功能；
- **依赖与包配置**：未引入任何新的前端或后端依赖，`Cargo.toml`、`Cargo.lock`、`package.json` 完全未受影响。

---

## 5. 后续规划与运行时适配器要点 (Future Follow-ups & Runtime Architecture)

以下为后续运行时（Runtime Adapter）阶段的计划工作，**未在当前协议切片中实现或交付**：

1. **握手与通道获取绝对超时（Bounded 10s Handshake & SSH Acquisition）**：
   - SOCKS5 握手协商与向 SSH 会话申请 `channel_open_direct_tcpip` 全过程需绑定严格的绝对 10 秒超时；
2. **异步取消与滞后确认清理（Late Confirmation & Channel Cleanup）**：
   - 纠正先前的错误假设：在 `russh` 中仅丢弃（drop）正在等待 `channel_open_direct_tcpip` 的 Future **并不能保证**立即清理底层可能滞后确认的 SSH 通道；后续运行时必须设计专门的通道生命周期跟踪与滞后确认主动关闭机制；
3. **活动主机/会话/代次凭证鉴权（Live Authority）**：
   - 动态转发监听器与通道申请必须绑定宿主会话和配置代次（`generation`），会话重连或切换时自动级联销毁；
4. **监听限制与连接保护（Loopback / Concurrency / Idle / Counters）**：
   - 监听默认绑定仅限 IPv4 环回地址（`127.0.0.1`）（IPv6 目标地址解析属单独支持的协议子集能力，本阶段不承诺添加 `::1` 监听绑定）；
   - 纳入现有最大规则数（`MAX_PORT_FORWARDS = 64`）、单规则最大并发连接（`MAX_ACTIVE_CONNECTIONS = 32`）、空闲超时（`IDLE_TIMEOUT_SECS = 300`）及字节流量计数器；
5. **宿主独占（Host-only Dynamic / No Reservation）**：
   - 动态转发仅在连接至有效 SSH 主机时允许启动，不提供离线预留模式；
6. **存储模型与前端类型化集成**：
   - 持久化配置中保存空的 `remote_target`（因目标由 SOCKS5 客户端动态指定），后续按规范扩展 UI 与 IPC 协议；
7. **内存 SSH 与隔离 GUI 验证**：
   - 运行时集成后，通过内存模拟 SSH 服务与端到端用例进行闭环验证。

---

## 6. Codex 独立验证记录与测试收敛加固 (Codex Standalone Validation & Test Closeout)

### 6.1 Codex 独立离线验证事实记录 (`port-forward-socks5-protocol-validation-20261118-06`)
- **纯 std 独立编译**：`rustc --crate-type lib` 与 `rustc --test` 均退出码 0（exit 0）；
- **单元测试执行**：全部 19 项测试通过（19 passed, 0 failed, 0 ignored）；
- **代码格式检查**：`rustfmt --check` 退出码 1（exit 1，原始 diff 记录于 `.agy-worker-state/port-forward-socks5-protocol-validation-20261118-06.codex-20261118T033351151161Z.format.log`）；
- **目标与夹具清理**：独立验证目录与测试夹具已安全清理（清理 3,931,152 字节 / 8 个条目），原始测试凭证完整保留；
- **范围与哈希**：源码作用域哈希无非预期变动。

### 6.2 本轮修复与测试收敛 (`port-forward-socks5-protocol-test-closeout-20261118-07`)
1. **格式差异收敛**：通过原生编辑工具逐项对齐 `rustfmt` 格式 diff（涉及 `ParseOutcome` 定义、`encode_method_selection` 单行调用、IPv4/IPv6 测试字面量布局、域名测试用例注释对齐及响应编码单行对齐），完全保留解析/编码语义与 `pub(crate)` API；
2. **正向断言收敛加固**：针对先前 5 处未受保护的 `if let ParseOutcome::Complete` 正向断言（255 方法无 0x00 握手、端口 1、端口 65535、合规 ASCII 域名、IDNA A-label），补充显式 `else { panic!("expected complete outcome"); }`，杜绝 `NeedMore` 静默放行；
3. **新增不完整帧非法字节即时拦截回归测试**：新增单项纯 std 测试 `test_domain_partial_frame_rejects_invalid_byte_immediately`（测试总数由 19 项增至 20 项，原有 19 项无跳过）。针对 NUL、控制字符、非 ASCII 及非法标点等异常字节，验证在声明帧未完整到达且无端口字节时即刻返回终端 `ProtocolError::InvalidHostnameByte`；
4. **运行态与边界说明**：
   - Worker 检查状态保持 `NOT_RUN`，未执行任何本地编译器、格式化器或测试进程；
   - 动态转发运行时维持关闭（`runtime_enabled: false`），UI、持久化与传输模块未作改动；
   - 试运行版本哈希保持一致（`E0106C4D2F6CB890A016B7846441E9F7101A6ED8475AA66843611E5A0E2A9746`）；
   - 本切片未测试全量应用、Cargo 构建及前端集成；在 Codex 重复验证前不声明整体门禁通过。

## 7. Codex 独立验收（2026-11-18）

- AGY 07 已写入格式与断言修复，但最终规范化状态为 ERROR（Gemini 服务端 503 UNAVAILABLE，外层退出码 4）。该运行不按成功交付接受，原始错误结果完整保留。
- Codex 审阅实际差异后独立复测：新模块 rustfmt 检查、标准库库编译、测试编译及 **20 项测试全部通过**（0 失败、0 忽略），所有命令自然结束，实际退出码均为 0。独立库编译仍有未使用私有 API 的警告，不宣称 Rust 零警告。
- 验证记录：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-protocol-validation-20261118-08.codex-20261118T041403851215Z.result.json`。其中 worker_accepted 为 false，明确区分失败的 AGY 运行与独立通过的源码验收。
- 203 条已登记文件在验证过程中哈希一致；验收后仅追加本节，验证时的文档保存于 `D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-protocol-validation-20261118-08.doc-before-closeout.md`。解析/编码实现、测试及模块登记保持验证时的哈希，所有其他应用源码、依赖与旧程序不变。
- 本轮已安全清理 8 个自有条目、3,933,220 逻辑字节；以下两个固定目录均已不存在，未删除用户数据：

- `D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-protocol-validation-20261118-08.cargo-target`
- `D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-protocol-validation-20261118-08.fixtures`

- 原始日志、完整清理清单及历史证据保留。验证仅覆盖私有标准库协议核心；没有运行完整 Cargo/应用/前端验证，没有打开监听器或连接 SSH。
- 阶段结论：**私有协议核心已独立验收，真实 SOCKS 转发、SSH 通道绑定、持久化及界面入口仍待后续实现。现有试用程序不包含 SOCKS 功能。**

---

## 8. 私有 SOCKS5 流握手协商适配器实现 (Private Stream Negotiation Adapter — Job: port-forward-socks5-negotiation-adapter-20261118-10)

### 8.1 实现范围与核心 API (Implementation Scope & API)
- **新增模块**：`src-tauri/src/session/socks5_io.rs`，并在 `src-tauri/src/session/mod.rs` 中声明 `pub(crate) mod socks5_io;`；已验收的标准库纯协议核心 `src-tauri/src/session/socks5.rs` 及其 20 项测试完全保持冻结。
- **公共 API**：
  ```rust
  pub(crate) async fn negotiate_socks5_stream<S, C>(
      stream: &mut S,
      deadline: tokio::time::Instant,
      cancel: C,
  ) -> Result<super::socks5::ConnectRequest, NegotiationError>
  where
      S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
      C: std::future::Future<Output = ()>;
  ```
- **错误类型**：强类型 `NegotiationError`，包含 `Timeout`、`Cancelled`、`Io(std::io::Error)`（保持原始 `ErrorKind`，流提前关闭保持 `UnexpectedEof`）、`Protocol(super::socks5::ProtocolError)`、`NoAcceptableMethods`。
- **纯 Tokio 异步无任务衍生**：适配器及测试自身不衍生任何 Tokio 任务（`tokio::spawn`）或系统线程，零后台资源泄漏。

### 8.2 借用流所有权与有界读取管道契约 (Borrowed Stream & Bounded Read Pipeline Contract)
- **借用流所有权（Borrowed Stream Ownership）**：入参为 `&mut S`，所有权归调用方所有；返回错误或取消时仅丢弃内部 pending IO Future，不假定或宣称关闭/回收未拥有的底层 socket。任何握手错误均为终态，调用方必须自行丢弃/关闭已部分消费的 stream。
- **有界缺失区间读取与即时重解析管道契约（Bounded Missing-Range Read & Immediate Reparse Contract）**：基于有界的固定栈缓冲区（Greeting <= 257 字节，Request <= 262 字节）及核心解析函数的 `ParseOutcome::NeedMore { required_total }` 总长指示，通过 `stream.read(&mut buf[current_len..required_total])` 有界读取缺失区间。每次读取字节数累加至 `current_len` 并即刻循环触发协议重解析；若读取到 0 字节则返回 `Io(UnexpectedEof)`。该机制确保已知非法字段（如不支持的 CMD 或非法主机名字节）在到达时即可立即触发终端错误返回，而无需无谓等待完整目标长度或直至截止时间超时。绝不预读超出 `required_total` 的字节，未消费的后续字节完全保留在原流中供后续应用读取。
- **响应严格限制**：协商阶段仅在方法协商后写入并刷送方法选择回复（`[05, 00]` 或 `[05, FF]`）；不支持的方法在刷送 `[05, FF]` 后返回 `NoAcceptableMethods`；非法版本/方法数返回 `Protocol` 错误且不发送虚假响应。**本切片绝不发送任何 CONNECT 成功/失败响应**，CONNECT 响应留待后续运行时根据 SSH 通道打开结果决定。

### 8.3 单一绝对超时与取消语义 (Single Absolute Deadline & Precedence)
- **单一调用方绝对超时（One Caller-Owned Absolute Budget）**：单一 `tokio::time::Instant` 覆盖整个 Greeting 读取、方法写入刷送及 CONNECT 请求读取全过程。生产调用方单次创建（如 `now + 10s`）并与后续 SSH 通道获取共享该绝对时间点；适配器绝不按阶段重置超时。
- **优先级与零 IO 保证（Cancellation Precedence & Zero IO）**：采用外层 `tokio::select! { biased; ... }`，已就绪的取消或已超期的 deadline 优先于流 IO 轮询返回，执行零次流读取/写入/刷送。

### 8.4 测试覆盖与 Worker 离线状态 (Inline Regressions & Worker Status)
- **测试用例（12 项聚焦回归，内置于 `socks5_io::tests`）**：
  1. `test_valid_targets_ipv4_ipv6_domain`：验证 IPv4、IPv6、域名目标解析、标准主机名格式与端口，且服务端除 `[05, 00]` 外不写入任何 CONNECT 响应；
  2. `test_fragmented_flow_and_pipelined_payload_preserved`：验证单字节碎片流与请求后立即管道载荷，断言有效读取字节数精准等于握手总长，并在原服务端流中无损读取后续应用载荷；
  3. `test_no_acceptable_methods`：验证不被接受的方法刷送 `[05, FF]` 并返回类型化 `NoAcceptableMethods`；
  4. `test_bad_greeting_invalid_version_or_count`：验证非法版本/零方法数即时返回协议错误且服务端不发送任何字节；
  5. `test_bad_request_fields_after_method_ack`：验证非法命令、保留字、地址类型、空域名、非法域名字符、零端口在方法确认后返回协议错误，且无 CONNECT 响应；
  6. `test_eof_mid_greeting_and_mid_request`：验证握手或请求中途断开精确返回 `Io(UnexpectedEof)`；
  7. `test_injected_io_failures`：验证注入的读、写、刷送 IO 错误保留真实 `ErrorKind`；
  8. `test_absolute_budget_across_phases_does_not_reset`：在暂停时间模式下验证跨阶段进度后停顿，服务端耗时精准等于原始 10 秒绝对截止时间，而非阶段重置；
  9. `test_blocked_method_write_expires_at_deadline`：验证阻塞的方法写入在截止时间超时，且独立 11 秒外层守卫未被触发；
  10. `test_blocked_method_flush_expires_at_deadline`：验证阻塞的方法刷送在截止时间超时，且独立 11 秒外层守卫未被触发；
  11. `test_ready_cancel_and_expired_deadline_zero_io_polls`：验证已就绪取消与已超期截止时间对流产生零次 IO 轮询；
  12. `test_cancellation_during_pending_phases`：验证在握手读取、方法写入、方法刷送、请求读取挂起时取消均即时返回 `Cancelled` 且后续无 IO 轮询。
- **Worker 检查状态**：Worker 检查保持 `NOT_RUN`。新模块 IO 测试与库编译等待 Codex 独立离线验证。核心 20 项标准库测试既有凭据保留。

### 8.5 系统边界与后续运行时要点 (System Boundaries & Runtime Architecture)
- **当前状态（Not a Working Proxy）**：本切片仅实现流协商协议适配，并非可工作的代理服务。
- **冻结边界**：动态/远端转发运行时、UI 界面及持久化配置继续维持关闭（`runtime_enabled: false`）；试运行版本 `output/trial-port-forward-edit-20261118-01/shellaxon.exe`（SHA256: `E0106C4D2F6CB890A016B7846441E9F7101A6ED8475AA66843611E5A0E2A9746`）保持未受影响。
- **后续运行时要点（Future Follow-ups）**：
  1. 远端通道所有权与滞后确认主动关闭（Late SSH Confirmation Cleanup）：在 `russh` 中丢弃等待 Future 无法保证远端通道清理，后续运行时必须显式管理通道代次与滞后确认的主动清理；
  2. 未决超时恢复（Unresolved Timeout Recovery）与重连屏障（Reconnect Latch）；
  3. 原生权威代次鉴权绑定与监听器生命周期（Host/Generation Binding）；
  4. UI、持久化存储模型与内存 SSH + GUI 闭环验证。

---

## 9. 格式与超时守卫加固与测试收敛 (Format Failure & Test Bounds Hardening — Job: port-forward-socks5-negotiation-test-bounds-20261118-12)

### 9.1 前序事实与审查记录 (Previous Execution Facts & Format Failure Record)
- **AGY 10 交付状态**：前序任务 AGY 10 写入了初始适配器文件与文档，但因服务端 503 UNAVAILABLE / 退出码 4 终止，该次运行未被系统接受，原始错误状态完整保留。
- **Codex 只读格式检查事实**：Codex 随后执行离线只读格式检查，`rustfmt --check` 实际退出码 1（exit 1），在新模块 `src-tauri/src/session/socks5_io.rs` 中发现排版差异，原始 hunks 凭证记录于 `D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-negotiation-review-20261118-11.format.log`（SHA256: `8E48AA33B4319AF8487628255BA9AED95B877FB2D1E1946D8B100DFE331E46BF`）。
- **既有状态保留**：纯标准库协议核心 `socks5.rs`（20 项测试）已独立通过验收并保持哈希完全一致；应用、前端、传输管理及试运行版本（`output/trial-port-forward-edit-20261118-01/shellaxon.exe`，SHA256: `E0106C4D2F6CB890A016B7846441E9F7101A6ED8475AA66843611E5A0E2A9746`）均处于冻结状态。

### 9.2 源码级修复内容 (Source Repairs in `socks5_io.rs`)
针对审查中发现的三处设计与测试缺陷，仅使用原生编辑工具进行了严格针对性修复（未执行任何编译器、格式化器或测试进程）：
1. **生产 `read_frame` 助手函数切换为有界分段读取与即时重解析**：
   - 将原有的全量区间阻塞等待 `stream.read_exact(&mut buf[current_len..required_total])` 修改为有界读取 `stream.read(&mut buf[current_len..required_total])`；
   - 若读取返回 0 字节，返回类型化 `Io(UnexpectedEof)`；
   - 若读取到有效字节，立即累加 `current_len` 并即刻进入下一次循环调用核心解析函数。对于已知非法的部分字段（如 `[05, 02]` 不支持命令 BIND，或 `[05, 01, 00, 03, 05, 'a', 0]` 非法主机名 NUL 字节），一经读入即刻解析出终端 `ProtocolError`，无需等待后续无关字节或因对端停顿而无谓超时；固定栈缓冲与零过度读取语义保持不变。
2. **新增单项聚焦回归测试（部分非法请求即时拦截）**：
   - 新增第 13 项内联回归测试 `test_partial_request_invalid_fields_rejected_before_deadline`（内置小型用例表格）；
   - 验证在完成合法方法握手确认（`[05, 00]`）后，客户端仅发送部分非法请求字节并保持对端流存活（不发送后续字节、不关闭流）；
   - 严格要求服务端在原始 10 秒截止时间之前即刻返回精确的 `Protocol(UnsupportedCommand(2))` 与 `Protocol(InvalidHostnameByte(0))`，断言未演变为 `Timeout` 或 `UnexpectedEof`；旧版全量 `read_exact` 实现将在此测试中超时/失败。
3. **全量 IO 测试异步主体外层守卫包装（Whole-Body Test Timeout Bounds）**：
   - 编写私有测试专用辅助函数 `bounded_test<F: Future<Output = ()>>(body: F)`，利用 `tokio::time::timeout(Duration::from_secs(30), body).await.expect("test guard exceeded")` 对全部 13 项 IO 测试的完整异步主体进行包装；
   - 守卫范围完全覆盖表格迭代、内联对端交互、`tokio::join!` 及后续管道载荷读取（payload drain），杜绝由于流挂起或管道数据丢失导致的无界等待；
   - 守卫超时触发必导致用例失败，保留原有用例内部的 11s/20s 守卫及精确的 10s 截止时间断言；取消测试与零 IO 测试继续检查实际目标阶段。
4. **格式差异手动对齐**：
   - 手动严格应用 `format.log` 中的排版规则（如 `read_frame` 调用参数换行、`use` 导入单行化、`poll_flush` 签名单行化、断言消息换行对齐等），保持代码排版规范。

### 9.3 测试矩阵与 Worker 离线状态 (Test Matrix & Worker Status)
- **测试用例总览（共 33 项）**：
  - 标准库纯协议核心测试：20 项（位于 `session::socks5::tests`，保持冻结，已独立验收）；
  - 流协商 IO 适配测试：13 项（位于 `session::socks5_io::tests`，全部由 30s `bounded_test` 守卫覆盖）。
- **Worker 检查状态**：本次任务 Worker 检查状态为 `NOT_RUN`。Worker 环境未运行 Cargo 构建、未执行编译与单元测试套件、未生成任何构建输出。
- **资源与运行时边界事实**：
  - 在实际测试运行前避免作出“已验证零资源泄漏”等笼统断言；未衍生异步任务（no spawned tasks）属于源码范围结构性事实，借用流的生命周期与关闭责任由调用方承担；
  - 动态转发与远端转发运行时维持未启用状态（`runtime_enabled: false`），UI、配置存储及外部网络交互未作改动；
  - Worker 删除白名单为空（`deletion_allowlist: []`），无任何文件被删除。
- **后续验证**：全量 Cargo 锁定依赖编译检查（`--lib`）与库测试（仅限 `session::socks5`，涵盖 core 20 + IO 13）交由 Codex 独立离线执行。

---

## 10. 测试夹具编译修复与 Codex 验证事实记录 (Test Compile Repair & Codex Validation — Job: port-forward-socks5-negotiation-test-compile-repair-20261118-14)

### 10.1 前序事实与独立检查记录
- **AGY 12 运行状态**：前序 Worker 12 完成了格式和守卫修复编辑，但因底层 TLS 通信异常（`local error: tls: bad record MAC` / 规范化 ERROR / 外层退出码 4）终止，该次运行未被系统接受（`worker_accepted: false`），相关原始记录完整保留。
- **Codex 独立检查事实**：Codex 随后独立执行门禁验证：
  - `rustfmt --check` 顺利通过，退出码 0（exit 0）；
  - `cargo check --offline --locked --tests` 退出码 101（exit 101），编译失败仅由 `src-tauri/src/session/socks5_io.rs:265` 的测试夹具 trait 类型不匹配引起：`TestStream<S>` 的 `AsyncWrite::poll_write` 误声明为 `Poll<std::io::Result<()>>`，导致编译器报出 `E0053` 与 `E0308` 错误；33 项过滤测试未执行。
- **原始凭据引用**：
  - 编译错误日志：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-negotiation-validation-20261118-13.codex-20261118T054042633179Z.check.log`
  - 日志 SHA256：`C85B5164EC5AC21E0D521490EE870E163FCB25F75D0A628AA364BE1EB07F3C4C`
  - 验证回执：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-negotiation-validation-20261118-13.codex-20261118T054042633179Z.result.json`

### 10.2 源码级类型修复与当前状态
- **源码修复**：在 `src-tauri/src/session/socks5_io.rs` 中仅将 `TestStream<S>` 的 `poll_write` 返回类型由 `Poll<std::io::Result<()>>` 修正为 `Poll<std::io::Result<usize>>`，参数、计数器、错误注入、挂起逻辑与内部委托调用保持完全一致；同步移除了测试模块中未使用的 `TargetAddress` 导入。非测试生产代码、协议核心、传输管理等其余全部文件保持字节一致。
- **Worker 检查状态**：本次任务检查状态为 `NOT_RUN`。Worker 环境未运行任何编译器、构建器或测试套件，删除白名单为空（`deletion_allowlist: []`）。
- **运行态边界**：动态端口转发运行时继续维持关闭（`runtime_enabled: false`），不声称代理可用或测试已通过。
- **后续独立验证**：全量库编译（`cargo check --offline --locked --tests`）及核心 20 项 + IO 13 项（共 33 项，`--lib session::socks5`）过滤测试交由 Codex 独立离线执行与验收。

---

## 11. Codex 独立验收 33 项通过与超时毫秒取整边界加固 (Codex 33-Pass Acceptance & Submillisecond Deadline Boundary Repair — Job: port-forward-socks5-expired-deadline-boundary-20261118-16)

### 11.1 Codex 独立验收事实与清理记录 (Validation Receipt & Cleanup)
- **AGY 14 运行状态**：前序 Worker 14 完成了 `poll_write` 返回类型修复，但在交付阶段遭遇服务端容量限制（`UNAVAILABLE 503: No capacity available for model gemini-3.8-flash-high`，外层退出码 4，规范化 ERROR），该次运行未按成功接受（`worker_accepted: false`），错误记录完整保留。
- **Codex 独立验证事实**：Codex 依据既有源码独立执行全量门禁检查，全部顺利通过（退出码 0）：
  - `rustfmt --check`：exit 0，格式完全一致；
  - `cargo check --offline --locked --tests`：exit 0，测试夹具编译错误已完全解决；
  - `cargo test --offline --locked --lib session::socks5 -- --nocapture`：**33 项测试全部通过**（0 失败、0 忽略、769 项过滤），涵盖 pure core 20 项 + IO 13 项；
  - 原始测试日志：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-negotiation-validation-20261118-15.codex-20261118T055653622383Z.tests.log`（SHA256: `F913D08A3184D9E4A6ADC91ED0555AA5D0C8F85173175D7154113EB78C4D316A`）；
  - 验收回执：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-negotiation-validation-20261118-15.codex-20261118T055653622383Z.result.json`。
- **缓存与夹具安全清理**：验证完成后，Codex 安全清理了自有构建目录 `port-forward-socks5-negotiation-validation-20261118-15.cargo-target` 与夹具目录 `fixtures`（共清理 7,694 个条目，2,282,568,051 字节），原始测试日志与验证回执完整保留。

### 11.2 超期入口时钟毫秒向上取整源码级发现与修复 (Source-Level Rounding Finding & Repair)
- **发现背景（源码级发现，非已知失败用例）**：锁定依赖 `tokio 1.53.1` 内部 `TimeSource::deadline_to_tick` 在将 `Instant` 转换为 tick 时向上取整至毫秒末尾（`t + Duration::from_nanos(999_999)`）。若暂停时钟处于子毫秒偏移（如 500µs），创建并轮询 `sleep_until(Instant::now())` 时 tick 仍大于当前 tick，导致 `deadline_sleep` 仍返回 `Poll::Pending`。在此场景下，若客户端已预载有效请求，就绪的流 IO 将抢占执行，破坏了超期入口零 IO 的既定契约。
- **最小化生产修复**：在 `negotiate_socks5_stream` 现有的 `biased select!` 超时分支内，在等待 `deadline_sleep` 前显式比较 `Instant::now() < deadline`：
  ```rust
  _ = async {
      if Instant::now() < deadline {
          (&mut deadline_sleep).await;
      }
  } => Err(NegotiationError::Timeout),
  ```
- **优先级与语义保证**：
  - 保留 `biased;` 结构：`cancel` 维持第一分支，超时维持第二分支，`handshake_inner` 维持末尾分支；
  - 若取消与超期同时发生，就绪取消依然优先胜出（返回 `Cancelled`）；
  - 避免添加无条件顶层超期返回，防止顶层拦截破坏就绪取消优先级；
  - 无预算重置、无新持续时间、无手动轮询框架、无任务衍生或通道，其余全部生产语句与模块完全冻结。

### 11.3 新增第 14 项聚焦 IO 回归测试 (New 14th IO Regression Test)
- **用例名称**：`test_submillisecond_expired_deadline_preempts_ready_io`；
- **配置与守卫**：采用 `#[tokio::test(start_paused = true)]`，并通过 `bounded_test` 守卫包装完整异步测试主体；
- **确定性子毫秒偏移**：通过 `tokio::time::advance(Duration::from_micros(500)).await` 将暂停时钟推进 500µs，随后设定 `deadline = Instant::now()`；
- **预载就绪流与验证断言**：
  - 客户端通过 `write_all` 预载完整合法的无认证 Greeting（`[05, 01, 00]`）与 CONNECT 请求帧（`127.0.0.1:80`），且保持客户端连接存活；
  - 服务端流由 `TestStream` 包装统计 IO 轮询次数；
  - **子用例 1（挂起取消）**：传入 `future::pending::<()>()`，断言立即返回 `Err(NegotiationError::Timeout)`，且 `poll_read_count`、`poll_write_count`、`poll_flush_count` 均为精确 0；
  - **子用例 2（就绪取消）**：在相同 500µs 偏移与相同已超期截止时间下传入 `future::ready(())`，断言立即返回 `Err(NegotiationError::Cancelled)`，且三项 IO 计数器均为 0，验证取消优先权。
- **测试矩阵**：纯协议核心 20 项 + IO 协商 14 项 = 共 34 项测试。

### 11.4 状态与运行态边界 (Status & Runtime Boundaries)
- **Worker 检查状态**：本次任务检查状态为 `NOT_RUN`。Worker 环境未运行任何编译器、格式化器、构建或测试进程，删除白名单为空（`deletion_allowlist: []`）。全量 34 项测试验证等待 Codex 独立执行。
- **运行态与安全边界**：本模块仅为私有流协商适配器，并非可用代理；远端/动态转发运行时继续维持关闭（`runtime_enabled: false`），UI、存储模型与外部网络保持冻结；试运行版本（`output/trial-port-forward-edit-20261118-01/shellaxon.exe`，SHA256: `E0106C4D2F6CB890A016B7846441E9F7101A6ED8475AA66843611E5A0E2A9746`）保持完全一致。


---

## 12. Codex 独立收口：34 项测试与修复前反证（2026-11-18）

- AGY 16 原始状态仍为 `ERROR`（503 容量错误，外层退出码 4），该次 Worker 运行未验收；源码由 Codex 独立审查与验证，不修改原始错误回执。
- 实际改动仅为已到期入口的显式判断和第 14 项 IO 回归；原有 13 项 IO 测试、20 项协议测试及其断言保持不变，传输、管理、API、存储、前端、依赖与试用程序保持原哈希。
- 本轮 `rustfmt --check --edition 2021` 实际退出码 0；`cargo test --offline --locked --lib session::socks5 -- --nocapture` 实际退出码 0，**34 通过、0 失败、0 忽略**（协议 20 + IO 14，其他 769 项过滤）。此前 job 15 的 `cargo check --offline --locked --tests` 通过证据复用，本轮没有重跑完整原生或前端套件，也未构建或启动应用。
- 修复前反证：在专属夹具中，将保留的修复前生产代码与当前测试模块原样组合，复用本轮 Cargo 编译得到的同一 Tokio 依赖。新用例在旧实现上实际失败：截止时间已到，却返回 `Ok(ConnectRequest...)`；该反证进程退出码 **101（预期）**，0 通过、1 失败、33 项过滤。未改写应用源码，也没有连接真实服务。夹具源文、哈希和原始失败日志保留在证据目录。
- 当前源码测试日志：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-deadline-validation-20261118-17.codex-20261118T061753180326Z.tests.log`；SHA256 `4347BC9074F57CE31B2B1D570B75C398F9976F997D96FFF176E1725472B590AB`。
- 修复前反证日志：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-deadline-validation-20261118-17.codex-20261118T061753180326Z.counterexample.log`；SHA256 `9710A051F61CF654687FEE7B455B7522066901BA21B275EBD1E962DA4DF96ED1`。
- 独立回执：`D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-deadline-validation-20261118-17.codex-20261118T061753180326Z.result.json`；当前 IO 源码 SHA256 `5E05A0608B97CBE36B444579792C9D6163D48287A803B354BA42380B5EA9D35C`。
- 最后验证结束、所有已登记进程自然退出后，按固定绝对路径、全部祖先/子项链接检查、完整清单和实际进程身份检查，在同一 PowerShell 会话逐项自底向上清理。实际删除 **5,308 项、1,968,858,755 字节**，仅为本轮可重建缓存和合成夹具；两处专属根目录均已不存在：
  - `D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-deadline-validation-20261118-17.cargo-target`
  - `D:\irain\shell_axon\.agy-worker-state\port-forward-socks5-deadline-validation-20261118-17.fixtures`
- 全部源码、`.git`、依赖、现有程序/安装包/资源、备份（含 `target/_t11_bak`）、试用档案和原始/历史证据保留，无用户数据删除。
- 当前验收仅覆盖私有协议与流协商层。**Dynamic/Remote 仍禁用**；SSH 通道获取、取消后的归属和迟到确认关闭、宿主会话/代次绑定、监听与界面接线仍是后续任务，不据本轮测试宣称代理可用或远端通道已回收。

---

## 13. 动态转发运行时、持久化与界面接线（2026-11-20）

> 本节记录后续运行时交付；第 12 节及之前的“Dynamic 仍禁用”表述仅代表当时状态。

### 13.1 运行时接线（`src-tauri/src/session/port_forward.rs`）

- **Dynamic 规则校验**：`PortForwardManager::validate_rule` 返回 `ForwardTarget`；Local 仍要求合法 `host:port`，Dynamic 要求 `remote_target` 为空，Remote 继续拒绝。
- **仅主机、无预留**：Dynamic 启动必须提供活动 SSH 会话句柄与有效 `session_id`，否则失败关闭；持久化层同时拒绝 Dynamic + Reservation。
- **监听边界**：监听器仍只绑定 `127.0.0.1`，复用 `MAX_PORT_FORWARDS = 64`、`MAX_ACTIVE_CONNECTIONS = 32` 与 `IDLE_TIMEOUT_SECS = 300`；连接、字节计数器复用既有 `TunnelStats`。
- **代次与会话绑定**：`spawn_dynamic_accept_loop` 接收权威 `session_generation`，在接收前与接收后检查取消标志、`is_disconnected()` 和代次；会话断开/重连或规则停止时监听循环退出，子连接观察同一取消标志。
- **单一绝对预算**：`SOCKS5_HANDSHAKE_TIMEOUT_SECS = 10` 覆盖 greeting、CONNECT 请求与随后的 SSH `direct-tcpip` 通道打开，不按阶段重置。
- **成功回复时序**：仅在 `open_direct_tcpip` 真正成功后发送 SOCKS5 `0x00`；通道打开失败或超时发送 `GeneralFailure`，请求阶段协议错误按其 RFC 1928 映射回复，greeting 阶段错误不伪造 CONNECT 回复。
- **迟到确认清理**：新增 `SshSessionHandle::open_direct_tcpip_owned`，超时/取消后把未决 Future 交给清理任务；若 SSH 服务端随后确认通道，任务主动 `close()`，避免只 drop Future 留下远端通道。
- **流水载荷保留**：协商适配器只读取精确帧长度，CONNECT 请求后同包到达的应用数据由后续 relay 原样读取。

### 13.2 持久化与 API

- `PersistedPortForward::validate` 允许 Dynamic（空 `remote_target`、Host owner），拒绝 Dynamic + Reservation；`start_saved_port_forward_impl` 对历史/异常配置再做一次 fail-closed 检查。
- 未新增 IPC 命令，沿用既有 `save_port_forward_definition` / `start_saved_port_forward` / `stop_saved_port_forward` 协议。

### 13.3 前端

- `SavedPortForwardDefinition` / `SavedPortForwardRuntime` 的类型改为 `'local' | 'dynamic'`；IPC 客户端严格校验动态目标为空、owner 为 host，并在响应中核对类型/目标。
- `SavedPortForwardPanel` 新增转发类型选择：Dynamic 时隐藏固定目标、显示“由 SOCKS5 客户端指定”、禁用“仅保留本地端口”，并阻止 Dynamic 预留保存；表格显示 `Dynamic (D)` 与动态目标说明；启动仍复用活动会话/代次校验。

### 13.4 已执行验证（2026-11-20）

- `cargo fmt --check`：exit 0。
- `cargo clippy --all-targets --locked -- -D warnings`：exit 0。
- `cargo test --locked`（`SHELLAXON_TEST_FIXTURES_DIR` + `SHELLAXON_PF_REPARSE_ROOT/TARGET` 外部夹具）：**799 lib 通过、0 失败、8 ignored；`tests/e2e_docker.rs` 29 通过**，exit 0。
- 新增 Rust 覆盖：`test_dynamic_socks5_forward_carries_real_traffic`（真实测试 SSH 服务 + SOCKS5 握手 + 请求后流水载荷 + 字节计数 + 断开释放监听）、`test_dynamic_requires_a_live_session`、`test_dynamic_rejects_a_fixed_remote_target`、`test_dynamic_forward_definition_rules`。
- 前端：`savedPortForwardPanel.test.ts` 新增第 24/25 项（动态行渲染/启动、动态表单保存空目标）；全量 `vitest run` **58 个文件 / 1010 项通过**，`svelte-check` 0 errors / 0 warnings。
- 本轮未运行 Docker 真实 SFTP 套件（`tests/e2e/run.sh`），未生成安装包，未连接任何真实服务器；SOCKS5 真实链路验证限于进程内测试 SSH 服务。

### 13.5 仍未覆盖

- 2026-11-25 补充：SOCKS5 CONNECT 的 `direct-tcpip` 打开与成功/失败回复写入共用绝对 deadline；若请求已发出但通道结果无法确认，会中止该 SSH 传输并提示需要重连（见 `docs/TRANSPORT_RELIABILITY_20261125.md`）。
- BIND、UDP ASSOCIATE、用户名/密码与 GSSAPI 认证仍不支持；`socks5.rs` 的 `#![allow(dead_code)]` 保留给仅测试使用的检查辅助函数。
- Serial 与 TIL 已作为本地传输实现；RDP 已作为受限直连查看器实现（证书固定 + NLA，见 `docs/RDP_PROGRESS.md`）。Remote (R) 转发已在独立威胁设计下受限实现（见 `docs/security/remote-forward-threat-design.md`）。
- 真实 OpenSSH 服务器上的大规模并发、服务端 `AllowTcpForwarding` 关闭时的错误呈现，以及 GUI 打包验收仍需独立执行。
