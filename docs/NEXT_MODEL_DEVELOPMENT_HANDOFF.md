# Shellaxon 后续开发完整交接清单

> 更新日期：2026-09-16  
> 项目目录：`D:\irain\shell_axon`  
> 当前定位：Windows 桌面端 AI SSH 客户端，技术栈为 Tauri 2 + Rust + Svelte 5 + TypeScript + xterm.js。

> ⚠️ **历史文档（point-in-time）**：本文档是 2026-09-16 的交接快照。其中 P0/P1 任务多已完成，测试基线（§2.4）与功能状态已过时——例如 P0-09「建立真实端到端测试环境」与 P1-04「实现真正的 SSH 本地端口转发」均已交付。**当前状态以 `README.md`、`docs/DEVELOPMENT_PLAN.md`、`docs/security/threat-model.md` 为准。** 保留本文仅作开发过程记录，正文不再随代码更新。

---

## 1. 给下一位模型的直接任务说明

你接手的是一个已经有较多界面和后端基础能力、但仍处于试用阶段的 AI SSH 客户端。不要根据页面上出现了某个按钮就假定对应业务已经可用，也不要用假数据、Demo 输出或仅前端状态伪装功能完成。

请按本文的优先级继续开发：

1. 先修复 P0 级真实连接、会话状态、终端输出、AI 上下文和 SFTP 闭环。
2. 使用一次性 Linux/OpenSSH 测试服务器完成真实端到端验证。
3. 再实现设置、布局、模型配置、端口转发等 P1 功能。
4. 全部业务功能稳定后，再进行仓库级安全扫描、漏洞修复和发布准备。

每个任务都必须同时满足：

- 前端显示的状态与 Rust 后端事实一致。
- Demo 与真实连接严格隔离，真实会话不得显示任何虚构数据。
- 涉及远程执行、文件写入、服务控制、凭据、主机密钥的决策必须由 Rust 原生可信层约束。
- 错误必须可见、可理解、可恢复；禁止静默失败。
- 代码修改后运行本文列出的完整质量门禁，不能只跑前端构建。

不要读取、输出或提交用户现有的密码、私钥、API Key、真实服务器地址以及 Windows 凭据库内容。不要把本地试用数据当作测试夹具。

## 2. 当前项目事实与边界

### 2.1 技术栈

- 桌面框架：Tauri 2。
- 原生后端：Rust，`#![forbid(unsafe_code)]`。
- SSH：`russh`。
- SFTP：`russh-sftp`。
- 前端：Svelte 5、TypeScript、Vite。
- 终端：xterm.js。
- 异步运行时：Tokio。
- HTTP/AI Provider：Reqwest，使用 Rustls。
- 密钥保存：Windows Credential Manager，通过 `keyring` 的 `windows-native` 后端。
- 前端测试：Vitest。
- 原生测试：Cargo test。

### 2.2 当前安全基线

- Tauri capability 目前只包含 `core:default`，不要为了方便向 renderer 开放 shell、文件系统、HTTP 或任意对话框权限。
- CSP 保持严格；不要加入任意远程脚本源。
- 任何生产远程操作都必须经 Rust 端验证，前端不是授权边界。
- AI 不能直接向 PTY 写入命令，不能自动回车执行。
- AI 的变更建议必须先变成结构化 proposal，经本地策略、会话绑定、摘要、一次性授权及原生确认后才能执行。
- 首次主机密钥信任与主机密钥变更必须 fail closed；不能自动接受 changed key。
- 密码、私钥内容、私钥口令和 API Key 不得进入普通配置文件、日志、审计正文、前端持久化或 AI prompt。
- 生产 SFTP 文本覆盖目前故意 fail closed；没有可证明的原子回滚方案前不要放开。
- 不得用 `innerHTML`、Svelte `{@html}` 或未经净化的终端/AI 内容渲染 HTML。

“绝对安全”不能作为可验证的软件承诺。目标应是：明确威胁模型、最小权限、默认拒绝、可信边界清晰、资源有界、可审计、失败安全，并由测试和审计提供证据。

### 2.3 当前已完成的基础能力

- 主机配置的新增、编辑、删除、收藏、搜索及基础分组选择。
- “连接”按钮语义为保存配置、保存凭据并发起连接。
- 密码/私钥/口令通过原生凭据库保存，表单中的秘密在提交后清理。
- 真实 SSH 会话、PTY 输入、窗口 resize 和输出事件的后端基础实现。
- 首次主机密钥信任原生确认与 changed-key 拒绝。
- SFTP 后端的列目录、读、建目录、重命名、删除、上传、下载、取消及会话/代际约束基础实现。
- AI Provider 的固定供应商策略、API Key 原生保存、流式聊天基础实现。
- AI proposal 的 Rust 端解析、摘要、会话绑定、一次性批准和审计基础框架。
- 进程、Docker、Cron 的有限只读探测；进程终止和 Docker 重启具有受控执行路径。
- 主界面多个区域已支持折叠；AI 区重复的设置按钮已移除。
- 最近修复了：真实终端适配器建立前输出丢失的有界缓冲，以及 SFTP 在会话尚未连接时过早请求的问题。

以上“已完成”不等于已经通过真实服务器全链路验收。

### 2.4 已知测试基线

- 最近一次前端：94 个测试通过。
- 最近一次 Rust 全量：281 passed、1 ignored；被忽略的 Windows 原生凭据库 roundtrip 曾单独运行通过。
- 前端 `check`、测试和生产构建最近通过。
- 当前仍缺一次性真实 SSH/SFTP 服务端的系统级 E2E，因此不能称为生产可用。

## 3. P0：必须先完成的业务闭环

### P0-01 修复会话状态的唯一事实来源

已知问题：`src/App.svelte` 中前端 `sessions` 状态可能与 Rust 后端实际会话不同步。

具体缺陷：

- `handleReconnectTab` 先断开后端，但本地 `sessions[hostId]` 仍可能保持 `connected`，随后 `ensureSession` 会误判为无需重连。
- `handleCloseTab` 断开后端后没有可靠移除或更新本地 session；再次打开标签可能不会真正重连。
- `handleDeleteHost` 调用异步关闭逻辑时存在未等待的竞态。
- TerminalPanel 可以收到状态事件，但 App 层的会话映射不一定同步更新。
- SFTP、AI、工具面板依赖 App 的陈旧状态后会显示互相矛盾的结果。

实施要求：

- 明确 Rust 会话管理器为权威事实来源。
- 为连接中、已连接、断开中、已断开、失败定义显式状态机。
- 每次连接必须有不可复用的 generation；所有异步事件携带 host/session/generation。
- App 监听原生 session-state 事件，或在关键操作后重新查询权威状态。
- 重连必须先完成或确认旧 generation 终止，再创建新 generation。
- 关闭标签、删除主机、程序退出时取消该会话的 PTY、SFTP、转发、AI 上下文请求和待审批 proposal。
- 删除主机前先停止活跃会话；不要出现 UI 已删除、后台仍连接的状态。

验收：

- 连续执行连接、关闭、重新打开、重连、网络断开、认证失败、删除主机各 20 次，无幽灵连接、重复会话和跨代事件。
- 多主机并发时，A 主机断开不会改变 B 主机状态。
- 所有面板只使用当前 generation 的事件。

### P0-02 完成真实 SSH 终端显示闭环

最近已经加入“适配器建立前的有界输出缓冲”，但必须在真实服务器验证。

实施与验证要求：

- 成功连接后必须立即看到 banner、shell prompt 或清晰的等待状态，不能是空白黑屏。
- 认证失败、连接超时、DNS 失败、端口拒绝、主机密钥拒绝必须在终端区域和连接 UI 中给出一致错误。
- 验证 PTY 输入、Enter、Backspace、Ctrl+C、Unicode、窗口 resize、shell exit、远端主动断开。
- 验证在标签快速切换和组件晚挂载时，初始输出不丢失。
- 输出缓存必须有界并在断开/代际切换时释放。
- `terminalAdapter.ts` 的额外 `bufferCopy` 不能无限增长；删除冗余副本或设置明确的字节/行上限。
- 对恶意 ANSI/OSC 序列做安全测试，禁止通过终端序列触发本机不受控行为。

验收：

- 在真实非 root Linux 账户完成交互式 shell 使用。
- 持续输出至少 100 MB 时内存稳定在定义的上限内，UI 可取消/断开且不崩溃。
- 断开后不再显示旧 generation 的输出。

### P0-03 移除真实工作区中的全部 Demo 污染

已知问题：`src/App.svelte` 仍可能把 `DEMO_AI_MESSAGES` 传给真实主机，用户连接真实服务器后会看到虚构的诊断和日志。

实施要求：

- Demo host、Demo terminal、Demo log、Demo AI conversation 使用独立数据域和明确的 `isDemo` 判定。
- 真实主机首次打开时 AI 会话为空，或加载该真实主机自己的持久化历史。
- 真实会话不能出现示例 IP、示例服务状态、示例错误、示例路径和 `demo_password` 等内容。
- 审计所有 `DEMO_*` 常量的调用位置；只有 Demo 会话可引用。
- UI 上所有“真实”“模拟”标识必须由原生实际状态决定，不能仅凭标签推测。

验收：

- 新建真实主机、连接并打开所有面板，搜索 DOM 和应用日志，不存在任何 Demo 内容。
- Demo 模式仍然可以独立试用，不发起真实网络连接。

### P0-04 让 AI 使用真实、受控、可预览的终端上下文

当前核心缺口：真实 PTY 输出主要通过 Tauri event 发往 xterm，原生 `get_terminal_buffer` 读取的 `session.lines` 不能代表真实终端内容。因此“包含终端上下文”可能没有发送真实输出。

实施要求：

- 在 Rust 会话层建立 generation-scoped 的有界 PTY ring buffer。
- buffer 明确限制最大字节、最大行数和最大单行长度；旧内容按确定规则淘汰。
- 原始 xterm 显示与 AI 导出分离：显示可保留终端字节，导出必须规范化 ANSI、控制字符和无效 UTF-8。
- AI 只能获取用户明确勾选、可预览的有限范围，例如最近 N 行或用户选区。
- 发送前在本地执行敏感信息净化：常见 token、密码赋值、私钥块、Authorization header、cookie、连接串等。
- 净化规则不能成为唯一安全边界；默认不采集环境变量、`.env`、shell history、私钥和完整 home 目录。
- “上下文预览”必须显示本次实际将发送的净化后内容，而不是硬编码示例。
- 日志与远程文件必须由用户显式选择，不能自动附带。
- 每次请求记录不含秘密的元数据：provider、模型、上下文种类、字节数、host ID、generation、时间和结果；不要记录正文。

验收：

- 在真实终端输出唯一标记，AI 上下文预览能看到该标记。
- 输出包含测试 secret 时预览与 provider mock 均看不到原始 secret。
- 旧主机、旧 generation、其他标签的输出无法进入当前请求。
- 超过上限时 UI 明确提示截断。

### P0-05 补齐 AI 助手的真实会话与历史

已知问题：组件目前主要依靠传入消息，后端虽有聊天历史接口，但前端没有形成可靠的 host/workspace/conversation 级加载与切换。

实施要求：

- 建立明确数据模型：workspace -> host -> conversation -> messages。
- 切换主机时加载对应历史，不能使用全局共享数组。
- 支持新建会话、切换会话、清空/删除会话，并明确这些操作是否可恢复。
- 消息持久化要有大小、数量和保留期限上限。
- AI 请求取消、应用关闭、provider 切换时正确中止流并更新状态。
- 流式片段必须绑定 conversation ID、request ID、host ID 和 generation。
- 错误消息不得包含 API Key、完整请求头或敏感 prompt。
- 空 provider、未配置 key、模型无效、HTTP 失败、限流、超时、取消都要有可操作反馈。

验收：

- 两台主机各有两段对话，反复切换不会串线。
- 重启应用后历史正确恢复，且没有秘密落盘。
- 取消流式请求后不再追加 token。

### P0-06 补齐 AI 建议到受控操作的业务闭环

当前情况：proposal 框架已存在；生产执行主要覆盖进程终止、Docker 重启和部分 SFTP 变更。AI 可能提出 `service_control`、`service_inspect`、`file_read`，但生产执行端并没有完整支持，真实的“诊断 502 并启动服务”会走到死路。

实施要求：

- 先确定第一版允许的 capability 白名单，建议仅：
  - `service_inspect`：固定模板的只读状态查询。
  - `service_control`：start/stop/restart/reload 的严格枚举。
  - `file_read`：通过 SFTP 的有界读取，不得执行 `cat <AI字符串>`。
  - 已有 process terminate、Docker restart 和 SFTP 变更继续保留各自严格参数规则。
- service name 使用严格 grammar；不得包含空格、斜杠、shell 元字符或 option 前缀。
- 命令必须由 Rust 代码根据枚举拼装，不能执行 AI 返回的命令字符串。
- 每个 proposal 绑定 endpoint、host、session、generation、capability、规范化参数、摘要和过期时间。
- 编辑主机 endpoint、断开、重连或切换 generation 后，旧 proposal 立即失效。
- 生产变更必须显示 Rust 原生 OS 确认框，准确列出目标和影响；前端按钮不能代替授权。
- 拒绝、过期、重复批准、摘要不匹配、跨会话提交全部 fail closed。
- 只读检查和变更操作分别定策略；不要把“诊断”自动升级为“修复”。

验收：

- 本地 deterministic AI mock 生成合法和恶意 proposal，合法项进入确认，恶意/未知字段/注入参数被 Rust 拒绝。
- 原生确认接受、拒绝、重放、超时、断线、重连和 endpoint 编辑全部有测试。
- 普通手动 PTY 输入仍可直接使用；AI 和片段功能不能自动向 PTY 提交命令。

### P0-07 完成 SFTP 真实 UI 闭环

已知问题：SFTP 后端能力较多，但前端仍有假队列、硬编码默认路径和状态不完整。

实施要求：

- 连接完成后从服务端解析远程 home 目录，无法解析时使用 `/`；不要默认 `/var/www/app`。
- SFTP 面板只在当前 SSH session 已连接时发请求；连接中显示中性状态，不显示陈旧错误。
- 监听 `shellaxon://sftp-transfer-progress`，建立真实传输队列。
- 进度事件绑定 host/session/generation/transfer ID，忽略旧代事件。
- 支持显示上传、下载、完成、失败、取消；队列有界并可清理。
- 上传、下载、建目录、重命名、删除都要有明确成功/失败反馈。
- 删除和覆盖需要适当确认；生产覆盖仍维持 fail closed，除非实现可证明安全的原子替换与回滚。
- 预览需识别二进制、编码错误和截断；不要把二进制内容直接注入 DOM。
- 断开连接时取消所有 transfer 并清理临时文件和句柄。
- 服务器不支持 hardlink 等安全原语时，必须诚实拒绝，不得降级为不安全覆盖。

验收：

- 一次性服务端完成 list/read/mkdir/rename/delete/upload/download/cancel。
- 覆盖冲突、权限不足、磁盘满、Unicode 文件名、符号链接、超大文件、断线恢复均有测试。
- A 主机传输事件不会出现在 B 主机。

### P0-08 禁止应用启动时自动连接真实生产主机

已知风险：初始化工作区后可能对当前持久化主机直接调用 `ensureSession`，如果首个主机是真实服务器，会在应用启动时未经明确操作发起网络连接。

实施要求：

- 默认启动仅恢复界面状态，不自动连接真实主机。
- 只有用户本次明确点击“连接”或显式启用并确认过的安全自动连接策略才能连接。
- Demo 模式可自动启动，但必须严格保证不发出网络请求。
- 若未来支持自动连接，设置项必须按主机开启、默认关闭，并清晰说明主机密钥、凭据与网络影响。

验收：

- 保存真实主机后重启应用，抓包或测试服务器确认没有连接尝试。
- 点击连接后只连接目标主机一次。

### P0-09 建立真实端到端测试环境

搭建一次性、可重置的 Linux/OpenSSH + SFTP 测试环境。不得使用用户生产服务器做破坏性测试。

至少覆盖：

- 密码、私钥文件、私钥内容和 SSH agent 认证。
- 错误密码、错误 key、无 agent、超时、拒绝、取消。
- 首次主机密钥信任、拒绝、key 变化、挑战重放。
- PTY prompt、输入、resize、exit、大输出、Unicode、恶意 ANSI。
- SFTP 全套功能和异常。
- 进程、Docker、Cron 在有/无命令、有/无权限环境下的真实结果。
- AI 使用本地 deterministic HTTP mock；真实 provider smoke test必须是显式 opt-in，使用测试 key，不能进入 CI 日志。
- 原生 OS 确认框的接受和拒绝。
- 多主机并行和跨会话隔离。

产物：

- 可重建测试环境说明或脚本。
- 自动化测试与人工测试清单。
- 失败时保留不含秘密的诊断日志。

## 4. P1：核心体验与缺失功能

### P1-01 按原型重做模型配置页

参考图：`docs/design/settings-v1.png`。

当前缺口：

- “连接配置 / 模型参数 / 高级参数”更像静态标签，不是真正配置分区。
- 没有安全的模型列表拉取。
- 缺少 temperature、max tokens、上下文预算、流式开关、超时/重试等参数。
- 缺少 provider 连接测试、失败详情和配置导入。
- 缺少明确的默认模型与 fallback/routing 规则。

实施要求：

- 继续支持固定供应商：DeepSeek、OpenAI、Anthropic、Gemini、Qwen、Zhipu、Kimi、Ollama。
- 官方远程 provider 端点必须由 Rust 固定或严格固定到允许域名，HTTPS only。
- Ollama 仅允许回环地址，默认无 API Key；不得通过 DNS、重定向或代理绕过到内网其他地址。
- “拉取模型列表”由 Rust 发起，使用相同端点策略、响应大小限制、超时和严格解析。
- 参数的有效范围由 Rust 再验证，不能只依赖 input 控件。
- API Key 只写原生凭据库；列表页只显示“已配置/未配置”，不回显秘密。
- 导入/导出不能包含明文秘密；如需迁移 key，必须另做加密、显式授权的安全设计。
- 任意自定义远程网关暂不开放。若产品必须支持，先单独完成 SSRF、DNS rebinding、重定向、代理泄露、证书和凭据外传威胁设计。

验收：

- 每个 provider 有契约测试。
- 恶意 endpoint、重定向、私网 IP、超大响应和异常 JSON 被拒绝。
- 切换 provider/model 不影响已有会话归属。

### P1-02 进一步简化工作区与折叠体验

参考图：`docs/design/workspace-v1.png`。

用户反馈页面仍过于繁杂，折叠后的残留条和空白区域观感差。

实施要求：

- 默认只突出主机列表、终端和 AI 助手；SFTP、工具、日志等二级功能按需打开。
- 左侧主机列表、右侧 AI、下方 SFTP 均能完全隐藏并能从明确入口恢复。
- 隐藏后内容区域真正重排，不能留下无意义边框、空列、窄条或失效控制。
- 面板可见性、尺寸、当前标签和布局按 workspace 持久化。
- 小窗口宽度下有定义的响应式行为，不能横向溢出关键按钮。
- 左下角保留唯一全局设置入口；不要恢复 AI 面板的重复设置按钮。
- 所有仍未实现的导航、按钮、快捷键应隐藏或标注“暂不可用”，不能做无反应控件。
- 不要伪造 CPU、内存、网络、加密状态等状态栏数据；只有接入真实指标后才显示。

验收：

- 1024、1380、1440 及更大宽度做截图回归。
- 隐藏任意组合的三个面板后，主内容占满可用空间且恢复位置稳定。
- 所有可见按钮都有有效行为、禁用原因或明确说明。

### P1-03 完善分组和工作区持久化

当前“新建分组”已存在，但空分组主要是前端临时状态；没有完整的 rename/delete/reorder 语义。

实施要求：

- 分组成为独立持久化实体，不依赖组内必须有主机。
- 支持新建、重命名、删除和排序。
- 删除非空分组时明确选择将主机移至“未分组”或取消；不要级联删除主机。
- 组名规范化、长度、大小写冲突、Unicode 等由 Rust/持久层校验。
- 主机移动组后原子保存。
- 持久化当前 workspace、标签、活动主机、布局和每主机最近安全路径。

### P1-04 实现真正的 SSH 本地端口转发

当前所谓端口转发仅绑定 `127.0.0.1` 的本地 `TcpListener` 检查端口是否可用，没有 accept loop，也没有 SSH `direct-tcpip` 数据转发。它不是可用隧道。

实施要求：

- 在功能实现前，将 UI 明确标成“端口占用检测/实验”或隐藏，不能显示为活动隧道。
- 第一版仅支持 local forwarding，并只监听 loopback。
- 转发绑定真实 SSH session 与 generation。
- Tokio listener 接收连接后通过 SSH `direct-tcpip` 建立通道，并进行有界的双向复制。
- 验证目标 host/port，禁止空值、非法端口、控制字符和不受控监听地址。
- 支持停止、会话断开自动停止、活动连接数量上限、idle timeout、字节计数和错误状态。
- 重连不会让旧 listener 绑定到新 session。
- Remote forwarding 与 SOCKS dynamic forwarding 继续关闭，除非单独设计并审计。

验收：

- 通过隧道访问测试服务器内仅本机可见的 HTTP 服务。
- 断开 SSH 后 listener 和所有子连接释放。
- 非 loopback 绑定被拒绝。

### P1-05 主机密钥管理与认证体验

实施要求：

- 增加只读 known-host 列表：endpoint、算法、指纹、首次/最后确认时间。
- 删除或重新信任 pinned key 必须通过 Rust 原生确认，清楚显示 endpoint 和指纹。
- changed key 绝不能一键自动接受；先展示旧/新指纹和风险。
- 删除主机时明确说明是否保留 pinned host key；提供单独、安全的清理操作。
- 删除凭据失败时不能静默成功，应报告仍可能残留的秘密，并提供重试。
- 密钥文件使用原生文件选择器时，不要给 renderer 通用文件系统权限。
- 对 password、key file、key content、passphrase、agent 分别做真实验证和清晰错误。
- Windows 上不可用的 SSH agent 要被检测并提示，不得假成功。

### P1-06 辅助工具的真实性审计

逐一检查 sidebar/nav 中的连接、终端、文件、隧道、脚本、监控、凭据、审计等入口。

处理规则：

- 已有完整实现：补测试和错误状态。
- 只有部分实现：明确标注能力边界。
- 只有静态页面或按钮：暂时隐藏，或实现完整流程。
- 不允许点击后仅改变 `activeNav` 却没有业务内容。

进程/Docker/Cron 特别要求：

- 所有命令都必须是代码拥有的固定模板和严格参数，不能拼接用户/AI shell 字符串。
- 进程终止和 Docker 重启继续走 proposal broker/原生确认。
- Cron 目前只读，不要展示新增/编辑按钮，除非完成安全设计。
- Docker 名称若不支持就明确说明；当前可继续只允许严格 hex container ID。
- 在目标命令不存在和权限不足时给出诚实错误。

### P1-07 标签、终端和命令输入体验

- 决定 xterm 原生键盘输入和底部“命令输入框”的最终关系，避免用户面对两个看似可执行的输入入口。
- 若保留命令框，清楚标注它是手动输入，提交行为等同终端键盘且不会被 AI 自动触发。
- 片段/历史只能填入输入区，不能自动回车。
- 终端滚动回放、标签切换和恢复必须 generation-aware 且有界。
- close/reconnect 状态、退出码和远端断开原因应在标签上可见。

## 5. P2：后续版本功能

### P2-01 其他远程协议

RDP、VNC、Serial、TIL 目前不是完整真实传输能力。AI SSH 第一版建议从创建表单隐藏这些选项，以减少误导和复杂度。

如果未来实现，每种协议都应是独立 epic，包含：

- 明确协议和认证方式。
- 主机身份验证与证书策略。
- 凭据存储和最小权限。
- 剪贴板、文件传输、端口和设备权限边界。
- 独立 E2E 与威胁模型。

### P2-02 FIDO2/Touch ID/硬件密钥

- 先确认 Windows 与目标平台的支持范围。
- 私钥操作尽量留在硬件或系统 API 内。
- 触摸/用户存在确认不能由 renderer 伪造。
- 回退认证必须显式，不能静默降级为弱认证。

### P2-03 发布、安装与升级

当前 `tauri.conf.json` 的 bundle 未启用，尚无正式安装包链路。

任务：

- 开启并配置 Windows MSI/NSIS bundle。
- 完整应用图标、版本、厂商和卸载信息。
- Windows 代码签名和构建产物校验。
- 干净机器安装、升级、降级、卸载测试。
- 定义卸载时配置、known-host、审计和凭据的保留/清除策略。
- 为存储 schema 编写迁移、备份和失败回滚。
- 若实现自动更新，必须验证更新签名并设计 release channel。
- 明确崩溃报告、遥测和隐私策略；默认不要上传终端/AI/服务器数据。

### P2-04 审计链外部锚定

当前本地 hash-chain 无法检测整个尾部删除或文件整体替换。高保障版本可考虑：

- Windows 受保护存储中的链尾 checkpoint。
- 用户可导出的签名审计摘要。
- 企业环境可选的远端不可变日志。

任何方案都不能把命令正文、文件内容或秘密默认上传。

## 6. 删除主机和资源清理专项

删除主机不能只删除一条配置记录。应定义并测试以下顺序：

1. 阻止新的连接/传输/批准。
2. 取消待处理连接、AI 请求、proposal 和 host-key challenge。
3. 停止 PTY、SFTP、端口转发和工具查询。
4. 等待或确认资源释放。
5. 删除主机凭据，并收集每个凭据项的结果。
6. 删除主机配置和工作区引用。
7. known-host pin 默认是否保留必须有明确产品规则；若删除必须单独原生确认。
8. 写入不含秘密的审计记录。

任一步失败时 UI 必须说明哪些内容已删除、哪些仍保留，避免半删除被误报为完整成功。

## 7. 数据模型与持久化任务

- 为 host、group、workspace、conversation、provider settings、known host、audit 定义版本化 schema。
- 所有反序列化结构优先 `deny_unknown_fields`，并对字符串长度、集合数量和文件大小设上限。
- 保持原子临时文件替换和损坏备份策略。
- 迁移必须幂等；不识别的未来版本 fail closed，不能覆盖用户数据。
- 不把 session handle、一次性 challenge、proposal grant、transfer ticket 持久化到下次启动。
- 历史记录、终端缓冲、传输记录和审计均应有明确保留策略与上限。
- 空分组和 workspace 布局需要独立持久化。

## 8. 安全性不变量（任何修改都不得破坏）

### 8.1 凭据

- 密码、API Key、私钥内容和 passphrase 仅进入原生凭据库。
- 不把秘密返回前端用于回显。
- 输入中的空格必须按认证语义保留，不可擅自 trim 密码/passphrase。
- 日志、错误和 panic 内容必须净化。

### 8.2 SSH 主机身份

- 首次信任必须用户明确确认。
- endpoint 和 fingerprint 必须在 Rust 原生可信 UI 中显示。
- challenge 一次性、有时限、绑定 endpoint 和连接尝试。
- changed key 默认拒绝。

### 8.3 AI/远程操作隔离

- AI 输出永远是不可信输入。
- 不执行 AI 返回的 shell、PowerShell、路径或 URL 字符串。
- capability 和参数使用封闭枚举与严格 grammar。
- 操作绑定 host/session/generation/endpoint/digest，并有 expiry。
- 生产变更必须经过原生策略与确认；proposal grant 只能消费一次。
- 会话断开、重连或 endpoint 编辑会撤销旧授权。

### 8.4 SFTP

- 所有句柄和票据绑定 session/generation/path/operation。
- 远程路径必须经过统一规范化和大小限制。
- 本地下载使用 `.part` 和原子替换，失败清理临时文件。
- 上传不得在竞态中覆盖既有目标。
- 符号链接和路径替换攻击必须 fail closed。

### 8.5 Provider 网络

- 固定 provider 使用固定官方 endpoint 和协议。
- HTTPS only；Ollama 仅 loopback。
- 验证每次 redirect；限制 DNS/IP、响应大小、超时、重试和并发。
- API Key 只发给绑定的合法 provider endpoint。
- 不默认继承可能泄漏凭据的系统代理行为，除非有明确、受控设计。

### 8.6 资源与 IPC

- 终端输出、AI stream、历史、SFTP 队列、审计和事件队列都必须有界。
- 所有 Tauri command 参数在 Rust 再校验。
- TypeScript 运行时校验原生事件，不只依赖类型声明。
- 忽略过期 generation 和未知 request/transfer ID。
- 不扩大 renderer 权限来绕过架构问题。

## 9. 最终安全工作（业务完成后进行）

按照用户要求，先完成全部业务闭环和真实 E2E，再进行最终扫描。但 P0/P1 开发期间仍必须遵守上面的安全不变量。

最终阶段：

1. 更新仓库威胁模型，覆盖真实 SSH、PTY、SFTP、AI provider、Tauri IPC、Windows keyring、本地恶意进程和服务端恶意输入。
2. 对整个仓库做标准安全扫描。
3. 对高风险区域做深度多轮扫描：proposal/executor、host key、SFTP、provider URL、凭据、事件/session generation。
4. 逐条验证发现，避免只根据模式匹配修复。
5. 修复已验证问题并做回归。
6. 做依赖漏洞扫描；该步骤需要联网获取当前 advisory，结果记录扫描日期。
7. 对 proposal parser、路径 grammar、provider URL policy、ANSI/event decoder 做 fuzz/property test。
8. 更新安全文档和发布风险结论。

发布阻断条件：

- 任一可导致跨主机操作、绕过原生确认、凭据外传、主机密钥绕过、任意命令执行或任意文件覆盖的问题未解决。
- 真实 E2E 不通过。
- Rust/前端完整门禁不通过。
- 关键文档仍把已存在的生产能力描述为 Demo-only，或反过来把未实现能力描述为可用。

## 10. 文档修订任务

以下文档已经落后于代码，仍声称没有真实 SSH 或没有执行器，需要在功能稳定后重写：

- `SECURITY.md`
- `docs/architecture/ai-execution-isolation.md`

同步更新：

- `README.md`
- `docs/DEVELOPMENT_PLAN.md`

文档必须准确描述：

- 当前真实可用的传输和认证方式。
- AI proposal 与原生批准链。
- 哪些能力只读、哪些可变更、哪些仍未实现。
- SFTP 覆盖限制。
- 端口转发是否为真正 relay。
- 已执行的测试、日期和未覆盖风险。

不要把 `.agy-worker-state`、历史 worker prompt 或旧模型的文字输出作为产品事实来源；以当前代码、测试和真实运行结果为准。

## 11. 主要文件导航

前端重点：

- `src/App.svelte`：工作区、标签、会话协调、连接/重连/关闭入口。
- `src/components/ConnectionManager.svelte`：主机表单、凭据、分组、连接动作。
- `src/components/TerminalPanel.svelte`：终端事件、适配器、输入和初始缓冲。
- `src/components/SftpPanel.svelte`：SFTP 状态、列表、操作和传输 UI。
- `src/components/AiAssistantPanel.svelte`：AI 会话、上下文、proposal 展示。
- `src/components/SettingsPanel.svelte` 或对应设置组件：provider/model 配置。
- `src/lib/terminalAdapter.ts`：xterm 适配与额外缓存。
- `src/lib/tauri.ts` 及类型/契约文件：前后端 IPC 边界。

Rust 重点：

- `src-tauri/src/ssh_service.rs` 及 SSH/session 相关模块：连接、PTY、事件和生命周期。
- `src-tauri/src/sftp*.rs`：SFTP 操作、票据、路径和传输。
- `src-tauri/src/proposal_envelope.rs`：AI proposal 解析和 capability。
- `src-tauri/src/operation*.rs` 或 broker/executor 相关模块：策略、确认、执行和审计。
- `src-tauri/src/ai*.rs` / provider 相关模块：provider 策略与流式请求。
- `src-tauri/src/storage*.rs`：配置、聊天、known hosts 和持久化。
- `src-tauri/src/port_forward*.rs`：当前仅部分占位的转发能力。
- `src-tauri/src/lib.rs` / `main.rs`：Tauri command 注册和应用状态。
- `src-tauri/capabilities/default.json`：renderer 权限，不得随意扩大。
- `src-tauri/tauri.conf.json`：CSP、bundle 和应用配置。

开始修改前请用 `rg --files` 和 `rg` 确认实际文件名；上面按当前职责列出，模块可能已拆分。

## 12. 强制质量门禁

每个里程碑至少运行：

```powershell
cargo test --locked --manifest-path D:\irain\shell_axon\src-tauri\Cargo.toml
cargo test --manifest-path D:\irain\shell_axon\src-tauri\Cargo.toml
cargo fmt --manifest-path D:\irain\shell_axon\src-tauri\Cargo.toml -- --check
cargo clippy --locked --manifest-path D:\irain\shell_axon\src-tauri\Cargo.toml --all-targets -- -D warnings
npm --prefix D:\irain\shell_axon run check
npm --prefix D:\irain\shell_axon test -- --run
npm --prefix D:\irain\shell_axon run build
```

还必须完成：

- `npm --prefix D:\irain\shell_axon run tauri:dev` 的原生运行验证。
- Playwright 或同等方式的 1024/1380/1440+ UI 截图回归与 console error 检查。
- 一次性真实 SSH/SFTP 服务端的系统测试。
- Windows 原生 keyring、OS dialog、安装包测试不能用浏览器 mock 代替。

任何测试失败都要修代码或解释真实阻断原因，不能通过删除断言、扩大权限、改成 Demo 或吞掉错误来“通过”。

## 13. 推荐实施顺序

### 里程碑 A：可靠真实连接

- P0-01 会话状态机。
- P0-02 终端显示与有界缓冲。
- P0-08 禁止启动自动连接。
- 真实 SSH 基础 E2E。

完成标准：用户点击连接后稳定看到真实 prompt，可交互、可断开、可重连，失败有明确原因。

### 里程碑 B：真实 SFTP

- P0-07 全部任务。
- SFTP 系统 E2E。

完成标准：对一次性服务器的文件操作全部真实可用，进度和错误可信，断线清理完成。

### 里程碑 C：可信 AI 助手

- P0-03 Demo 隔离。
- P0-04 真实上下文。
- P0-05 会话历史。
- P0-06 受控操作闭环。

完成标准：AI 能基于用户可见、净化后的真实上下文给建议；任何变更都经过 Rust 策略与原生确认，无跨主机污染。

### 里程碑 D：体验与扩展能力

- P1 模型配置、布局、分组、辅助工具、真正端口转发。

完成标准：所有可见功能都可用或明确受限，页面简洁，无假按钮和假状态。

### 里程碑 E：安全与发布

- 最终安全扫描、修复、文档更新、安装包、签名、干净机器测试。

完成标准：无发布阻断问题，完整测试证据可复查。

## 14. 明确禁止的捷径

- 不要把真实连接失败时自动切换成 Demo，并向用户显示绿色已连接。
- 不要为了让 AI “能执行”而直接把其文本写进 shell。
- 不要把用户密码临时写 JSON、localStorage、日志或环境变量。
- 不要自动接受 SSH host key 或 changed key。
- 不要为了文件操作给 renderer 开放通用文件系统权限。
- 不要允许任意 provider URL 后直接携带 API Key 请求。
- 不要把仅监听本地端口称为 SSH 隧道。
- 不要把静态 sample、硬编码日志或假进度当成功能完成。
- 不要隐藏错误、吞掉删除凭据失败或把失败状态显示为成功。
- 不要在用户生产服务器上做删除、覆盖、kill、restart 等测试。
- 不要假定浏览器测试能覆盖 Tauri 原生窗口、keyring、OS dialog、PTY 和 SSH 网络行为。

## 15. 最终 Definition of Done

项目进入可试用候选版本至少需要同时满足：

- 真实 SSH 连接、终端、断开、重连稳定。
- 密码和至少一种 key 认证在真实服务器通过；不支持的 agent 情况诚实报告。
- SFTP 核心操作和传输队列真实可用。
- AI 没有 Demo 污染，使用经过预览和净化的真实上下文。
- AI 不能绕过 proposal、Rust 策略和原生确认执行变更。
- 所有可见导航和按钮都有真实行为或清晰的禁用说明。
- 页面折叠、布局和模型设置符合原型的简洁目标。
- 全部质量门禁、真实 E2E、安全扫描及修复通过。
- 安全文档与实际代码一致。
- Windows 安装包可在干净机器安装、启动、升级和卸载。

在这些条件满足前，应继续称为开发/试用版本，而不是生产安全版本。
