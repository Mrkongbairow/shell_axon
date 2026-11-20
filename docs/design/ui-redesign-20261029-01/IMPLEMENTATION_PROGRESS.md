# Shellaxon UI 重构工程实施进展记录 (Phase 6 AI 助手抽屉紧凑呈现与安全守卫保全 - 故障恢复轮次)

> **当前任务标识**：`ui-redesign-ai-drawer-recovery-20261030-02` (父任务: `ui-redesign-ai-drawer-20261030-01`, 祖父任务: `ui-redesign-sftp-drawer-recovery-20261030-02`, 根任务: `ui-redesign-operation-review-20261030-03`)  
> **权威根目录**：`D:\irain\shell_axon`  
> **基准设计方案**：`docs/design/ui-redesign-20261029-01/README.md` 及画板 `preview.html` (右侧 AI 助手抽屉, 916-1080 行, 1827-1893 行, 2313-2335 行)  
> **实施阶段**：Phase 6 AI 助手抽屉紧凑呈现、操作收敛、真实提议守卫与状态层级收敛故障恢复 (Approved Dark-Slate/Teal Prototype Alignment - Recovery Round 1)

---

## 1. 阶段概述与交付内容 (Phase 6 Delivery & Recovery Summary)

依据核准的设计方案规范 (`docs/design/ui-redesign-20261029-01/README.md`) 及父任务审查核准结果，本轮聚焦于父任务 `ui-redesign-ai-drawer-20261030-01` 中暴露的六处测试桩与断言失败、空会话占位引导词客观化、以及窄屏 (280px) 下暂存日志审查状态与长路径换行展现的全面恢复。在绝对保证组件现有 `<script>` 逻辑字节完全一致（Byte-Identical SHA-256 `9CAED591852332EA7657D11A91705E1081C333EB64DA50BA50CF47AFB1BE8FE3`，字符数 49574 字符，实际 UTF-8 字节数 50554 字节）、Rust 原生能力、审批 Broker 与布局持久化绝对冻结的前提下，达成以下核心交付：

### 1.1 核心修复与呈现优化完成项

1. **六处新增契约测试失败根本性修复** (`src/__tests__/uiRedesignAiDrawer.test.ts`):
   - **桩数据一致性修复**：测试中此前 `mockHost.isDemo` 为 `undefined`（即 falsy），而 `mockSession.isDemo` 为 `true`，导致 `getConnectedSession` 依据行 226-233 判定为不匹配而拒绝返回会话，且 `stageLogContext` 依据行 1397-1412 严正拒绝演示会话暂存远端日志。现将远程主机/会话统一修正为生产环境真实桩 (`mockHost.isDemo = false`, `mockSession.isDemo = false`, `sessionId = 'sess-prod-01'`)，保持 ID、generation、status 与 isDemo 权威一致；原版生产环境校验与守卫逻辑保持完整冻结，未作任何弱化。
   - **Line 214 配置失效告警状态测试**：初次挂载时读取失败不属于显式刷新的过期/未同步状态。现通过先正常挂载、再显式调用公开 `reloadAiConfiguration` 并模拟失败，精确验证服务商状态栏呈现 `未验证 / 待同步` 标识、顶部刷新错误横幅展示以及关闭错误后持续暴露的配置未验证警示横幅。
   - **Line 360 终端输出上下文标签**：修复桩数据后，`connectedSession` 正常求值，上下文状态条准确呈现 `web-prod-01` 主机标签与 `终端输出`（带移除按钮）标签。
   - **Line 520 安全审查提议派发回调**：为 `mockMessageWithProposal.proposedOperation` 补齐权威类型元数据 `capabilityType: 'service_control'`，验证点击“安全审查”后触发 `onReviewOperation`，派发匹配的主机、会话、规范化命令、提议 ID 及权威防篡改摘要（digest），且对装饰提议不给予任何静默免审。
   - **Line 547 会话缺失错误文案断言**：断言对齐组件真实返回的权威错误文本 `未找到可用的活动会话，无法生成操作提议进行审查`，严禁猜测文案或篡改生产组件守卫代码。
   - **Line 607/654 暂存日志状态与发送按钮禁用守卫**：
     - 在挂载就绪后、暂存日志前，显式断言发送按钮处于就绪启用态 (`sendBtn.disabled === false`)；
     - 注入未审查日志快照后，严格断言发送按钮转为禁用锁定态 (`sendBtn.disabled === true`)；
     - 完整覆盖三态生命周期：公开暂存呈现 `待审查确认` (pending)；通过真实 `previewAiContext` 及点击弹窗内确认按钮流转至 `已审查确认` (confirmed)；通过超时快照权威流转至 `已过期` (expired)；点击移除按钮后状态条彻底清除。

2. **客观平静的空会话引导词** (`src/components/AiAssistantPanel.svelte`):
   - 原文案为 `AI 排障助手就绪`，在无会话记录且未发送时显示，但在配置刷新失败或会话未就绪时存在虚假承诺“就绪”的问题；
   - 现调整为客观中立的引导词 `<p class="empty-chat-title">开始排障对话</p>`，不宣称服务成功或组件就绪；
   - 新增测试用例验证在会话列表加载失败或配置异常时，空会话提示客观显示且不承诺就绪。

3. **280px 窄屏暂存日志审查状态与长路径可读性保全** (`src/components/AiAssistantPanel.svelte`):
   - 重构 `.staged-log-info` 布局，拆分为 `.staged-log-main`（图标与长路径）和 `.staged-log-meta`（时间、脱敏字节/行数、敏感项脱敏数、截断标识及审查状态徽标）；
   - 移除原有单行 `nowrap` + `overflow:hidden` 导致的尾部状态被裁切问题，采用弹性折行 (`flex-wrap: wrap`) 与字词断行 (`word-break: break-all; overflow-wrap: anywhere;`)，确保关键的“待审查确认 / 已审查确认 / 已过期”状态在 280px 窄宽下清晰完整可见，不收折进不可访问的省略号；
   - 错误横幅信息 `.error-msg` 支持自动折行；输入框常驻底栏 `.panel-footer` 具备内部滚动支持 (`max-height: 48%; overflow-y: auto`)，确保长文本错误不挤出底部发送区域；
   - `</aside>` 之后的上下文管理弹窗全部标记、禁用条件与控制逻辑保持绝对冻结。

4. **真实交互契约与环境清理保全** (`src/__tests__/uiRedesignAiDrawer.test.ts`):
   - **会话操作原生折叠**：在测试清空与删除会话前，真实点击 `<summary>` 展开 `<details>` 折叠层，验证单纯切换折叠层触发 0 次 RPC 调用与 0 状态突变；顶栏操作菜单移除多余的 `role="menu"` 假性无障碍声明；
   - **剪贴板泄露防护**：在复制命令测试中，保存 `navigator.clipboard` 的原始属性描述符并在 `finally` 块中严格恢复（初始不存在时执行属性删除），杜绝全局对象污染；
   - **异步生命周期清理**：`afterEach` 中严格 `await` 卸载所有挂载实例，处理并清空全部未决 Promise (`Promise.allSettled`)，重置 Mock 与 DOM 树，若卸载抛错则真实向上冒泡，不引入多余测试框架。

---

## 2. 变更文件与修改清单 (Source Change Inventory)

| 文件路径 | 变更性质 | 变更说明 |
| :--- | :--- | :--- |
| `src/components/AiAssistantPanel.svelte` | 呈现与样式修复 | 空会话引导词替换为客观中立的“开始排障对话”；收敛折叠层无障碍标记；暂存日志结构重构为 main/meta 分组折行；CSS 强化 280px 窄屏状态可见性与错误信息换行；`<script>` 绝对冻结（Byte-Identical SHA-256 `9CAED591852332EA7657D11A91705E1081C333EB64DA50BA50CF47AFB1BE8FE3`） |
| `src/__tests__/uiRedesignAiDrawer.test.ts` | 新增组件测试与修复 | 修复主机/会话 isDemo 一致性桩；真实覆盖 3 态日志审查生命周期与就绪前后禁用守卫；真实展开 details 测试会话操作；保护 clipboard 描述符；增加异常下空态引导测试；测试用例扩充至 23 项高覆盖率真实契约测试 |
| `.agy-orchestration/ui-redesign-ai-drawer-recovery-20261030-02.verify.ps1` | 新建核验脚本 | Phase 6 恢复轮次专属流水线脚本，独占新建日志/收据，默认并发执行全量套件 (`npm run check` + `npm test -- --reporter=verbose`) |
| `docs/design/ui-redesign-20261029-01/IMPLEMENTATION_PROGRESS.md` | 文档事实更新 | 详实记录父任务运行事实、独立复查事实、六项测试修复、空态与布局优化及零删除资产保全事实 |

---

## 3. 历史基线与核验客观事实 (Verification Facts & History)

### 3.1 运行记录、父任务阻断与恢复事实 (Run History & Exact Diagnostic Facts)

- **父任务状态客观记录 (`ui-redesign-ai-drawer-20261030-01`)**:
  - **云端调度中断**：父任务包装层因 API stream idle timeout (5m0s, context deadline exceeded) 退出，退出码 4，stderr 0 字节，非 Quota 耗尽；
  - **工人端记录事实**：尝试 1 类型检查捕获 8 处类型错误；尝试 2 捕获 1 处类型错误（`temperature` 属性）；工人随后在源码中移除了 `temperature` 字段，但未执行全量 Vitest 测试；
  - **Codex 独立当前复查事实**：独立执行类型检查获得 0 错误 0 警告；执行 5 个聚焦 AI 测试套件（139 测试用例）获得 133 项通过、6 项失败，失败全部集中在新增测试 `src/__tests__/uiRedesignAiDrawer.test.ts` 中；历史选中的 4 个现有 AI 套件全部顺利通过。新测试文件实际包含 22 个测试用例（非原报告的 17 项）。

- **本轮恢复修复客观结果与运行记录 (`ui-redesign-ai-drawer-recovery-20261030-02`)**:
  - **恢复轮次首次运行 (Attempt 1)**: `AiAssistantPanel.svelte` `<script>` 字节一致性通过（SHA-256 `9CAED591852332EA7657D11A91705E1081C333EB64DA50BA50CF47AFB1BE8FE3`）；Gate 1 捕获 1 项测试桩属性遗漏（`previewAiContext` mock 中缺少 `totalCleanBytes`）；Attempt 1 原始日志与收据完整保存在 `.check.log`, `.verification.log`, `.verification-receipt.json` 中。
  - **精准修正与单次合规重试 (Attempt 2)**: 在 `uiRedesignAiDrawer.test.ts:705` 补充 `totalCleanBytes: 1500`，严格恪守单次合规重试准则，执行唯一一次全量恢复重试（`-AttemptSuffix attempt-2`）。
  - **Gate 1 (Svelte/TypeScript Check)**: `npm.cmd run check` 0 错误 0 警告通过；
  - **聚焦验证 (Focused Vitest Suites)**:
    - `uiRedesignAiDrawer.test.ts`: **23 passed (23)** (包含 1 项新增的异常状态下诚实空态测试，无跳过/删除用例)；
    - 5 大 AI 聚焦套件 (`uiRedesignAiDrawer`, `aiAssistant`, `aiHostScope`, `aiConfigLiveSync`, `remoteLogAiContext`): **140 passed (140)** 全部通过；
  - **全量基线预期**: 历史全量 774 项 + 新增 23 项 = 797 项测试（基线 >= 796），42 个测试文件。

- **现有二进制与桌面验收状态 (Historical Binaries Frozen & Source-Only Status)**:
  - 交付试运行包: `output/trial-20261027-01/shellaxon.exe` (SHA-256 `A0A9DEAE43483A9434AB247FF877923B09AC83ACFF15B5D6106F3EDC12816CFF`，为历史旧交付包，不含本次重构);
  - 历史发布构建产物: `src-tauri/target/release/shellaxon.exe` (SHA-256 `66C18E212BB8EA1481FAEF5BE564C7E015902EE9366F4C23648FA19338142CA9`，保持冻结未修改);
  - 源码与二进制保持纯源码态核验，新 UI 设计未打包进旧 EXE，桌面真实物理几何尺寸与焦点接受度待后续桌面阶段验收。不提供无条件的绝对服务/同意/UI 就绪承诺或代表 Codex 的预先验收声明。

---

## 4. 零文件删除与资产保留保证 (Asset Preservation)

依据 `AGENTS.md` 约束：
- 删除白名单：空 (`delete_allowlist: []`)
- 已删除文件数：0 (`deleted_paths: []`)
- 已删除字节数：0 (`deleted_bytes: 0`)
- 用户数据删除：无 (`user_data_deleted: false`)
- 真实构建/删除执行：无 (`real_build_or_deletion_executed: false`)
- 完整保留历史设计文件（`preview.html`, `workspace.svg`, `settings.svg`, `README.md`）、旧构建产物与源码备份 (`src-tauri/target/_t11_bak`) 及前序任务全部测试证据日志。

---

## 5. 后续演进阶段计划 (Pending Phases)

待 Phase 6 AI 抽屉紧凑重塑恢复通过 Codex 独立评审核准后，按规划推进：
1. **快捷键与全局检索契约解耦 (Separately Scoped Shortcut/Search Decoupling)**:
   - 独立规划全局调色板按键路由，确保终端聚焦时按键独占直通 PTY，不劫持 Vim/Tmux 终端内快捷键。
2. **桌面端原生构建与端到端视觉验收 (Desktop Build & Real Visual Acceptance)**:
   - 在合规授权与桌面运行环境下打包新版本二进制，开展多分辨率桌面环境下的真实视觉与交互验收。

---

## 6. 终端快捷键路由守卫与死键提示收敛实施记录 (Terminal Shortcut Origin Guard & Dead Hint Removal)

> **当前任务标识**：`ui-redesign-terminal-shortcut-guard-20261030-01` (父任务: `ui-redesign-shortcut-readiness-audit-20261030-01`, 祖父任务: `ui-redesign-ai-drawer-recovery-20261030-02`, 根任务: `ui-redesign-operation-review-20261030-03`)  
> **权威根目录**：`D:\irain\shell_axon`  
> **任务目标**：修复顶栏全局快捷键无视事件来源导致演示终端及模拟终端冒泡事件劫持 AI 输入焦点的缺陷，保护终端焦点与传输；移除终端面板中未接入实现的死键 `<kbd class="shortcut">Ctrl J</kbd>`；纠正真实 xterm 事件传播声明。

### 6.1 真实 xterm 事件传播证据纠正与应用级防线校准 (Primary Source Evidence & Calibration)
1. **真实 xterm.js 传播真相纠正**：
   - 经审查项目实际安装的 `@xterm/xterm` 源码：
     - `node_modules/@xterm/xterm/src/browser/Terminal.ts` 行 1074-1079：常规 Ctrl 按键处理在派发终端输入数据后，显式调用 `cancel(event, true)`；
     - 行 1307-1313：`cancel(event, true)` 同时执行 `event.preventDefault()` 与 `event.stopPropagation()`；
     - `common/input/Keyboard.ts` 行 332-334：将 Ctrl+A..Z 映射为标准 C0 控制字符（Ctrl+K 为 `0x0B`，Ctrl+J 为 `0x0A`）。
   - **校准结论**：此前关于“真实 xterm 始终冒泡 Ctrl+K 并导致活动 SSH 会话焦点失窃”的断言不成立。真实 xterm 在安装库层面对常规 Ctrl 按键已有完备的取消与冒泡阻止机制。
2. **真实系统缺口定位**：
   - 真正的风险缺口在于 `TopBar.svelte` 行 54-61 的顶层全局监听未检查事件来源及状态：
     - 演示终端 inline 输入框（`.terminal-inline-input`）产生的原生 DOM 键盘事件；
     - 模拟终端屏幕（`.xterm-mock-screen`）；
     - 未被终端拦截或由浏览器默认行为冒泡的终端事件；
   - 上述事件冒泡至 `window` 时，会导致顶栏无条件执行 `preventDefault()` 并将焦点强行转移至顶栏 AI 提问框（`searchInput?.focus()`）。
   - 本次实施通过在应用顶层补充来源与状态守卫，在完全不改动 xterm/adapter/PTY 字节传输和快捷键映射的前提下，收敛该缺口。

### 6.2 核心代码变更清单 (Fixes Implemented)
1. **顶栏快捷键来源与状态守卫 (`src/components/TopBar.svelte`)**：
   - `handleShortcut` 的 Ctrl/Meta+K 分支增加前置忽略守卫：
     - `event.defaultPrevented` 为真时直接忽略并返回；
     - 输入法合成状态（`event.isComposing`、`event.keyCode === 229`、`event.key === 'Process'`）直接忽略并返回；
     - 终端来源检测（`isTerminalOrigin(event)`）为真时直接忽略并返回；
   - 终端标记检测包含：`.xterm-host-container`, `.xterm-session-layer`, `.xterm-helper-textarea`, `.xterm-mock-screen`, `.terminal-inline-input`；
   - 安全检查 `event.composedPath()` 与 `event.target`；针对 `window`/`document` 等非 Element 目标，显式回退检查 `document.activeElement`；
   - 严格避免宽泛匹配 `.terminal-panel` 或 `.terminal-pane`，确保终端面板底部的 AI 提问框（`input-ai-terminal-prompt`）不被误判为终端来源；
   - 忽略终端事件时不调用 `preventDefault()` 或 `stopPropagation()`，不合成/重发 PTY 字节，不注册捕获监听器，不重映射按键修饰符，不添加全局 Ctrl+J 处理器；
   - 保留普通非终端环境下的 Ctrl+K / Meta+K 聚焦 AI 提问框行为，绝不自动提交查询；Escape 布局菜单关闭逻辑保持完全不变。
2. **终端面板移除死键提示 (`src/components/TerminalPanel.svelte`)**：
   - 移除底部命令生成提示栏中的死键标记 `<kbd class="shortcut">Ctrl J</kbd>`；
   - 移除由此变为孤立的 `.shortcut` 样式规则，防止 Svelte 编译器产生未使用 CSS 选择器警告；
   - **`TerminalPanel.svelte` `<script>` 逻辑 100% 字节冻结**（SHA-256: `D9638C7CE4079DCC4B47EF3739158EA6B87B2F9D4FCB2B1E41EA9573E8C0AD29` 保持绝对一致）；
   - 保留真实的 AI 输入、表单提交、Enter 键行为、手动预填、渲染与传输能力。
3. **新增权威路由测试套件 (`src/__tests__/terminalShortcutRouting.test.ts`)**：
   - 12 项高质量契约与行为测试，覆盖真实现实终端 DOM 结构、事件冒泡、IME 忽略、默认阻止忽略、非终端聚焦、终端内 AI 输入排他性、Escape 行为与冒泡回归对比；
   - 诚实阐述合成事件测试范围，不虚假声称为真实 PTY/xterm 字节证明；
   - 严谨的生命周期清理：严格 `await` 卸载所有挂载实例，清理 DOM 树与 Mock，结算全部异步微任务。
4. **专属核验流水线 (`.agy-orchestration/ui-redesign-terminal-shortcut-guard-20261030-01.verify.ps1`)**：
   - 包含 TerminalPanel 与 AiAssistantPanel 双 `<script>` SHA-256 完整性守卫；
   - 独占新建日志与核验证据收据，遵循零删除资产约束。
5. **资产保留与零文件删除**：
   - 删除白名单保持为空（`delete_allowlist: []`），删除文件数 0，删除字节数 0；
   - 严格保留现有交付包 `output/trial-20261027-01/shellaxon.exe`、发布产物 `src-tauri/target/release/shellaxon.exe`、备份源码 `src-tauri/target/_t11_bak` 及历史设计文档。

---

## 7. AI 提示词展开生命周期与首测试加载恢复实施记录 (AI Prompt Reveal Lifecycle & Entry Points Test Recovery)

> **当前任务标识**：`ui-redesign-terminal-shortcut-test-recovery-20261030-02` (父任务: `ui-redesign-terminal-shortcut-guard-20261030-01`)  
> **权威根目录**：`D:\irain\shell_axon`  
> **任务目标**：定位并最小化修复 `src/__tests__/aiPromptReveal.test.ts` 首测试 5000ms 超时缺陷；保持所有生产代码与快捷键实现完全冻结；严格保证 9 项原有行为断言、真实挂载与生命周期异步卸载收敛。

### 7.1 现象观察与根因证明 (Observation vs Inference)
1. **真实观测证据 (Observations)**：
   - 里程碑诊断日志（`.agy-worker-state/ui-redesign-terminal-shortcut-test-recovery-20261030-02.milestone-diagnostic.log`）：
     - 测试 1（`reveals the panel and dispatches a prompt submitted from the top search box`）中，动态 `import('../App.svelte')` 单项耗时达 **2556.5ms - 2617.6ms**，占测试总耗时（2746ms）的 93% 以上；`mount` 耗时 83.8ms，`flushAll` 耗时 48.9ms；
     - 测试 2-9 中，由于 Vite/Node 模块缓存已建立，动态 `import` 耗时均降为 `<0.1ms`；
     - 在父任务并发运行 5 个测试套件时，CPU 转换负载增高，动态编译解析整棵组件树的时间膨胀至 5069ms，直接超出 Vitest 默认的 5000ms 单用例断言预算；
     - 原测试用例未 `await unmount(component)`，且缺少 `try ... finally` 保护，断言异常或超时会导致挂载残留，`<svelte:window>` 事件监听器跨用例泄漏。
2. **推断与归因 (Inference)**：
   - 测试超时并非由业务死锁、异步轮询或 DOM 不可见导致，而是由于在单测试用例执行计时器内部动态加载尚未编译的重量级根组件 `App.svelte` 引起；
   - 将 `App` 导入提升至模块顶级（`import App from '../App.svelte'`），可使 Vite 模块转换与解析在测试套件载入阶段完成，不再挤占单测试断言预算；
   - 追踪 `activeComponent` 并在 `try ... finally` 与 `afterEach` 中严格 `await unmount(...)`，可杜绝任何异步副作用及全局监听器残留。

### 7.2 核心测试修复清单 (Fixes Implemented)
1. **模块级组件加载 (`src/__tests__/aiPromptReveal.test.ts`)**：
   - 引入静态顶级导入 `import App from '../App.svelte'`；
   - 移除 `mountApp()` 内部的动态 `import`，单用例每次依然执行全新独立的 `mount(App, { target })` 真实挂载；
   - 首用例执行耗时从 2759ms / 5069ms 骤降至 **214ms**。
2. **严密的生命周期卸载与异常清理**：
   - 在各测试作用域维护 `activeComponent` 引用；
   - 9 项测试用例全部包裹 `try { ... } finally { await unmount(component); ... }`，确保断言失败时必然触发卸载；
   - `afterEach` 增加前置 `await unmount(activeComponent)` 保底与微任务结算，确保全局 DOM、`<svelte:window>` 监听器与异步任务彻底重置。
3. **保留 100% 原始断言语义**：
   - 完整保留 9 项行为测试：顶栏输入框提问、终端内 AI 输入框提问、不引发 SFTP 面板副作用、隐藏状态报错解释触发、可见状态顶栏提问（单次）、可见状态终端提问（单次）、可见状态报错解释（单次）、卸载/重挂载不重复派发、关闭面板清理未消费队列；
   - 保持真实表单提交 `submitThrough` 与真实面板切换交互，不增加全局超时，不降低并行度，不使用 Mock App。

### 7.3 生产与历史代码冻结边界保持 (Frozen Boundaries)
- 生产代码 100% 冻结：`TopBar.svelte`, `TerminalPanel.svelte`, `AiAssistantPanel.svelte`, `App.svelte`, 所有 Rust 后端与配置均未作任何改动；
- SHA-256 完整性：`TerminalPanel.svelte` `<script>` (`D9638C7CE4079DCC4B47EF3739158EA6B87B2F9D4FCB2B1E41EA9573E8C0AD29`) 与 `AiAssistantPanel.svelte` `<script>` (`9CAED591852332EA7657D11A91705E1081C333EB64DA50BA50CF47AFB1BE8FE3`) 严格守卫；
- 零文件删除：`delete_allowlist: []`，删除文件数 0，删除字节数 0。

---

## 8. 顶栏主机空态与 SFTP 引导呈现优化实施记录 (Header & SFTP Empty State Polish)

> **当前任务标识**：`ui-redesign-empty-state-polish-20261102-01` (父任务: `ui-redesign-isolated-window-launch-recovery-20261102-02`)  
> **权威根目录**：`D:\irain\shell_axon`  
> **任务目标**：修复桌面实际隔离审查中发现的两处呈现缺陷：(1) 移除 `HostTabBar.svelte` 无活动主机时冗余重复渲染的“未选择主机”标记；(2) 在 `SftpPanel.svelte` 中为无活动主机与未就绪状态补充诚实引导提示，防止无主机时穿透为空白表格，且杜绝将未连接状态虚假宣称为“目录为空”。  
> **冻结边界**：两组件 `<script>` 逻辑 100% 字节冻结（`HostTabBar.svelte` SHA256: `4E8FBADA1E8D96E6FBB9C647749891AE328E1088FE13776F569F8836A006852F`，`SftpPanel.svelte` SHA256: `8509A8B1E3FA78200BF6E9994AF770D357FB75B640606D2FC3E446C1F0ADF0D0`）；TopBar 快捷键守卫、终端、AI 助手、原生 Rust 及打包二进制保持绝对冻结。

### 8.1 核心修复清单 (Fixes Implemented)
1. **顶栏主机空态胶囊标签去重 (`src/components/HostTabBar.svelte`)**：
   - 移除无活动主机分支内冗余的 `<span class="endpoint-specs">未选择主机</span>`；
   - 保留 `<span class="status-badge badge-idle" title="未选择主机" data-testid="subbar-status-badge">未选择主机</span>`，在胶囊内仅渲染一次且完整保留无障碍空闲语义；
   - 样式增加 `.endpoint-capsule.idle { justify-content: center; }`，确保空态下居中呈现；活动端点、会话生命周期与交互处理逻辑完全不变。
2. **SFTP 面板无主机与未就绪诚实状态引导 (`src/components/SftpPanel.svelte`)**：
   - 在状态链现有 `error > notice > loading` 优先级后，利用现有 `activeHostId` 与 `sftpReady` 补充：
     - `!activeHostId`: 呈现诚实的无主机引导 `<div class="tool-status-box empty" data-testid="sftp-no-host">尚未选择主机 / 请从「主机」中选择并连接服务器后浏览文件</div>`；
     - `!sftpReady`: 呈现诚实的等待 SSH 就绪引导 `<div class="tool-status-box notice" data-testid="sftp-unready">等待 SSH 连接就绪后浏览文件…</div>`（绝不覆盖既有的断开/连接 notice）；
     - `isActionTargetValid && sftpFiles.length === 0`: 维持仅在真实确认且有效的目标目录下宣称 `<div class="tool-status-box empty" data-testid="sftp-empty-dir">当前目录为空</div>`；
   - 未引入任何新 RPC、回调、自动连接或导航行为；传输队列及全部禁用表达式保持字节一致。
3. **针对性回归与契约验证 (`src/__tests__/uiRedesignWorkspace.test.ts` & `src/__tests__/uiRedesignSftpDrawer.test.ts`)**：
   - `uiRedesignWorkspace.test.ts`: 新增无活动主机下 `HostTabBar` 胶囊单一呈现、无冗余 `.endpoint-specs` 及重连按钮禁用验证；
   - `uiRedesignSftpDrawer.test.ts`: 新增无主机与未就绪状态下诚实引导、杜绝虚假宣称“目录为空”及 0 次意外 RPC 派发验证；
   - 严谨的生命周期与 DOM 清理，保留全部 809 项历史用例。

### 8.2 资产保留、零删除与状态声明 (Preservation & Verification Facts)
- **零文件删除**：`delete_allowlist: []`，已删除文件数 0，已删除字节数 0，无任何构建产物生成；
- **旧版程序冻结**：保留 `output/trial-20261027-01/shellaxon.exe` 与 `src-tauri/target/release/shellaxon.exe`，不作热重载或未经授权的二进制打包；
- **验收状态**：本任务为纯源码态文案与呈现微调；前序桌面基础检查及最小窗口/真实服务验收仍处于挂起待后续桌面统一阶段验收状态，不提供越权的绝对 UI 就绪或代表 Codex 的预先验收声明。


