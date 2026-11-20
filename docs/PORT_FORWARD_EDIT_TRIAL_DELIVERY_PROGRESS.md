# 端口转发编辑试用程序交付 — 2026-11-18

当前阶段：包含已保存转发配置编辑功能的新版程序已完成离线构建与独立静态交付验收；桌面窗口复测尚未执行。
本文件新增交付事实，不改写已冻结的构建输入、旧进度说明或历史原始记录。

- 程序：`D:\irain\shell_axon\output\trial-port-forward-edit-20261118-01\shellaxon.exe`；23,049,728 字节。
- EXE SHA256：`E0106C4D2F6CB890A016B7846441E9F7101A6ED8475AA66843611E5A0E2A9746`。
- 交付目录：`D:\irain\shell_axon\output\trial-port-forward-edit-20261118-01`；文件集合为 MANIFEST.json, README.md, SHA256SUMS.txt, resources/icon.ico, shellaxon.exe, shellaxon.pdb。
- 本版新增已保存转发配置编辑，可修改本地端口、远端目标和描述，保持原规则 ID 与所有者不变。需先停止规则再编辑；保存失败保留草稿，保存中关闭编辑器不会撤销已经发出的保存请求。保存、重启恢复配置和手动启动/停止/删除行为继续保留，不自动启动转发。
- Vite 生产构建与 Rust 离线锁定 release 编译实际退出码均为 0；程序静态格式为 AMD64 / PE32+ / Windows GUI。
- 冻结并独立核对 200 项源码、测试、配置与文档；汇总指纹 `E140D2CB99CA2F2244C0433E0C92C6EEEB0073146A64C7E8CC71A85FFC3792C8`。完整清单、算法、工具指纹及原始证据哈希见交付 MANIFEST.json。
- 复用已核实的前端默认并行 1008 项（58 文件）、87 项定向回归及原生 27 项范围回归；本次打包未重新运行这些测试。Rust 原有 unused/dead_code 等编译警告不视为零警告。
- 构建产物的四个可能程序候选路径（release 与 release/deps 的 EXE/PDB）在清理前分别核对保留副本长度与哈希；独立验收核实每个实际生成的候选均有唯一来源证明。
- 本轮仅清理 6,523 个自有构建/临时条目、2,245,324,337 逻辑字节（约 2.09 GiB）；三个固定目标均已不存在：

- `D:\irain\shell_axon\.agy-worker-state\port-forward-edit-trial-delivery-20261118-01.cargo-target`
- `D:\irain\shell_axon\.agy-worker-state\port-forward-edit-trial-delivery-20261118-01.fixtures`
- `D:\irain\shell_axon\dist`

源码、.git、依赖、旧版程序/安装包/资源、全部源码备份（包括 target/_t11_bak）、试用档案及原始历史证据保留；没有删除用户数据或全局缓存。

独立验收回执：`D:\irain\shell_axon\.agy-worker-state\port-forward-edit-trial-delivery-20261118-01.codex-20261118T023803917288Z.codex-acceptance.json`。
原始构建/保留/清理证据前缀：`D:\irain\shell_axon\.agy-worker-state\port-forward-edit-trial-delivery-20261118-01.codex-20261118T023803917288Z`。
前端生产产物的新编辑入口静态证据：`D:\irain\shell_axon\.agy-worker-state\port-forward-edit-trial-build-execution-20261118-03.frontend-payload.json`。

本阶段未启动新版 EXE，未制作安装包，未连接真实 SSH/SFTP、AI 或 Agent，未访问真实配置/凭据，未进行安全扫描。后续待做：使用全新独立档案完成桌面窗口复测。
