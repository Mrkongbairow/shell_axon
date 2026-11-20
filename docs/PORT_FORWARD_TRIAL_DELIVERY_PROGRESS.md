# 端口转发持久化新版试用交付 — 2026-11-17

当前阶段：新版程序已完成离线构建、完整溯源与独立静态交付验收；窗口复测尚未执行。
本文件为构建后的新交付记录，不改写被冻结的构建输入、旧进度说明或原始失败记录。

- 程序：`D:\irain\shell_axon\output\trial-port-forward-20261117-01\shellaxon.exe`；23,049,728 字节。
- 程序 SHA256：`D8DF48A0056CC6DD3F9C56F771A43DF68C6855F0BB55B6E9B7CCFE73A42DF423`。
- 同目录交付 README.md、MANIFEST.json、SHA256SUMS.txt、shellaxon.pdb 与 resources/icon.ico，独立校验的文件集合恰为这六项。
- 冻结 197 项源码/配置，汇总指纹 `960A768A412F716BBBE86ABA6F76DAD18456C7E473F4B0C4190F785AC7E30894`；源码、工具与上一版六个交付文件的哈希均已独立复核。
- Vite 生产构建与 Rust 离线锁定 release 编译实际退出 0；PE 为 AMD64 / PE32+ / Windows GUI。复用前端 996 项（57 文件）及定向 75 项、原生 27 项回归证据，不宣称本次重新执行测试。Rust 编译仍有 unused/dead_code 警告。
- 第一次清理漏列 Cargo 在 deps 中生成的 EXE/PDB 副本，原流水线实际退出 1、删除 0 字节。失败记录完整保留，未改写为成功。
- AGY 后续仅将四个具体副本路径纳入逐一保留校验。四份缓存文件的长度与哈希分别匹配已保留的 EXE/PDB；Codex 使用新证据前缀完成受控清理与纯元数据收尾，没有重新编译或更改程序。
- 本轮已删除 6,523 个条目、2,245,241,027 逻辑字节（约 2.09 GiB）。删除目标严格为以下三个本轮目录，全部已不存在：

- `D:\irain\shell_axon\.agy-worker-state\port-forward-trial-delivery-20261117-01.cargo-target`
- `D:\irain\shell_axon\.agy-worker-state\port-forward-trial-delivery-20261117-01.fixtures`
- `D:\irain\shell_axon\dist`

所有源码、.git、依赖、既有程序/安装包/资源、源码备份（含 target/_t11_bak）、试用档案及原始/历史证据保留；未删除用户数据，未做全局缓存清理。

独立验收回执：`D:\irain\shell_axon\.agy-worker-state\port-forward-trial-delivery-20261117-01.codex-20261117T083553765563Z.codex-acceptance.json`。
原始成功构建证据与失败清理证据前缀：`D:\irain\shell_axon\.agy-worker-state\port-forward-trial-delivery-20261117-01.codex-20261117T081142006624Z`。
新清理与收尾证据前缀：`D:\irain\shell_axon\.agy-worker-state\port-forward-trial-delivery-20261117-01.codex-20261117T083553765563Z`。

本版包含转发配置保存及重启恢复、手动启动/停止，以及第七项 Nginx 检查片段。启动转发仍需用户明确操作；断线、重连和重启不自动启动。
后续待做：使用全新独立档案进行窗口复测。交付阶段未启动 EXE，未制作安装包，未连接真实 SSH/AI/Agent 或访问真实配置/凭据，未进行安全扫描。
试用启动示例见交付目录 README.md，本阶段未执行该示例。
