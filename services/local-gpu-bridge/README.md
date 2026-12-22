# Local GPU Bridge 1.14.0

Windows 私网 GPU 执行服务与 Linux Claude Code MCP 插件，也可作为内置模块接入 MCP Harbor 桌面端与 Web 控制台。

- [完整部署步骤](../../docs/gpu-bridge.md)
- [架构与权限边界](../../docs/architecture.md)
- [自启、升级、备份与移除](../../docs/operations.md)
- [Claude Desktop 远程接入](../../docs/claude-desktop-gpu.md)
- [VRoid Studio 接入](../../docs/vroid.md)
- [Tripo Studio 接入](../../docs/tripo.md)
- [Unity 接入](../../docs/unity.md)
- [项目压缩包异步解压](../../docs/project-archives.md)

服务源码位于本目录，远程插件在 `plugin/`，marketplace 清单位于 `.claude-plugin/`。只使用 Python 标准库，不需要 `pip` 安装第三方依赖。

## 核心能力与近期演进

- **唯一 Git 项目同步**：项目开发在 VPS，本机通过 `project_git` 同步渲染副本，不将 VPS 未提交文件自动上传，也不暴露通用 shell。
- **原生引擎与工作流**：支持 ComfyUI（已保存编辑器图自动发现 + API 图导入 + 可选 `cpu_threads` 限制与 7 天历史自动清理）、Godot（场景截图与项目 GDScript）、Blender（固定操作、VRM 扩展、视口截图、批处理与内联 `execute_code` 的 AST/项目写保护）、VRoid Studio（含 VRM 导出）、Tripo Studio（1.12+ 静态 4 工具 Schema）、Unity（`-automated` 无阻塞启动与 `unity_recover`）以及 Unreal Engine 5.8（1.14.0+，`unreal-local` 受管编辑器与官方 ModelContextProtocol 回环 HTTP 适配器，提供 `unreal_start` / `unreal_state` / `unreal_stop` / `unreal_tools` / `unreal_call` 并屏蔽高危宿主逃逸工具）。
- **通用断网测试（`project_run_tests`，1.13.0）**：支持对启用 `allow_tests` 的项目运行虚拟环境 `pytest`。使用独立 `python-local-gpu.exe` 副本，执行前强制校验 Windows 防火墙严格出站阻断（阻断公网及 Tailscale，仅允许回环）并启用单进程 Job Object（`ActiveProcessLimit=1`），输出经脱敏后返回摘要与报告产物。
- **多项目自适应调度与安全解压**：按 Windows 可用内存自动准入、同项目 FIFO 排队、常驻编辑器复用、`wait_native_job` 有限等待与 `extract_project_archive` 异步安全解压。

## 安装与提示

安装请使用仓库根目录的 `scripts/install-local-gpu.py` / `scripts/install-vps-gpu.py`（也可通过 MCP Harbor 桌面端「更新与同步」或 Web 端「VPS 同步与部署」将 `plugin/` 一键同步到 VPS），不要把示例地址当成真实配置直接运行。服务配置与 token 只保存在运行目录，不能提交 Git。

保存的 Hunyuan3D 2.1 编辑器工作流支持自定义图片上传控件，以及白模和多视图节点的种子控制控件；上传按钮和生成后种子策略不会误传为后端输入。图片输入可通过 MCP 上传替换。安装自定义节点后，需要等待 ComfyUI 队列空闲再重启 ComfyUI，已运行的进程不会自动加载新节点。桥接服务也需要加载更新后的解析器；无需重新授权 Toolkit 插件。

visualbruno 的 `ComfyUI-Hunyuan3d-2-1` 在新版 Diffusers 上可能因模型代码加载确认或 VAE 接口变化而失败。安装该官方节点及其官方模型后，可运行 `python scripts/patch-hunyuan-compat.py --comfy-dir "你的 ComfyUI 目录"`，空闲时重启 ComfyUI。此补丁允许该模型随附的自定义代码加载，改用 VAE 的切片/分块接口，并移除与该自定义管线直接调用 VAE 不兼容的 CPU offload hook，保持模型与输入在同一设备；不提供额外模型或安装缺失依赖。更新节点后可用相同命令重新检查；`--check` 只检查不修改。
