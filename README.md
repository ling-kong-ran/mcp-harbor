# MCP Harbor

[![三平台 CI](https://github.com/ling-kong-ran/mcp-harbor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ling-kong-ran/mcp-harbor/actions/workflows/ci.yml)

在 Windows、macOS 或 Linux 上运行统一 MCP 网关，让 Linux VPS 上的 Claude Code 通过 **Tailscale 私网**调用你选定的本机工具。MCP Harbor 提供**原生桌面端**和**本机 Web 控制台**（均支持浅色/深色主题），两者都可以独立于 Orca 使用，并能统一管理本机算力项目、外部 stdio MCP、并行下载、远端账号以及可选的 Orca Toolkit / Local GPU Bridge。

## 下载

从 [GitHub Releases](https://github.com/ling-kong-ran/mcp-harbor/releases/latest) 下载并解压对应的应用包，保留整个目录。签名清单为 [harbor.json](https://github.com/ling-kong-ran/mcp-harbor/releases/latest/download/harbor.json)。

| 平台 | 稳定版下载 | 启动方式 |
| --- | --- | --- |
| Windows x64 | [桌面版 ZIP](https://github.com/ling-kong-ran/mcp-harbor/releases/latest/download/mcp-harbor-Windows-x86_64.zip) | 双击 `MCP Harbor.exe` |
| macOS Apple Silicon | [桌面版 ZIP](https://github.com/ling-kong-ran/mcp-harbor/releases/latest/download/mcp-harbor-macOS-arm64.zip) | 将 `MCP Harbor.app` 拖入「应用程序」后打开 |
| Linux x64 | [桌面版 tar.gz](https://github.com/ling-kong-ran/mcp-harbor/releases/latest/download/mcp-harbor-Linux-x86_64.tar.gz) | 解压后在应用目录运行 `./"MCP Harbor"` |
| 跨平台 Web 版 | [Web 版 ZIP](https://github.com/ling-kong-ran/mcp-harbor/releases/latest/download/mcp-harbor-web.zip) | 需要 Python 3.10+，见下方 Web 控制台说明 |

桌面包包含 Python、Qt 和 SSH 依赖，需自行准备本机 MCP 服务及 Tailscale。CI 构建未经开发者证书签名或 Apple 公证，系统可能拦截。Linux 使用 Ubuntu 24.04 构建，需要图形会话和中文字体。

![MCP Harbor 桌面端的工具权限、参数结构检视与侧栏导航](docs/images/harbor-desktop.png)

## 桌面端控制台与第一次连接

桌面端内置 **6 个控制台页面**（`服务与工具`、`脱敏预览`、`一键部署`、`GPU 桥接`、`Orca 套件`、`更新与同步`），支持浅色/深色主题切换（`--theme light|dark`，配置保存于 `~/.private-mcp/ui-theme`）。

1. **连接本机服务**：在「服务与工具」选择可信的可执行程序（如 Python 解释器或 Node），参数框每行填写一个参数（路径含空格无需引号），点击「连接服务」读取工具列表；也可先点击「载入离线示例」体验授权流程。
2. **审查与授权工具**：默认关闭全部未授权工具。点击左侧任意工具行即可在右侧常驻「工具参数结构」面板只读检视 `inputSchema` 与声明属性；先在「脱敏预览」对比「仅摘要」和「过滤后正文」，再按需分配权限并点击「应用权限」。默认正文上限为 `4096 B`（支持 `512–32768 B`），规则与预算保存在 `~/.private-mcp/rules.json`，点击「全部关闭」立即撤销并清空。界面统计基于 UTF-8 紧凑 JSON 字节数，实际 token 数由模型决定。
3. **一键部署 VPS**：两端登录同一 Tailscale 网络。在「一键部署」选择 VPS 私网 IPv4，填写 SSH 管理用户和新运行账号，核对弹窗中的 SSH 主机指纹后确认。部署器创建锁定密码的专用普通用户，检查 `sudo`、附加用户组和 Tailscale 操作员权限，给 `/run/tailscale` 写入针对该用户的拒绝 ACL 与持久 systemd drop-in，并在普通账号下验证私网回连。权限检查不通过会立即停止。
4. **登录并保持运行**：在 VPS 管理终端运行生成的命令并完成 Claude Code 登录。保留 Harbor 运行，关闭应用或断开服务会停止私网监听。

**隐私边界**　远程接口仅绑定本机 Tailscale IPv4（默认 TCP `18779`），核验指定对端 IP 与独立 Bearer 令牌，不监听公网端口。工具名称、参数及获准结果对模型可见，正文过滤无法保证移除所有敏感或刻意编码的内容。请勿开放任意终端、任意文件读取或网络诊断工具。详见 [部署条件、系统改动及隐私边界](docs/private-mcp.md)。

## Web 控制台（统一 MCP 网关平台）

![MCP Harbor Web 控制台的统一工具权限与分段授权矩阵](docs/images/harbor-web.png)

Windows、macOS、Linux 可直接使用 Python 3.10+ 启动，无需 Orca 或 Node.js。首次在仓库根目录或解压目录执行（macOS/Linux 使用 `python3`）：

```sh
python app.py --setup
```

命令会在 `~/.private-mcp/` 下创建独立虚拟环境、安装 SSH 依赖，并在 `127.0.0.1` 随机端口打开本机 Web 控制台。支持 `--port <端口>`、`--no-open`、`--data-dir <目录>` 参数。

- **默认统一模式（不带 `--` 参数）**：自动启动统一单 Schema 注册中心（`services/mcp-gateway/registry.py`），内置 `gpu`（对外 MCP，22 个项目/测试/引擎/工作流工具）、`downloads`（本机直连）与 `accounts`（本机直连）三个进程内模块，并支持在界面中挂载第三方 stdio MCP 服务（保存于 `~/.private-mcp/servers.json`）。所有对外工具均按严格字典序输出（`<模块>__<工具名>`），且 Schema 字段有序，保持 LLM **Prompt Cache** 前缀稳定。
- **单服务直连模式**：如需代理单个自定义 stdio 服务，可运行 `python app.py -- 你的启动命令 参数`。

Web 控制台包含三大分区（均支持浅色/深色主题）：

| 分区 | 核心能力 | 暴露范围 |
| --- | --- | --- |
| **工具与权限** | 4 项 KPI 指标栏、「对外 MCP 权限」（分组/状态/关键字筛选、「仅开只读工具」/「当前列表全开摘要」、三档分段控制、侧边 Schema 抽屉、1024–32768 B 正文上限）与「脱敏预览沙箱」 | 仅已授权工具经 Tailscale 对外开放 |
| **配置与工作台** | **对外能力**：`项目工作区`（选目录自动识别 Git、Godot、Unity、Unreal、Blender、Python/Tests，热重载配置，一键配置 Windows 防火墙断网隔离）、`ComfyUI 工作流`（在线浏览、抽屉填参提交）、`外部 MCP 接入`（随时增删第三方 stdio 服务）。<br>**本机直连**：`并行下载`（经 Tailscale SSH/SFTP 浏览 VPS 文件、断点队列与 SHA-256 校验）、`远端账号`（巡检 VPS Claude 账号额度、一键切换或禁用） | 仅 `项目工作区`、`ComfyUI` 与已挂载外部 MCP 合并进对外 Schema；**并行下载与远端账号仅本机可用，绝不下发给远端 Agent** |
| **VPS 同步与部署** | 本机 Harbor 版本检查与「应用升级并重启」；共用 VPS 节点与 SSH 凭据切换「一键同步更新」（直推最新 Harbor 中继与 GPU MCP 插件到 VPS 并刷新 Claude 插件）和「新 VPS 首次部署」 | 仅限本机会话操作，远程监听端口强制拒绝访问 |

详见 [MCP Harbor 使用指南与隐私边界](docs/private-mcp.md)。

## 两层自动更新与直推 VPS 同步

| 对象 | 检查和安装方式 |
| --- | --- |
| **桌面应用与 Web 分发包** | 启动时及每 6 小时自动检查 GitHub 稳定发布，亦可在桌面端「更新与同步」或 Web 端「VPS 同步与部署」手动触发检查。先校验内置 Ed25519 公钥签名与对应平台 SHA-256，再隔离试启动（`--smoke-test`），通过后安装到 `~/.private-mcp/updates/` 并在空闲或点击「应用升级并重启」时切换。源码工作区只检测新版本，不覆盖代码。 |
| **VPS 上的 MCP 客户端适配器** | 首次请求及距上次检查满 6 小时后的下一次请求，通过已认证的 Tailscale 通道检查服务端提供的适配器修订版。仅接受签名有效的更高修订版并在受限账号下切换，VPS 无需访问 GitHub，也不会向模型输出更新信息。 |
| **本机直推 VPS 同步** | 在桌面端「更新与同步」或 Web 端「VPS 同步与部署 → 一键同步更新」中核实 SSH 主机指纹后，可直接从本机将最新 Harbor 中继（`relay.py` / `client_update.py`）和 Local GPU MCP 插件推送到 VPS，并自动对默认及 Orca 各 Claude profile 执行 `claude plugin update`，免手工登录 VPS。 |

设置环境变量 `MCP_HARBOR_UPDATES=0` 可关闭产品更新检查。旧版部署需用新版「一键部署」更新一次，才能启用适配器自动更新通道。详见 [验签、回退和发布流程](docs/updates.md)。

## 桌面端本地聚合与 Orca 插件管理

除了通用 MCP 网关功能，MCP Harbor 桌面端还提供两个本地聚合面板（仅经 `127.0.0.1` 白名单路由通信，不向浏览器或远端暴露本机管理令牌）：

- **GPU 桥接**：聚合本机 Local GPU Bridge（`127.0.0.1:18773`，后端 `hub.py` 亦支持无独立 18773 管理端口的内置托管模式），集中管理渲染并发上限、Windows 防火墙隔离检查、项目增改与 Git 拉取、Blender/Unity 启停、ComfyUI 工作流与近期原生任务。
- **Orca 套件（一键装插件 + 实时聚合）**：
  - **一键检测与安装插件**：启动支持插件系统的 Orca（Toolkit 要求 `>=1.4.337`）后自动检测本机 CLI、已安装版本与内置社区插件 [Orca Toolkit](plugins/toolkit/)（`local-tools.toolkit`）；自定义安装路径可手动选择 Orca CLI。点击「安装插件」或「升级插件」，核对内容指纹和本机执行/通知权限后确认，完成后自动复查版本。开发版和更高版本会保留，禁用或待重新授权时请在 Orca 插件设置中处理。
  - **实时聚合控制**：直接连接运行中的本机 Orca Toolkit（`127.0.0.1:18774`），统一查看与刷新远程 Claude 账号用量、切换当前账号，以及查看并一键暂停并行下载队列。

桌面端安装的是插件，Orca 主程序需提前安装。三平台 CI 使用模拟 CLI 验证安装流程，不覆盖所有 Orca 发行版和旧版 Windows 专用模块。

## 可选的 Orca 与 Windows GPU 工具集

**新手先看：[Claude Code 远程开发图文教程](docs/claude-code-guide.md)**，包含 Tailscale、VPS Orca 服务、工具集部署、日常使用、Git/GPU 流程和排错速查。

**新机器部署：[部署中心与独立安装助手](docs/deployment-center.md)**。Toolkit 1.4 系列新增统一部署入口，也可运行不依赖 Codex 的 Windows 独立包，或导出无凭据 Agent 部署包。当前为预览版；Git 加强隔离尚需系统权限与 Orca 会话兼容验收，不迁移现有项目。

### 一个插件，三个业务模块

在 Orca 中只需安装 [Orca Toolkit](plugins/toolkit/)，用 **Ctrl+Alt+T** 打开统一管理页 `http://127.0.0.1:18774/`。

| 模块 | 职责 | 管理方式 | 部署说明 |
| --- | --- | --- | --- |
| Accounts | 切换远程 Claude 账号、查看用量与重置时间 | Toolkit 本机账号页，通过已有远程连接切换 | [账号部署](docs/account-switcher.md) |
| Downloads | 并行下载、暂停续传、重试、SHA-256 校验 | Toolkit 内的下载页面；`Ctrl+Alt+D` | [下载模块](docs/parallel-download.md) |
| GPU | ComfyUI、Godot、Blender、VRoid、Tripo Studio、Unity、Unreal Engine 5.8、断网测试与 Git 渲染副本 | Toolkit 查看在线状态并打开本机 GPU 管理页；`Ctrl+Alt+G` | [GPU 部署](docs/gpu-bridge.md) |

Toolkit 统一管理模块入口、连接配置、启用状态与启动。账号凭据留在 VPS，GPU 服务留在 Windows，Claude MCP 插件留在 VPS；它们不是额外需要安装的 Orca UI 插件。首次安装和旧独立插件迁移见 **[Toolkit 部署与迁移](docs/toolkit.md)**。

### 后台组件与专项文档

- [Local GPU Bridge](services/local-gpu-bridge/)：Windows GPU 执行服务与 Linux Claude Code MCP 插件（ComfyUI、Godot、Blender、VRoid、Tripo、Unity、Unreal Engine 5.8、通用断网测试与归档解压）。
- [Claude Desktop GPU 接入](docs/claude-desktop-gpu.md)：Windows 官方桌面应用接入六组 GPU MCP 工具，只允许 Tailscale 对端。
- [VRoid Studio](docs/vroid.md)：角色预设、脸型体型、颜色、镜头、模型预览、VRM 导出和项目保存。
- [Tripo Studio](docs/tripo.md)：用自己的 Studio 会员账号（国内站或国际站）图生/文生 3D、重拓扑、贴图、绑骨和动画（1.12+ 静态 4 工具 Schema，Prompt Cache 稳定）；账号只留在本机。
- [Unity](docs/unity.md)：本机 Unity LTS 编辑器与官方 CLI/Pipeline 接入（1.10+ 默认 `-automated` 无阻塞启动与 `unity_recover` 局部恢复），VPS 开发、本机运行与视口截图。
- [多语言配音](docs/tts.md)：Qwen3 TTS 的中英文及其他语言参数、音色与排错。
- [项目压缩包异步解压](docs/project-archives.md)：通过 `extract_project_archive` 异步安全解压项目内 ZIP / TAR / gz / bz2 / xz / zst 素材包并校验 SHA-256。
- [可选旧账号面板/CLI](tools/account-switcher/)：Linux 普通用户服务；新版 Toolkit 与 Harbor 直接读取远程账号，无需部署该面板。
- [登录助手](tools/orca-startup/)：等待 Orca 打开，自动激活用户已审核启用的 Toolkit。
- [运维说明](docs/operations.md)：自启、备份、升级和移除。

### 环境与当前版本

- **当前版本**：MCP Harbor **1.1.0**、Orca Toolkit **1.4.3**、Local GPU Bridge / MCP **1.14.0**。旧独立插件已合并为 Toolkit 内部模块。
- **平台要求**：MCP Harbor 桌面端与 Web 版支持 Windows / macOS / Linux（Python **3.10+**）；完整 Local GPU Bridge / Orca Toolkit 后台模块面向 Windows 10/11 + Linux VPS（推荐 Ubuntu 22.04 / 24.04 或 Debian 12）。
- **依赖**：Windows Python **3.10+**（含 `pythonw.exe`，Zstandard 归档解压建议 Python 3.14+）、Node.js **18+**、Git；Linux Python **3.10+**、OpenSSL 3，GPU MCP 另需已登录的 Claude Code。
- **网络**：本机与 VPS 登录同一获授权的 Tailscale 网络。服务绑定私网/回环，不开公网端口。
- **渲染器与模型**：GPU 功能需自备本机 ComfyUI / Godot / Blender / Unity / Unreal Engine 5.8 / VRoid；工具不会自动下载模型、渲染器或运行不明安装包。

## GPU 工作流的数据、隔离与执行边界

- **通信与脱敏**：GPU 通道使用 Tailscale 加密传输、Bearer token 与来源地址白名单；本机管理页仅绑定 `127.0.0.1`。标准远程结果过滤公网地址、硬件/内存标识、本机路径与原始日志；下载产物使用接收 VPS 的时钟。
- **Git 唯一同步**：开发只在 VPS，本机项目是渲染副本。项目同步**只使用 Git**（VPS commit/push → 本机渲染前 fetch/reset → 执行/渲染 → 取回结果）。本机受跟踪改动直接丢弃，不创建项目同步备份，非冲突未跟踪产物保留。没有另一套上传同步入口，也不暴露通用 shell 工具。
- **通用断网测试（`project_run_tests`，1.13+）**：仅对已启用 `allow_tests` 的项目开放，支持 `pytest`（自动解析虚拟环境并创建基础解释器的独立 `python-local-gpu.exe` 副本）。运行前**强制校验 Windows 防火墙严格出站阻断**（同时阻断公网与 Tailscale，仅允许回环），以 **Windows 单进程 Job Object（`ActiveProcessLimit=1`）** 禁止派生子进程，隔离 `HOME`/`TEMP` 与 `TZ=UTC`，输出经脱敏后返回摘要与报告产物。
- **脚本与归档加固**：受管 Blender 内联 `execute_code` 启用 AST 检查（拦截 `subprocess`、`socket`、`ctypes`、`http` 等逃逸模块）与项目目录写保护；`extract_project_archive` 拒绝路径越界、链接、可执行文件和超限归档。
- **自适应多项目调度与恢复**：默认按 Windows 可用内存与系统提交余量自动控制并发、同项目 FIFO 排队、常驻编辑器复用、失败任务同 `request_id` 重试、`wait_native_job` 有限等待，以及 ComfyUI `cpu_threads` 限制与 7 天历史自动清理。
- **安全边界提醒**：执行项目 GDScript、Blender Python 或 `pytest` 仍具有本机用户读权限，不是完整文件系统沙箱；文本过滤无法阻止恶意代码主动编码或嵌入数据。只对可信项目开启脚本/测试权限。参见 [隐私与架构](docs/architecture.md)。

## 本地验证与打包

源码开发建议使用 Python 3.14 和 Node.js 22。激活独立虚拟环境后，在仓库根目录运行以下命令（macOS 和 Linux 将 `python` 换为 `python3`）：

```sh
python -m pip install -r desktop/requirements.txt
python desktop/harbor.py          # 启动桌面端
python app.py                     # 启动 Web 控制台
python scripts/ci.py              # 运行全套检查、单元测试、桌面试启动与 Web 打包验证
python scripts/build-desktop.py   # 构建原生桌面安装包到 dist/harbor/
python scripts/build-private-mcp.py  # 单独构建跨平台 Web 包到 dist/mcp-harbor-web.zip
```

[CI 工作流](.github/workflows/ci.yml) 在 Windows、macOS、Ubuntu 24.04 三个平台上运行 `scripts/ci.py` 与 `scripts/build-desktop.py`，覆盖源码静态检查、桌面/网关/部署/注册中心/聚合层测试、桌面离线试启动、Web 包构建试启动和原生打包验证；Windows 另跑完整 Local GPU Bridge 测试，Linux 另跑 Git Broker 集成测试。

如需分模块单独执行测试（Windows PowerShell 示例）：

```powershell
python scripts/check.py
python -m unittest discover -s desktop -q
python -m unittest discover -s services/mcp-gateway -q
python -m unittest discover -s services/deploy -q
python -m unittest discover -s scripts -q
python -m unittest discover -s services/local-gpu-bridge -q
python desktop/harbor.py --smoke-test
python tools/account-switcher/test_panel.py
python plugins/toolkit/modules/downloads/test_remote.py
node --test plugins/toolkit/test.cjs plugins/toolkit/test-accounts.cjs plugins/toolkit/test-directory-picker.cjs plugins/toolkit/test-remote-browser.cjs plugins/toolkit/modules/downloads/test.cjs plugins/toolkit/modules/downloads/test-settings.cjs tools/orca-startup/test-download-health.cjs tools/orca-startup/test-gpu-health.cjs
```

测试使用临时目录、临时 Git 仓库和模拟渲染器，不调用真实账号或公网模型服务。测试通过不代表目标电脑的显卡驱动、模型和防火墙已就绪，首次部署仍需按对应文档完成验收。

## 维护

部署、升级、备份与卸载见 [运维说明](docs/operations.md)。本仓库执行 Git 操作请使用 `python scripts/git-vps-time.py`（固定 UTC 进程时区，不改动本机系统时间）。不要提交 `*.local.json`、`connection.json`、`rules.json`、运行目录、OAuth 凭据、SSH 私钥、日志或渲染素材；`.gitignore` 与 `scripts/check.py` 已覆盖常见情况，但不能代替人工审查。
