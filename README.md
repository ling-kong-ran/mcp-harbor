<div align="center">

<img src="https://cdn.jsdelivr.net/gh/ling-kong-ran/mcp-harbor@main/docs/assets/hero.svg?v=2" alt="MCP Harbor v2 — Zero-Trust Local GPU MCP Server" width="100%" />

<br />

[![Release](https://img.shields.io/github/v/release/ling-kong-ran/mcp-harbor?style=for-the-badge&color=38bdf8&labelColor=0f172a)](https://github.com/ling-kong-ran/mcp-harbor/releases)
[![Stars](https://img.shields.io/github/stars/ling-kong-ran/mcp-harbor?style=for-the-badge&color=818cf8&labelColor=0f172a)](https://github.com/ling-kong-ran/mcp-harbor/stargazers)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20Zero--Deps-34d399?style=for-the-badge&logo=python&logoColor=white&labelColor=0f172a)](#快速开始)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-fbbf24?style=for-the-badge&labelColor=0f172a)](#安全架构与内核隔离)
[![CI](https://img.shields.io/github/actions/workflow/status/ling-kong-ran/mcp-harbor/ci.yml?style=for-the-badge&label=Tests&labelColor=0f172a)](https://github.com/ling-kong-ran/mcp-harbor/actions)

<p>
  <a href="#架构与隔离链路"><b>架构原理</b></a> ·
  <a href="#6-大-gpu-引擎--内核沙箱"><b>核心能力</b></a> ·
  <a href="#多生态安全依赖安装"><b>多生态装包</b></a> ·
  <a href="#安全架构与内核隔离"><b>安全与防指纹</b></a> ·
  <a href="#快速开始"><b>快速开始</b></a> ·
  <a href="#mcp-工具清单"><b>MCP 工具</b></a>
</p>

</div>

---

## 为什么选择 MCP Harbor？

**MCP Harbor（v2）** 是一个**纯 Python 标准库、零第三方运行依赖**的单进程 GPU MCP 守护进程，专为 **隔离虚拟机 / 远端 VPS 上的 AI Coding Agent**（Claude Code、Cursor、Codex 等）安全调用宿主机本地显卡算力与测试环境而打造：

| 核心特性 | 传统远程桥接方案 | **MCP Harbor v2** |
| :--- | :--- | :--- |
| **宿主机项目耦合** | 必须在宿主机预先登记/维护业务代码 | **零宿主机项目配置**：工作区按对端按需自动创建、自动隔离、闲置自动清理（亦支持管理员显式放行目录） |
| **LLM 上下文消耗** | 平铺暴露 25~40 个工具，占数千 Token | **Compact 渐进发现模式**：仅暴露 **5~6 个顶层工具（~750 tokens，省 70%+）**，通过 `gpu_help(engine)` 按需拉取 Schema |
| **脚本与测试隔离** | 宿主机裸跑或仅靠黑名单字符串过滤 | **操作系统内核级强隔离（100% 断网）**：Windows AppContainer / Linux `bwrap`+Landlock / macOS Seatbelt，绝不降级裸跑 |
| **依赖安装体验** | 离线沙箱无法装包，放开网络又会 RCE | **受控多生态装包器**：宿主机侧严格审计清单/锁文件、仅允许官方源与预编译 Wheel / `--ignore-scripts`，沙箱内自动识别 `.venv` 与只读锁定 |
| **隐私与指纹保护** | 宿主机路径、显卡型号、IP、时区直接透传 | **全链路脱敏 + 随机/自定义设备伪装**：可一键将区域版显卡伪装为国际版型号，剥离 PNG/JPEG/WebP/GLB 元数据 |
| **文件传输效率** | 走 Base64 塞进对话，慢且爆上下文 | **零 Base64 二进制增量直传**：单文件跨平台客户端 SHA-256 去重分片同步，自动保留 `.godot`/`Intermediate`/`Library` 缓存 |

> 旧版 v1 代码完整归档于 Git 标签 `archive/v1`。

---

## 动态工作流一览

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/ling-kong-ran/mcp-harbor@main/docs/assets/terminal-demo.svg?v=2" alt="MCP Harbor Animated Workflow Demo" width="100%" />
</div>

---

## 架构与隔离链路

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/ling-kong-ran/mcp-harbor@main/docs/assets/architecture.svg?v=2" alt="MCP Harbor Architecture and Security Boundary" width="100%" />
</div>

---

## 6 大 GPU 引擎 + 内核沙箱

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🎨 6 大底层 GPU 引擎</h3>
      <ul>
        <li><b><code>comfyui</code></b> — 图像 / 音视频 / TTS 工作流队列、轮询与产物回传</li>
        <li><b><code>unreal</code></b> — Unreal Engine 5 官方 MCP 桥接与工程自动探测</li>
        <li><b><code>godot</code></b> — GPU 离屏截图、场景校验与受控 GDScript 执行</li>
        <li><b><code>blender</code></b> — 持久化守护进程、Cycles/EEVEE 渲染、GLB/OBJ/VRM 转换</li>
        <li><b><code>unity</code></b> — 托管编辑器生命周期与 Unity CLI MCP 集成</li>
        <li><b><code>vroid</code></b> — 角色编辑与 VRM 导出链路</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🔒 跨平台内核沙箱 (<code>sandbox</code>)</h3>
      <ul>
        <li><b>Windows 10/11</b> — 原生 <b>AppContainer</b>（零网络能力 + 每工作区独立 SID NTFS ACL）+ Windows Job Object</li>
        <li><b>Linux</b> — <b><code>bubblewrap</code></b>（<code>--unshare-all</code>，支持 NVIDIA 设备节点）；无 <code>bwrap</code> 时自动降级为纯 stdlib <code>unshare</code> + <b>Linux Landlock LSM</b></li>
        <li><b>macOS</b> — 内置 <code>/usr/bin/sandbox-exec</code>（<b>Seatbelt</b>）</li>
        <li><b>自动运行时联动</b> — 沙箱内自动审计并挂载工作区 <code>.venv</code>、Node、<code>.m2</code>、<code>.cargo-cache</code>、<code>.gomodcache</code>，且内核级锁定 <code>.git</code> / <code>.venv</code> / <code>.m2</code> 只读</li>
      </ul>
    </td>
  </tr>
</table>

---

## 多生态安全依赖安装

沙箱进程本身始终保持 **100% 离线**；当工作区需要拉取第三方依赖时，通过 `gpu_workspace(action="deps")` 由宿主机受控执行：

| 生态 | 支持命令 | 内置安全防线 |
| :--- | :--- | :--- |
| **Python (`pip` / `uv`)** | `py -3.11 -m venv .venv` · `pip install/uninstall/list/show/check` · `uv venv/pip/sync` | 强制 `--only-binary=:all:` / `--no-build`（禁止 `setup.py` RCE）；宿主机可信解释器 `-I -S` + `sys.path_hooks` 彻底阻断导入工作区 `.venv` 代码；严格校验 `requirements*.txt` / `pyproject.toml` / `uv.lock` 仅限 PyPI；剥离 `pyvenv.cfg` 宿主机路径 |
| **Node.js** | `npm` · `pnpm` · `yarn` (`install`/`ci`/`add`/`remove`/`ls`) | 强制 `--ignore-scripts` 与 `COREPACK_ENABLE_NETWORK=0`；封禁 `.npmrc`/`.yarn*`/`pnpm-workspace.yaml`/`*pnpmfile*`；审计 `package.json` 及全部锁文件仅限官方镜像域名 |
| **Maven / Gradle** | `mvn dependency:resolve\|go-offline\|get` · `gradle fetch <坐标\|--catalog>` | Maven 锁定官方插件版本 + 封禁 `.mvn/*`/XXE/`<extensions>`/`<modules>`/非 Central 源；Gradle 纯 HTTPS 从 Maven Central 下载至 `.m2/repository`（不执行宿主机 `build.gradle`） |
| **Rust / Go / PHP** | `cargo fetch` · `go mod download` · `composer install\|require\|remove\|show` | Cargo 审计 `Cargo.toml`/workspace members/`Cargo.lock` 仅限 crates.io 并封禁 `.cargo`；Go 强制 `GOWORK=off`；Composer 强制 `--no-scripts` 并封禁自定义仓库 |
| **安全 Git 同步** | `gpu_workspace(action="git")`（所有安全 `git` 子命令） | 封禁 `.git/config` 投毒、命令缩写 RCE 与 raw URL；全链路（`deps` / `git` / `sandbox`）**绝对禁止 `gh`（GitHub CLI）** |

---

## 安全架构与内核隔离

- **零公网暴露**：拒绝监听 `0.0.0.0` 或公网地址，仅允许私网隧道（Tailscale / Private WireGuard / Host-Only）精确网卡绑定，按对端 IP + 常量时间 Bearer Token 双重校验。
- **全链路设备防指纹与伪装 (`device_profile`)**：
  - 自动采集宿主机真实硬件指纹（区域版显卡型号、GPU UUID、MachineGuid、Windows SID、CPU、MAC、主机名、用户名、路径、私网 IP、本地时区）进入内存脱敏库。
  - 覆盖 MCP JSON 响应、日志、文件下载（自动剥离 PNG/JPEG/WebP/GLB 元数据）以及沙箱运行时（Python PEP 578 `addaudithook` + `torch.cuda`/`pynvml` 伪装 + PowerShell `ConstrainedLanguage` + `nvidia-smi` Shim）。
  - 支持在本地管理页中**一键随机生成**或**自定义伪装设备**（例如统一对外呈现国际版显卡规格与 UTC 时区）。
- **引擎出站隔离 & 显存调度**：Windows 自动为桌面引擎配置出站防火墙规则；内置 VRAM/RAM 容量门控与任务幂等重试。

---

## 快速开始

### 1. 宿主机部署（Windows / Linux / macOS）

```bash
git clone https://github.com/ling-kong-ran/mcp-harbor.git
cd mcp-harbor

# 添加一个私网对端（将占位符替换为你的实际私网隧道地址）
python app.py add-peer \
  --id my-peer \
  --peer-ip <PEER_PRIVATE_IP> \
  --listen-ip <HOST_PRIVATE_IP> \
  --type private_wg \
  --allow-scripts

# 启动守护进程（自动打开本地管理页 http://localhost:18781/）
python app.py

# 可选：开启跨平台开机自启（Windows Startup 无窗口 VBS / Linux systemd user / macOS LaunchAgent）
python app.py install-autostart
```

> 也可以直接运行 `python app.py`，在本地管理页 `http://localhost:18781/` 中可视化配置对端、放行目录、设备伪装配置与一键复制 MCP 接入 JSON。

### 2. 远端 Agent / 虚拟机 / VPS 接入

**方式 A：原生 Streamable HTTP MCP（推荐，零客户端文件）**

```json
{
  "mcpServers": {
    "gpu": {
      "type": "http",
      "url": "http://<HOST_PRIVATE_IP>:18780/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_64_HEX_TOKEN>"
      }
    }
  }
}
```

**方式 B：跨平台 Stdio 代理 + 二进制增量同步客户端**

仅需拷贝单文件 [`client/gpu_mcp_client.py`](client/gpu_mcp_client.py)（纯 Python 标准库，零依赖）：

```json
{
  "mcpServers": {
    "gpu": {
      "command": "python",
      "args": [
        "/path/to/gpu_mcp_client.py",
        "--url", "http://<HOST_PRIVATE_IP>:18780",
        "--token", "<YOUR_64_HEX_TOKEN>"
      ]
    }
  }
}
```

命令行直传目录或拉取产物（服务端自动按需创建隔离工作区）：

```bash
python gpu_mcp_client.py --url http://<HOST_PRIVATE_IP>:18780 --token <YOUR_64_HEX_TOKEN> \
  sync --workspace my-project --dir ./my-project

python gpu_mcp_client.py --url http://<HOST_PRIVATE_IP>:18780 --token <YOUR_64_HEX_TOKEN> \
  pull --artifact <ARTIFACT_ID> --dest ./outputs
```

---

## MCP 工具清单

<details open>
<summary><b>展开查看默认 Compact 模式顶层工具（仅 5~6 个工具，极省 Token）</b></summary>

| 工具 | 职责 |
| :--- | :--- |
| `gpu_help` | 查询引擎可用性与算力容量；传入 `engine` 按需懒加载该引擎的完整动作与参数 Schema |
| `gpu_run` | 统一调度 6 大 GPU 引擎与 `sandbox` 内核沙箱（自动识别工作区 `.venv` 与缓存） |
| `gpu_job` | 异步任务 `status` / `wait`（事件即时唤醒，最长 60s） / `cancel` |
| `gpu_workspace` | 管理临时工作区与放行目录：`list` / `files` / `read` / `write` / `extract` / `git` / `deps` / `delete` |
| `gpu_artifact` | 查询产物元信息与已剥离元数据的 PNG 内联预览 |
| `gpu_transfer` *(Stdio 客户端)* | 零 Base64 二进制流式 `push_dir` / `pull_artifact` / `pull_file` / `upload_comfy` |

</details>

<details>
<summary><b>展开查看开发与测试命令</b></summary>

```bash
# 运行完整安全、隐私、内核沙箱与多生态依赖回归测试套件
python -m unittest discover -s tests -v
```

```mermaid
flowchart LR
  A["Remote Agent (VM / VPS)"] -->|"Private Tunnel + Bearer"| B["GPU MCP v2 Gateway"]
  B -->|"Privacy Redact + Persona"| C{"Dispatcher"}
  C -->|"Firewall Isolated"| D["6 GPU Engines"]
  C -->|"100% Offline Kernel Lock"| E["OS Kernel Sandbox"]
  C -->|"Manifest & Lockfile Audit"| F["Hardened Deps & Safe Git"]
```

</details>

---

<div align="center">
  <sub>Built with pure Python stdlib · Zero third-party runtime dependencies · <a href="CHANGELOG.md">Changelog</a></sub>
</div>
