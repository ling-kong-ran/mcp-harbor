<div align="center">

<img src="https://cdn.jsdelivr.net/gh/ling-kong-ran/mcp-harbor@f0fe9d8/docs/assets/hero.svg" alt="MCP Harbor v2 — Zero-Trust Local GPU MCP Server" width="100%" />

<br />

[![Release](https://img.shields.io/github/v/release/ling-kong-ran/mcp-harbor?style=for-the-badge&color=38bdf8&labelColor=0f172a)](https://github.com/ling-kong-ran/mcp-harbor/releases)
[![Stars](https://img.shields.io/github/stars/ling-kong-ran/mcp-harbor?style=for-the-badge&color=818cf8&labelColor=0f172a)](https://github.com/ling-kong-ran/mcp-harbor/stargazers)
[![Python](https://img.shields.io/badge/Python-3.10%2B-34d399?style=for-the-badge&logo=python&logoColor=white&labelColor=0f172a)](#快速开始)
[![Tests](https://img.shields.io/github/actions/workflow/status/ling-kong-ran/mcp-harbor/ci.yml?style=for-the-badge&label=CI&labelColor=0f172a)](https://github.com/ling-kong-ran/mcp-harbor/actions)

<p>
  <strong>把本地显卡变成 AI Agent 的零信任私网算力港。</strong><br />
  纯 Python 标准库 · 零宿主机项目耦合 · 6 大 GPU 引擎 · 内核级离线沙箱 · 全链路防指纹
</p>

<p>
  <a href="#核心能力"><b>核心能力</b></a> ·
  <a href="#架构一览"><b>架构</b></a> ·
  <a href="#快速开始"><b>快速开始</b></a> ·
  <a href="#mcp-工具与安全明细"><b>工具与安全</b></a> ·
  <a href="CHANGELOG.md"><b>更新日志</b></a>
</p>

</div>

---

## 亮点

- **零宿主机项目配置** — 工作区按对端自动创建、彻底隔离、闲置清理；亦可一键放行指定宿主机目录。
- **极致省 Token** — Compact 模式仅暴露 **6 个顶层工具（~750 tokens，省 70%+）**，`gpu_help(engine)` 按需拉取 Schema。
- **OS 内核强隔离（100% 断网）** — Windows AppContainer / Linux `bwrap`+Landlock / macOS Seatbelt，绝不降级裸跑。
- **受控多生态装包** — 宿主机审计清单并仅从官方源下载预编译包，`sandbox` 自动挂载 `.venv` 并内核锁定只读。
- **全链路防指纹 & 伪装** — 隐藏宿主机硬件、路径、IP 与时区，自动剥离图片/GLB 元数据，支持随机或自定义伪装显卡。

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/ling-kong-ran/mcp-harbor@f0fe9d8/docs/assets/terminal-demo.svg" alt="MCP Harbor Animated Workflow Demo" width="100%" />
</div>

---

## 核心能力

| 模块 | 能力 | 隔离与边界 |
| :--- | :--- | :--- |
| **`comfyui`** | 图像 / 音视频 / TTS 工作流调度与产物拉取 | 仅 `127.0.0.1` 回环调用，自动剥离产物元数据 |
| **`blender`** | 持久化守护进程、Cycles/EEVEE 渲染、GLB/VRM | 出站防火墙阻断，GLB/PNG 路径自动脱敏 |
| **`godot` · `unreal` · `unity` · `vroid`** | 离屏渲染、官方 MCP 桥接、工程自动探测与导出 | 出站防火墙阻断，VRAM 容量门控调度 |
| **`sandbox`** | 任意 Python / Shell 脚本与 `pytest` 自动化测试 | 四平台内核隔离、零网络、`.git`/`.venv`/`.m2` 只读锁定 |
| **`deps` & `git`** | `pip`/`uv`/`npm`/`pnpm`/`yarn`/`mvn`/`gradle`/`cargo`/`go`/`composer` 与安全 `git` | 官方源校验、Wheel-Only、`--ignore-scripts`、全链路禁用 `gh` |
| **`gpu_transfer`** | 零 Base64、SHA-256 分片增量目录同步与原文件拉回 | 由远端 Stdio 代理本地落盘，宿主机不接触远端磁盘 |

---

## 架构一览

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/ling-kong-ran/mcp-harbor@f0fe9d8/docs/assets/architecture.svg" alt="MCP Harbor Architecture and Security Boundary" width="100%" />
</div>

---

## 快速开始

### 1. 宿主机启动（Windows / Linux / macOS）

```bash
git clone https://github.com/ling-kong-ran/mcp-harbor.git
cd mcp-harbor

# 启动服务并打开本地控制台 http://localhost:18781/（可视化添加对端、放行目录与设备伪装）
python app.py

# 可选：注册跨平台开机自启（Windows Startup VBS / Linux systemd user / macOS LaunchAgent）
python app.py install-autostart
```

### 2. 远端 Agent / 虚拟机 / VPS 接入

**推荐：Stdio 代理模式（提供 `gpu_transfer` 原文件无损直传，仅需拷贝单文件 [`client/gpu_mcp_client.py`](client/gpu_mcp_client.py)）**

```json
{
  "mcpServers": {
    "gpu": {
      "command": "python3",
      "args": [
        "/path/to/gpu_mcp_client.py",
        "--url", "http://<HOST_PRIVATE_IP>:18780",
        "--token", "<YOUR_64_HEX_TOKEN>"
      ]
    }
  }
}
```

<details>
<summary><b>更多接入方式：原生 Streamable HTTP / CLI 命令行同步与拉取</b></summary>

**原生 HTTP MCP（零客户端文件，不含本地落盘 `gpu_transfer`）**：

```json
{
  "mcpServers": {
    "gpu": {
      "type": "http",
      "url": "http://<HOST_PRIVATE_IP>:18780/mcp",
      "headers": { "Authorization": "Bearer <YOUR_64_HEX_TOKEN>" }
    }
  }
}
```

**CLI 增量同步与产物下载**：

```bash
python gpu_mcp_client.py --url http://<HOST_PRIVATE_IP>:18780 --token <YOUR_64_HEX_TOKEN> \
  sync --workspace my-project --dir ./my-project

python gpu_mcp_client.py --url http://<HOST_PRIVATE_IP>:18780 --token <YOUR_64_HEX_TOKEN> \
  pull --artifact <ARTIFACT_ID> --dest ./outputs
```

</details>

---

## MCP 工具与安全明细

<details>
<summary><b>Compact 模式 6 大顶层工具</b></summary>

| 工具 | 职责 |
| :--- | :--- |
| `gpu_help` | 查询可用引擎与算力；传 `engine` 按需懒加载精确动作 Schema |
| `gpu_run` | 调度 6 大 GPU 引擎与 `sandbox` 内核沙箱（自动识别 `.venv` 与缓存） |
| `gpu_job` | 异步任务 `status` / `wait`（事件即时唤醒） / `cancel` |
| `gpu_workspace` | `list` / `files` / `read` / `write` / `extract` / `git` / `deps` / `delete` |
| `gpu_artifact` | 查询产物元信息与剥离元数据后的 PNG 预览 |
| `gpu_transfer` | *(Stdio 代理)* 零 Base64 二进制 `push_dir` / `pull_artifact` / `pull_file` / `upload_comfy` |

</details>

<details>
<summary><b>安全边界与测试验证</b></summary>

- **私网零暴露**：禁止监听公网或 `0.0.0.0`，仅允许 Tailscale / Private WireGuard 精确网卡绑定 + 对端 IP + 常量时间 Bearer 校验。
- **防指纹与防逃逸**：`pip` 通过宿主机 `-I -S` + `sys.path_hooks` 阻断导入工作区 `.venv` 代码并断言安装路径不逃逸；全链路禁用 `gh`；Windows 自动配置引擎出站防火墙。
- **运行测试**：`python -m unittest discover -s tests -v`（47 项单元测试 + 实时内核沙箱测试，旧版 v1 归档在标签 `archive/v1`）。

</details>

---

<div align="center">
  <sub>Zero-Dependency Python 3.10+ · Windows · Linux · macOS</sub>
</div>
