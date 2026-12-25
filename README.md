# GPU MCP v2 (`orca-tools`)

纯底层算力服务形态的单进程 GPU MCP 守护进程，面向 **Win11 隔离虚拟机（WireGuard / Host-Only 私网）** 与 **Linux VPS（Tailscale 私网）**。

**核心设计原则**：
- **宿主机不存业务项目代码、无需预先登记项目**：宿主机只提供安全可靠的底层 GPU/引擎服务。所有工作区均在服务端受管目录 `<data_dir>/workspaces/<peer_id>/<workspace_id>/` 下按需自动创建、按对端彻底隔离，闲置自动清理。
- **任意工作区均可自由调用全部 7 大引擎，同时极致节省 Token**：默认 `compact` 渐进发现模式仅暴露 **5~6 个极简顶层工具（~750~930 tokens，相比平铺 28 个工具省 70%+ Token）**，通过 `gpu_help(engine)` 按需拉取单个引擎参数结构，不用到的引擎绝不占上下文。
- **纯增量文件直传（零 Git、零 Base64 Token 浪费）**：单文件跨平台客户端 `client/gpu_mcp_client.py` 走 SHA-256 去重分片二进制直传，自动保留 `.godot`/`Intermediate`/`Library` 引擎缓存，自动探测子目录中的 `.uproject` / `project.godot` / Unity 工程。

> 旧版 v1 代码完整归档在本地 Git 标签 `archive/v1`。

## 6 大 GPU 引擎 + 跨平台内核沙箱

- **6 大 GPU 引擎**：`comfyui`（图像/音视频/TTS 工作流） · `unreal`（UE 5.8 官方 MCP） · `godot`（GPU 截图 + GDScript） · `blender`（Cycles/EEVEE 渲染 + GLB/OBJ/VRM + Python） · `unity`（托管编辑器 + CLI MCP） · `vroid`（角色编辑 + VRM 导出）
- **跨平台内核沙箱（`sandbox`）**：在服务端放行的目录（按需自动创建的临时工作区，或管理员显式放行的 `allowed_dirs`）内运行任意 Python / Shell 脚本并传输文件，由操作系统内核强制限制目录访问与完全断网（绝不降级裸跑）：
  - **Windows 10/11**：原生 **AppContainer（零网络能力 + 每工作区独立 SID NTFS ACL）+ Windows Job Object**
  - **Linux**：**bubblewrap (`bwrap --unshare-all --hostname ...`)**（含 NVIDIA 设备节点支持），无 `bwrap` 时自动降级为纯 stdlib **`unshare(CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWUTS)` + Linux Landlock LSM**
  - **macOS**：内置 **`/usr/bin/sandbox-exec`（Seatbelt）**
- **全链路设备指纹保护与随机/自定义伪装（`device_profile`）**：自动收集宿主机真实指纹（区域版显卡如 `RTX 5090 D`、GPU UUID、MachineGuid、Windows SID、CPU、MAC、主机名、用户名、路径、IP 与本地时区）进入内存脱敏库，并在 MCP 响应、日志、文件下载（含 PNG/JPEG/WebP/GLB 元数据剥离）及沙箱运行时（Python PEP 578 `addaudithook` + `torch.cuda`/`pynvml` 伪装 + PowerShell `ConstrainedLanguage` + `nvidia-smi` Shim）全链路隔离，支持在 Admin UI 中**一键随机**或**自定义伪装设备**（如将 `RTX 5090 D` 伪装为国际版 `NVIDIA GeForce RTX 5090`）。

## 顶层 MCP 工具（默认 Compact 模式）

| 工具 | 职责 |
| --- | --- |
| `gpu_help` | 查引擎可用性与容量；传入 `engine` 按需懒加载该引擎的精确动作与参数 Schema |
| `gpu_run` | 统一执行 6 大 GPU 引擎与 `sandbox` 任意动作（工作区按需自动创建，也支持服务端放行目录） |
| `gpu_job` | 异步任务 `status` / `wait`（事件即时唤醒，最长 60s） / `cancel` |
| `gpu_workspace` | 管理服务端临时工作区与放行目录：`list` / `files` / `read` / `write` / `extract` / `delete` |
| `gpu_artifact` | 查产物元信息与剥离元数据后的 PNG 内联预览 |
| `gpu_transfer` *(客户端)* | 零 Base64 二进制流式 `push_dir` / `pull_artifact` / `pull_file` / `upload_comfy` |

## 快速开始

### 1. 宿主机（Windows / Linux / macOS）

```powershell
# 可选：从旧版 LocalGpuBridge/config.json 只读导入底层引擎路径与 ComfyUI 设置（不导入宿主机项目）
python app.py import-v1

# 添加对端（例如 Win11 隔离虚拟机 WireGuard 10.203.73.1 <-> 10.203.73.2）
python app.py add-peer --id win11-vm --peer-ip 10.203.73.2 --listen-ip 10.203.73.1 --type private_wg --allow-scripts

# 启动宿主机服务（自动打开 http://127.0.0.1:18781/ 轻量管理页；Windows 下自动触发引擎出站防火墙隔离）
python app.py

# 开启跨平台开机自启（Windows Startup 无窗口 VBS / Linux systemd user / macOS LaunchAgent）
python app.py install-autostart
```

### 2. Win11 隔离虚拟机 / Linux VPS 接入

仅需拷贝单文件 `client/gpu_mcp_client.py`（纯 Python 标准库，零依赖）。

```json
{
  "mcpServers": {
    "gpu": {
      "command": "python",
      "args": [
        "C:/tools/gpu_mcp_client.py",
        "--url", "http://10.203.73.1:18780",
        "--token", "<your-64-hex-token>"
      ]
    }
  }
}
```

命令行也可直接增量推送任意本地工程目录或拉取产物（服务端自动创建工作区）：

```powershell
python gpu_mcp_client.py --url http://10.203.73.1:18780 --token <token> sync --workspace my-game --dir C:\work\my-game
python gpu_mcp_client.py --url http://10.203.73.1:18780 --token <token> pull --artifact <artifact_id> --dest C:\work\outputs
```

## 运行测试

```powershell
python -m unittest discover -s tests -v
```
