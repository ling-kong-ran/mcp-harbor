# MCP Harbor 使用指南

在本机运行统一 MCP 网关，在 Linux VPS 上用受限普通账号运行 Claude Code。网关在本机处理工具说明、调用结果和错误；只有经过授权的工具和脱敏/裁剪后的结果会通过 Tailscale 私网发给 VPS。独立入口无需安装 Orca、Node.js 或单独的 Local GPU Bridge 服务。

## 启动本机管理页

解压或克隆后在项目根目录打开终端。Windows 使用 Python 3.10+，macOS 和 Linux 可将下文的 `python` 换成 `python3`。需要 `venv` 和 `pip`。首次执行以下命令会在用户目录的 `~/.private-mcp/` 下创建独立 Python 环境并安装 SSH 依赖：

```sh
python app.py --setup
```

浏览器会自动打开 `127.0.0.1` 的随机端口（可用 `--port <端口>`、`--no-open`、`--data-dir <目录>` 自定义），界面支持浅色/深色主题切换，包含三个核心分区：

1. **工具与权限**：查看已授权工具、体积和脱敏节省统计，按模块/状态/关键字筛选，点击单行查看侧边 JSON Schema，为每个工具选择「关闭 / 仅摘要 / 过滤后正文」，或在「脱敏预览沙箱」离线测试过滤效果。
2. **配置与工作台**：
   - **对外 MCP 能力**（自动按固定字典序合并到统一对外 Schema，保持 LLM Prompt Cache 稳定）：
     - **项目工作区**：选择本地文件夹自动识别 Git、Godot、Unity、Unreal、Blender、Python/Tests，配置热重载生效；支持一键配置 Windows 防火墙断网隔离，以及开启通用断网测试 `gpu__project_run_tests`（`pytest`）。
     - **ComfyUI 工作流**：浏览本机工作流，填写参数并在抽屉中提交运行。
     - **外部 MCP 接入**：随时挂载或移除第三方标准 stdio MCP 服务（保存于 `~/.private-mcp/servers.json`），其工具以 `<服务ID>__<工具名>` 形式并入统一权限列表。
   - **本机直连管理（绝不下发给远端 Agent）**：
     - **并行下载**：本机通过 Tailscale SSH/SFTP 浏览 VPS 目录、拉取文件并校验 SHA-256。
     - **远端账号**：本机查看 VPS 上 Claude 账号额度并一键切换或禁用。
3. **VPS 同步与部署**：手动检查 Harbor 签名更新并安排重启，以及在「一键同步更新」和「新 VPS 首次部署」之间切换。

### 单服务直连模式

如果不使用默认内置注册中心，而是只代理某一个可信的 stdio MCP 服务，可以在 `--` 之后传入启动命令：

```sh
python app.py -- python /path/to/your_server.py
```

上游命令在本机以当前用户权限启动。请使用绝对路径和该服务所需的解释器，避免在命令行内写入凭据。网关支持逐行 JSON-RPC 的 stdio 服务，仅代理 `tools/list` 和 `tools/call`，不转发原始通知、资源、提示、图像或服务器反向请求。

## 新 VPS 首次部署与一键同步

VPS 需要 OpenSSL 3，用于独立验证适配器签名。桌面包和 Web 分发包默认检查产品更新，详见 [更新策略](https://github.com/ling-kong-ran/mcp-harbor/blob/main/docs/updates.md)。

### 首次部署

1. 本机和 VPS 登录同一 Tailscale 网络，在两端安装可用的 Tailscale CLI。VPS 要求常规 Linux 内核网络模式、`tailscale0`、systemd 管理的 `tailscaled`、Python 3.10+、`curl`、OpenSSH 和支持 ACL 的文件系统。推荐 Ubuntu 22.04 / 24.04 或 Debian 12。只允许管理机到 VPS 的 SSH 端口和 VPS 到管理机的 TCP `18779`，勿将端口开放到公网。
2. 在 Web 端进入「VPS 同步与部署 → 新 VPS 首次部署」（或在桌面端进入「一键部署」），选择 VPS 的 Tailscale IPv4，填写 SSH 管理员和新的普通用户名。读取 SSH 主机指纹后，通过云厂商控制台等独立可信渠道核实。管理员需为 `root` 或拥有免交互 `sudo`。可使用已有 SSH Agent、私钥或本次密码（密码不落盘）。核实并批准后执行部署。
3. 部署器创建锁定密码的独立账号和专用主组，对 UID、组成员、`sudo` 授权、已知额外提权配置及 Tailscale `OperatorUser` 进行检查。遇到未托管的同名账号、额外组、`sudo` 授权或无法核实的管理权限会停止。它不会给运行用户添加 SSH 密钥，也不会修改已有普通用户的权限。
4. 部署器必要时安装 `acl`，给 `/run/tailscale` 添加针对该用户的拒绝 ACL，并在 `/etc/systemd/system/tailscaled.service.d/60-private-mcp-<用户名>.conf` 写入启动时恢复 ACL 的规则。执行 `daemon-reload`，不重启 Tailscale。它以目标用户检查管理套接字必须明确返回权限拒绝，`tailscale status` 不能读取状态。需要保留 `setfacl` 和服务的 `RuntimeDirectory` 配置。
5. 适配器和客户端配置写入 `/opt/private-mcp/<用户名>/`。缺少 Claude Code 时在普通用户下运行官方 stable 安装器。最后以该用户经 Tailscale 回连并读取工具列表。使用页面返回的命令在 VPS 管理终端切换到该用户启动 Claude，自行完成官方登录。回连成功不代表 Claude 已登录。
6. 在本机「工具与权限」仅授权本次需要的工具，检查参数结构后点击「应用权限」。工具列表可能由客户端缓存，修改权限后请在 Claude 中重新连接 MCP。撤销立即影响后续调用，已经开始的操作仍可能执行完成。

### 本机直推同步更新

完成首次部署后，可在 Web 端「VPS 同步与部署 → 一键同步更新」（或桌面端「更新与同步」）中探测并核对 SSH 主机指纹，直接将本机最新的 Harbor 中继（`relay.py`、`client_update.py`、`tailnet.py`）和 Local GPU MCP 插件同步到 VPS，并自动为默认及 Orca 各 Claude profile 执行 `claude plugin update`，无需手动登录 VPS。

## 隐私和范围

- **默认拒绝与规则持久化**：所有未授权及新增工具默认关闭。已应用的工具授权和正文预算（`512–32768 B`，默认 `4096 B`）保存在 `~/.private-mcp/rules.json`，重启后自动恢复匹配工具的规则；随时点击「全部关闭」即可立即撤销并清空。首次只选「仅摘要」，只保留指定的状态、计数、任务 ID 等有限字段；必须读取正文时才选「过滤后正文」。结果超过预算会退回摘要，避免发送半截 JSON。统计按 UTF-8 紧凑 JSON 字节数计算，并非模型计费 token。
- **工具过滤与范围边界**：上游错误详情、诊断附件和通知不转发。工具名和必要的参数约束仍对 Claude 可见，含敏感信息的工具不要开放。内置的「并行下载」和「远端账号」仅限本机界面调用，永远不暴露到远端 MCP 列表。正文过滤识别常见 IPv4、IPv6、DNS、设备/内存信息、主机路径和凭据，但不能可靠识别任意编码、私有业务内容或故意伪装的数据。不要授权通用终端、任意文件读取或网络诊断工具。
- **断网测试与脚本隔离**：在项目工作区启用 `gpu__project_run_tests`（`pytest`）时，Windows 会使用独立的 `python-local-gpu.exe` 副本，要求通过严格出站防火墙阻断（仅保留回环，阻断公网及 Tailscale）并在单进程 Job Object（`ActiveProcessLimit=1`）内运行；未完成防火墙隔离时拒绝执行。它仍具备本机用户读权限，不是完整文件系统沙箱，仅对可信项目开启。
- **网络与凭据保护**：管理页只绑定 `127.0.0.1` 并校验 `Host`、`Origin` 与会话令牌；远程监听端口只绑定本机 Tailscale IPv4，核对指定对端与独立令牌，并拒绝所有本机管理与同步路由。客户端必须知道目标私网 IP。Tailscale 管理者、主机管理员和底层网络仍可能看到连接信息。运行账号能读取本账号的连接配置，须保护该账号。主机权限检查不涵盖所有自定义授权系统，也不限制 Claude 自身其他工具或互联网访问。
- **单对端与清理**：默认只保留一个对端。部署时会更新本机 `~/.private-mcp/connection.json` 及 VPS 的同名连接文件，请勿提交。如回连失败，核对 TCP `18779` 与操作系统防火墙后重试。重复部署仅支持本助手创建且 UID 匹配的账号。失败时可能已有部分系统变更，不自动删除账号或数据。
- **停止与卸载**：停止转发可点「全部关闭」并退出进程。永久移除前先撤销远程凭据，确认该用户不再运行相关进程。由管理员检查并清理对应的部署目录、systemd 配置及单用户 ACL，保留个人数据和其他用户的权限。
