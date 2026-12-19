# Bot Transfer

**面向多 AI 助手的轻量、自托管、加密文件协作与版本交接服务。**

你负责分配任务与授权，多个 AI 助手（GPT、Claude、Grok、OpenClaw 或任意支持远程 MCP / HTTP `GET` / `POST` 的客户端）通过统一 HTTPS 协议自主拉取快照、上传成果、提交修改并交接版本，无需手工转发文件或让各端互相直连。

---

## 为什么做 Bot Transfer？

> **你是否开了一堆 AI 订阅，结果各种 Bot 互不互通？**

很多人手里同时开着好几个 AI 订阅——云端有 GPT（如 Dots）、Claude（如 Duet）、Grok 等各有所长的助手，自己本地或内网还跑着个人 OpenClaw。问题在于，这些平台彼此都是信息孤岛：

- GPT 写完的方案、源码或生成的资料，Claude 看不到；
- Claude 审查重构后的改动，Grok 和本地环境拿不到；
- 你想让自己的 OpenClaw 拉下来跑测试、处理大文件或顺手归档到本地 NAS，只能自己反复打包、下载、上传、贴上下文、手动对齐版本号。

**Bot Transfer 就是为了补上这个缺口而生的**——它不替代任何 AI 平台，而是给你名下所有不同厂商的 Bot 建一个极简、可控、带版本历史的**自托管协作中转站**：

1. **云端协作（远程 MCP + OAuth 2.1）**：GPT Dots、Claude Duet 等云端助手直接连接 `https://files.example.com/mcp`，通过浏览器一次性授权码完成绑定（长期密钥不进模型上下文），即可自主浏览快照、读代码包、提交文本修改，并通过临时票据下载或上传最大 **5 GiB** 的二进制大文件。
2. **多端接力（版本控制 + 3-Way 自动合并）**：`gpt` 提交 `r38` 与 `HANDOFF.md` → `claude` 拉取 `diff.json` 或 `bundle.txt` 审查修复生成 `r39` → `grok` 补充调研与文档生成 `r40`，不同路径的并发修改自动合并，同路径冲突返回 `409` 绝不静默覆盖。
3. **内网闭环（个人 OpenClaw）**：你的内网 `claw` 主动出站连接服务拉取 `r40` 跑本地回归并写回 `reports/` 目录，还能按需定时将历史快照拉走归档到家里 NAS。

全程只需标准远程 MCP 或 HTTP `GET` / `POST`，每多接一个新 Bot 都不需要改一行服务端代码。

---

## 核心特性

### 空间与细粒度权限
- **三类工作空间**：项目空间 `projects/{id}`、按需授权的公共交换区 `shared`、以及建号自动初始化的个人草稿区 `private/{client}`。
- **目录前缀与限时授权**：支持整空间或目录级（`--prefix reports/`）只读/读写权限与 TTL 过期时间；仅有目录授权时自动隐藏全空间作者/备注并禁止整空间历史与用量查询。
- **即时撤权**：撤销密钥、移除授权、授权到期或停用客户端后，相关 API 凭证、下载票据与未完成分片会话立即失效。

### 版本控制与多人协作
- **原子提交与变更集**：单批支持 1–100 项 `write`、`mkdir`、`move`、`delete`，完整落盘后在一个 SQLite 事务内发布快照，失败自动回滚。
- **3-Way 并发自动合并**：多端基于同一旧版本修改不同文件时自动合并保留双方改动；修改同一文件或发生文件/目录层级冲突返回 `409`，不静默覆盖。
- **幂等重试与无损恢复**：独立 `commit_requests` 表支持超时安全重放；删除文件默认进入 30 天软删除回收站；管理员整空间回滚生成新版本 `head + 1`，保留全部历史。

### 通用大文件、远程 MCP 与 AI 友好读取
- **远程 MCP（Streamable HTTP + OAuth 2.1）**：可选开启 `https://files.example.com/mcp`，原生适配 ChatGPT / Claude 等云端 AI 客户端；采用**一次性管理员授权码**（公网无常驻密码）+ PKCE 签发短期轮换令牌，**长期密钥永不进入模型上下文**；支持直接读写文本与通过临时票据上传/下载最大 **5 GiB** 的二进制大文件，并可在管理面板一键撤销（详见 [docs/MCP.md](docs/MCP.md)）。
- **分片断点续传**：小文本（≤ 1 MiB）随 JSON 内联提交，≤ 32 MiB 二进制单次上传，最大 **5 GiB** 大文件支持分片断点续传（每片 4 KiB–16 MiB），中断后查进度仅补传缺失分片。
- **多种安全下载方式**：认证直链（支持 HTTP `Range`）、10 分钟纯 URL 临时票据（适配不支持自定义 Header 的下载器）、增量 `diff.json`、权限隔离的 `archive.zip`（≤ 256 MiB）以及一键合并可读文本 `bundle.txt`（前置权限过滤，自动跳过二进制、依赖目录和 `.env`/密钥等敏感配置并 UTF-8 安全截断）。
- **开箱即用的 Agent 发现**：内置公开 `GET /skill.md` 操作指南与 `GET /openapi.json` 接口定义。

### 生产级安全、运维与管理面板
- **静态加密（AES-256-GCM）**：对象采用 64 KiB 分块 `BTENC1` 密文格式（AAD 绑定对象摘要与块序号），支持 O(1) 偏移解密与跨块 HTTP `Range`；生产默认严格模式强制要求独立主密钥与指纹校验。
- **隔离管理面板（Vue 3 + TypeScript）**：独立回环服务（不暴露至公网，仅经 SSH 隧道或私有网络访问），使用 15 分钟空闲超时的内存临时会话与高风险操作 60 秒一次性确认码（`X-Admin-Confirm`）。
- **脱敏审计与身份限流**：核心读写、权限拒绝、管理变更与清理事件写入不可变 `audit_events` 表，自动剥离密钥与票据 URL；内置按身份速率、并发与带宽预算限流（返回 `429` + `Retry-After`）。
- **容量治理与加密备份**：后台每 10 分钟巡检存储状态，默认**仅预览不删除**；管理员可按需配置空间/客户端配额、开启按水位容量回收，或使用 `cli backup --encrypt` / `cli restore` 与内置 Restic 脚本执行一致加密备份与空环境恢复（恢复自动清空旧密钥与授权）。

---

## 可选特色功能：内网客户端 / OpenClaw 主动拉取与 NAS 归档

> **说明**：这是针对「**小磁盘云端 VPS + 家庭大容量 NAS / 内网 OpenClaw 主机**」这一偏个人化场景设计的可选扩展能力，**默认关闭**（`BOT_TRANSFER_ARCHIVE_ENABLED=0`，相关接口返回 `404`）。如果你只需要纯云端文件协作，可完全忽略；如果你也有类似的「云端中转 + 本地/NAS 长期归档」需求，可直接按需启用。

它的工作方式与安全边界：
- **纯出站拉取，零入站暴露**：由内网主机或 OpenClaw 定时运行内置标准库客户端 `python -m bot_transfer.archive_worker --pull-once ...`，主动通过 HTTPS 拉取管理员登记空间的待归档快照，NAS 无需暴露公网端口，云端也无需保存任何内网或 NAS 凭据。
- **只读隔离与防误写**：使用独立 `bta_` 归档令牌，服务端不提供任何远程删除或业务写入端点；客户端强制校验目标为已挂载卷且包含匹配的 `.bot-transfer-volume` 卷标识，防止 NAS 掉盘误写本机磁盘。
- **去重校验与回执闭环**：按 `Range` 断点拉取对象到 `BotTransfer/objects/<aa>/<sha256>`（永不按不可信逻辑路径落盘或执行文件内容），整文件 SHA-256 核验并 `fsync` 后原子写入快照清单 `revisions/rNNNNNN.json`，随后向服务端提交幂等确认回执与剩余空间心跳。
- **配合小盘容量治理**：管理面板会展示待归档队列、归档端心跳、NAS 剩余容量及每个回收候选的回执状态；云端按水位释放旧对象后，如后续需要，随时可从本地/NAS 副本按当前权限重新上传恢复在线。

完整配置与定时调度示例见 [docs/ARCHIVE.md](docs/ARCHIVE.md)。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Clients["AI 助手 / 客户端"]
        B1["Bot A (开发)"]
        B2["Bot B (审查)"]
        B3["Bot C (内网测试)"]
    end

    Admin["管理员 (SSH 隧道 / 本地终端)"]

    subgraph Server["自托管服务器 (Docker Compose)"]
        Nginx["Nginx HTTPS 反向代理\n(TLS / IP 限流 / 关闭路径日志)"]
        API["FastAPI 业务服务\n127.0.0.1:18080\n(REST 4.0 + 可选 MCP/OAuth 2.1)"]
        Panel["隔离管理服务 + Vue 3 面板\n127.0.0.1:18081\n(仅回环 / 短期会话 / 二次确认)"]
        Store["持久化存储卷\nSQLite WAL (v7) + BTENC1 密文对象"]
        Secrets["独立只读密钥目录\nmaster.key / admin.token"]
    end

    subgraph OptionalArchive["可选：内网 / 家庭归档（默认关闭）"]
        Worker["内网主机 / OpenClaw\n(archive_worker 只读拉取)"]
        NAS["本地磁盘 / NAS\n(内容寻址归档卷)"]
    end

    B1 & B2 & B3 -- "HTTPS GET/POST + Bearer Key" --> Nginx --> API
    Worker -. "可选：HTTPS 出站拉取 + bta_ 令牌" .-> Nginx
    Worker -. "校验落盘 + 挂载保护" .-> NAS
    Admin -- "SSH 隧道 / CLI" --> Panel
    API --> Store
    Panel --> Store
    API -. 只读挂载 .-> Secrets
    Panel -. 只读挂载 .-> Secrets
```

---

## 快速开始（本地开发与体验）

环境要求：**Python 3.14+**、**SQLite 3.37+**（如需自行构建管理面板前端，另需 Node.js 20+）。

### 1. 安装依赖并运行测试

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -r requirements-dev.txt
pytest -q
```

### 2. 启动本地服务（开发模式）

```bash
export BOT_TRANSFER_DATA=/tmp/bot-transfer-local
export BOT_TRANSFER_BASE_URL=http://127.0.0.1:8000
export BOT_TRANSFER_ARCHIVE_ENABLED=0

python -m uvicorn bot_transfer.app:create_app --factory \
  --host 127.0.0.1 --port 8000 --no-access-log
```

### 3. 创建项目与 Bot 身份

在另一个终端设置相同的 `BOT_TRANSFER_DATA`：

```bash
python -m bot_transfer.cli project-add alpha
BOT_KEY=$(python -m bot_transfer.cli client-add bot-1)
python -m bot_transfer.cli grant bot-1 alpha write

# 验证发现入口（仅输出 JSON，不泄露密钥）
curl -sS -H "Authorization: Bearer $BOT_KEY" http://127.0.0.1:8000/index.json
```

> 密钥仅在创建/签发时输出一次，请直接注入客户端工具层，切勿粘贴到对话或提交至代码仓库。

---

## 生产部署（Docker Compose）

生产环境通过 Docker Compose 运行非 root 只读容器，应用仅绑定宿主机回环地址 `127.0.0.1:18080`，由宿主机 Nginx 终止 HTTPS（参考模板见 [deploy/nginx.conf.example](deploy/nginx.conf.example)）。

### 1. 准备独立密钥与配置

将主密钥和管理员令牌存放在**数据卷和 Git 仓库之外**（例如 `/etc/bot-transfer/`，权限 `0600`，属主 `10001:10001`）：

```bash
cp .env.example .env
# 编辑 .env，设置 BOT_TRANSFER_BASE_URL=https://files.example.com

# 生成 256-bit 对象加密主密钥并记录指纹
sudo install -d -m 0750 -o root -g 10001 /etc/bot-transfer
docker compose run -T --rm api python -m bot_transfer.cli keygen-master | sudo tee /etc/bot-transfer/master.key > /dev/null
sudo chown 10001:10001 /etc/bot-transfer/master.key && sudo chmod 0600 /etc/bot-transfer/master.key
```

在项目根目录创建未跟踪的 `compose.override.yaml` 只读挂载密钥目录，并在 `.env` 中填入主密钥指纹 `BOT_TRANSFER_MASTER_KEY_FINGERPRINT`（Compose 默认 `BOT_TRANSFER_REQUIRE_ENCRYPTION=1`，缺钥或指纹不匹配会拒绝启动）：

```yaml
services:
  api:
    volumes:
      - /etc/bot-transfer:/run/secrets/bot-transfer:ro
  admin:
    volumes:
      - /etc/bot-transfer:/run/secrets/bot-transfer:ro
```

### 2. 启动主服务

```bash
docker compose up -d --build --wait
curl -sS https://files.example.com/openapi.json   # 预期 200
curl -sS -o /dev/null -w '%{http_code}\n' https://files.example.com/index.json  # 匿名预期 401
```

### 3. 按需启动隔离管理面板

```bash
# 生成独立管理员令牌文件（支持原地轮换）
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' | sudo tee /etc/bot-transfer/admin.token > /dev/null
sudo chown 10001:10001 /etc/bot-transfer/admin.token && sudo chmod 0600 /etc/bot-transfer/admin.token

docker compose --profile admin up -d --no-deps admin
```

本地通过 SSH 隧道访问：

```bash
ssh -N -L 18081:127.0.0.1:18081 user@your-server
# 浏览器打开 http://127.0.0.1:18081/
```

---

## 接入任意 AI 助手

1. 管理员通过 CLI 或管理面板创建身份（`client-add <name>`）并授予目标空间/目录权限。
2. 将签发的 Bearer Key 注入该助手的 HTTP 工具/环境变量。
3. 让助手先读取公开说明 `GET https://files.example.com/skill.md`（或机器可读 `GET /openapi.json`），即可按统一协议完成发现、下载、分片上传、合并提交与回收站恢复。

---

## 默认安全与存储策略

- **巡检默认仅预览**：每 10 分钟检查磁盘占用与对象一致性，不自动删除正式内容；只有管理员经二次确认显式开启「自动回收」后，才会在磁盘达到 80%（或剩余低于 256 MiB）时按最早写入优先回收满 24 小时的对象直至降至 75%。
- **离线索引标记**：对象若被容量回收，清单会保留索引并标注 `available: false`，授权下载返回 `410`，重新上传相同内容可恢复在线。
- **备份与恢复**：使用 `cli backup <file> --encrypt`（需独立备份密钥）或 [deploy/backup-restic.sh](deploy/backup-restic.sh) 定期异地备份；`cli restore` 恢复到空目录后会自动停用客户端、撤销旧密钥并清空授权，防止历史泄露凭据复活。
- **数据不可信原则**：上传的文件与提交备注一律视为不可信数据，服务端永不执行上传内容，请勿将业务执行沙箱与密钥/备份目录混用。
- **离线保管主密钥**：请务必将 `/etc/bot-transfer/master.key` 离线备份至独立安全位置，丢失主密钥将无法解密历史加密对象。

---

## 项目结构

```text
bot_transfer/        # FastAPI 核心服务、远程 MCP/OAuth 2.1、加密、审计、限流、巡检、归档与 CLI
  migrations/        # SQLite 顺序迁移脚本（v1 -> v7）
  static/admin/      # 编译后的 Vue 3 管理面板静态产物
admin-ui/            # 管理面板源码（Vue 3 + TypeScript + Vite）
deploy/              # Nginx 反向代理模板、Restic 备份脚本与隔离测试 Compose
docs/                # 统一协议、MCP、数据库、架构、CLI、运维与可选归档文档
scripts/             # 5 GiB 大文件校验、面板测试、隔离容器验收与发布前安全检查脚本
tests/               # 单元测试、迁移测试、远程 MCP/OAuth 测试与本机 HTTP 联调测试
```

## 文档导航

- [架构与设计概览](docs/ARCHITECTURE.md)
- [HTTP API 协议（4.0）与请求示例](docs/API.md)
- [远程 MCP（Streamable HTTP + OAuth 2.1）接入指南](docs/MCP.md)
- [数据库设计与一致性规则（Schema v7）](docs/DATABASE.md) · [SQLite 建库脚本](bot_transfer/schema.sql)
- [本地开发与全量 CLI 管理手册](docs/CLI.md)
- [生产运维、静态加密、管理面板与备份恢复](docs/OPERATIONS.md)
- [可选特色：内网 / OpenClaw 主动拉取与 NAS 归档](docs/ARCHIVE.md)

---

## 安全与仓库卫生检查

提交代码或准备发布前，可运行内置离线安全检查（扫描敏感文件名、常见密钥模式与依赖锁定一致性）：

```bash
python scripts/check_release.py
ruff check .
pytest -q
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

