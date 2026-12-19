# 本地开发与全量 CLI 管理手册

本文适用于本地开发、端到端调试以及使用 `python -m bot_transfer.cli` 管理服务。环境要求 **Python 3.14+**、**SQLite 3.37+**（如需构建管理面板前端，另需 Node.js 20+）。

## 1. 本地启动服务

安装开发依赖并验证测试环境：

```bash
python -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest -q
```

使用独立本地数据目录启动开发服务（独立 Python 进程默认 `BOT_TRANSFER_REQUIRE_ENCRYPTION=0`，方便快速体验；生产容器默认强制加密）：

### Linux / macOS

```bash
export BOT_TRANSFER_DATA=/tmp/bot-transfer-local
export BOT_TRANSFER_BASE_URL=http://127.0.0.1:8000
export BOT_TRANSFER_ARCHIVE_ENABLED=0

python -m uvicorn bot_transfer.app:create_app --factory \
  --host 127.0.0.1 --port 8000 --no-access-log
```

### Windows PowerShell

```powershell
$env:BOT_TRANSFER_DATA = Join-Path $env:LOCALAPPDATA 'bot-transfer-local'
$env:BOT_TRANSFER_BASE_URL = 'http://127.0.0.1:8000'
$env:BOT_TRANSFER_ARCHIVE_ENABLED = '0'

.\.venv\Scripts\python.exe -m uvicorn bot_transfer.app:create_app --factory `
  --host 127.0.0.1 --port 8000 --no-access-log
```

关键说明：
- `BOT_TRANSFER_DATA` 存放 `metadata.sqlite3`、`objects/`、`chunks/` 与 `backups/`。请勿放在 Git 仓库、网盘同步目录或网络共享路径下。CLI 与 API 进程必须指向同一目录。
- `BOT_TRANSFER_BASE_URL` 决定清单与票据返回的完整 URL，只接受源地址（`http://127.0.0.1:...` 仅限本机回环，其他地址须使用 `https://`）。
- 临时下载链接 `/d/{token}` 本身即凭证，请始终保持 `--no-access-log`，不要在代理或日志系统中记录完整 URL。

## 2. 本地端到端联调示例

在另一个终端设置相同的 `BOT_TRANSFER_DATA`：

```bash
export BOT_TRANSFER_DATA=/tmp/bot-transfer-local
export ORIGIN=http://127.0.0.1:8000

python -m bot_transfer.cli project-add alpha
WRITER_KEY=$(python -m bot_transfer.cli client-add writer)
READER_KEY=$(python -m bot_transfer.cli client-add reader)
python -m bot_transfer.cli grant writer alpha write
python -m bot_transfer.cli grant reader alpha read

# 1. writer 查询当前版本并提交两个文件
curl -sS -H "Authorization: Bearer $WRITER_KEY" "$ORIGIN/projects/alpha/index.json"
curl -sS -X POST "$ORIGIN/api/commit" \
  -H "Authorization: Bearer $WRITER_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "space": "projects/alpha",
    "base_revision": 0,
    "request_id": "local-001",
    "message": "First handoff",
    "changes": [
      {"action": "write", "path": "docs/example.txt", "content": "Hello from writer"},
      {"action": "write", "path": "HANDOFF.md", "content": "Read docs/example.txt"}
    ]
  }'

# 2. reader 读取 r1 清单并下载文件
curl -sS -H "Authorization: Bearer $READER_KEY" "$ORIGIN/projects/alpha/revisions/1/index.json"
curl -sS -H "Authorization: Bearer $READER_KEY" "$ORIGIN/projects/alpha/revisions/1/files/docs/example.txt"
```

> 密钥仅在创建/签发时输出一次，请勿粘贴到聊天记录或提交至代码仓库。

## 3. 全量 CLI 管理命令

所有管理操作均通过 `python -m bot_transfer.cli <子命令>` 执行（容器环境下使用 `docker compose exec -T api python -m bot_transfer.cli <子命令>`）。公网 Bot API 不开放任何管理接口。

下表 `<target>` 接受规范空间（`projects/alpha`、`shared`、`private/writer`）或简写项目名（`alpha`）：

| 子命令示例 | 作用 |
| --- | --- |
| `project-add alpha` | 建立项目 `projects/alpha` 及空快照 `r0` |
| `client-add writer` | 创建客户端、初始化 `private/writer` 并签发首把密钥（仅输出一次） |
| `key-issue writer` | 签发新密钥，旧密钥继续有效直至手动撤销 |
| `key-list writer` | 仅显示密钥 ID 与状态（不回显密文） |
| `key-revoke KEY_ID` | 永久撤销指定密钥及其签发的临时票据 |
| `grant writer alpha write [--prefix dir/] [--ttl 秒 \| --expires-at 时间戳]` | 授予或更新整空间、目录前缀或限时权限 |
| `grant-list writer` | 列出客户端全部空间及目录授权状态 |
| `revoke writer alpha [--prefix dir/ \| --all]` | 移除授权并立即清理关联票据、未提交上传与分片会话 |
| `client-disable writer` / `client-enable writer` | 停用或恢复客户端（停用立即吊销全部票据与暂存会话） |
| `quota-set alpha 500M` / `quota-set alpha unlimited` | 设置或取消空间存储配额（支持 `K/M/G/T` 后缀） |
| `client-quota-set writer 200M` | 设置或取消客户端存储配额 |
| `usage [alpha]` | 查看去重存储占用、配额与余量（省略目标时输出全库汇总） |
| `rollback alpha 10 [--message 说明]` | 在目标版本内容全部在线时，将 `r10` 发布为新版本 `head + 1`，保留全部历史 |
| `revision-pin alpha 10` / `revision-unpin alpha 10` | 切换版本置顶标记（不影响容量回收优先级） |
| `trash-list alpha` / `trash-restore alpha TRASH_ID [--path ...] [--overwrite]` | 浏览或以管理员身份恢复回收站条目 |
| `trash-purge alpha (--id ID \| --expired \| --all)` | 永久删除回收站记录（配合 `gc` 释放无引用对象） |
| `gc [--now 时间戳] [--grace 秒]` | 清理过期票据、暂存上传、分片会话、过期回收站记录与孤立对象，保留正式历史 |
| `storage-check` | 核对磁盘容量、分片预留、缺失对象、未登记文件与中断回收记录 |
| `storage-pressure` | 仅预览按水位容量回收候选与未归档数量，不删除任何文件 |
| `storage-pressure --apply` | 立即按水位执行一次容量回收（独立于定时开关，可能永久删除唯一副本） |
| `keygen-master` | 生成 256-bit base64 对象加密主密钥（仅输出一次） |
| `encrypt-migrate` | 使用已配置主密钥原地原子加密存量明文对象 |
| `keygen-archive` | 生成独立归档令牌（`bta_...`，用于可选内网拉取归档） |
| `archive-enable alpha` / `archive-suspend alpha` | 将指定空间加入或移出可选归档白名单 |
| `mcp-approve writer [--label 备注] [--ttl 秒]` | 为指定身份生成 5 分钟单次有效的远程 MCP OAuth 授权码（`btm_...`） |
| `mcp-list [writer]` | 列出全部或指定身份的远程 MCP OAuth 授权记录与状态 |
| `mcp-revoke GRANT_ID` | 永久撤销指定 MCP OAuth 授权及其访问令牌、刷新令牌和临时票据 |
| `migrate [--backup-dir 目录]` | 每步先在线备份 SQLite，再顺序迁移至 Schema v7（不含对象文件备份） |
| `audit-list [--limit 50] [--actor ...] [--space ...] [--action ...]` | 查询脱敏审计日志 |
| `backup <输出文件> [--encrypt]` | 创建一致在线备份；生产严格模式要求 `--encrypt` 及独立备份密钥 |
| `restore <归档文件> <空目标目录>` | 恢复至空目录并校验完整性和解密摘要；恢复后自动重置旧密钥、授权与运行策略 |

密钥轮换建议：先 `key-issue` 签发新密钥并完成客户端替换验证，再按 `key-list` 查得 ID 执行 `key-revoke` 撤销旧密钥。

## 4. 构建管理面板前端（可选）

仓库已附带编译好的静态产物 `bot_transfer/static/admin/`。如需自行修改管理面板源码（[admin-ui/](../admin-ui/)）：

```bash
cd admin-ui
npm ci
npm run build
```

构建产物会自动输出到 `bot_transfer/static/admin/`。
