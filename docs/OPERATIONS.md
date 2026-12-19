# 生产运维、安全加固与备份恢复指南

本文汇总 Bot Transfer（协议 4.0 / Schema v6）的生产部署、静态加密、隔离管理面板、限流、容量治理、审计与备份恢复规范。远程 MCP 接入见[远程 MCP 接入指南](MCP.md)，可选的内网拉取与 NAS 归档工作流见[可选内网归档指南](ARCHIVE.md)。

## 1. 对象静态加密与主密钥托管

服务端使用分块 `AES-256-GCM`（容器格式 `BTENC1`，每块 64 KiB，AAD 绑定对象 `sha256` 与块序号）加密磁盘对象与暂存分片，支持 O(1) 偏移解密与跨块 HTTP `Range` 分段下载。

1. **在数据卷与 Git 仓库之外生成主密钥**（示例路径 `/etc/bot-transfer/master.key`）：
   ```sh
   sudo install -d -m 0750 -o root -g 10001 /etc/bot-transfer
   docker compose run -T --rm api python -m bot_transfer.cli keygen-master \
     | sudo tee /etc/bot-transfer/master.key > /dev/null
   sudo chown 10001:10001 /etc/bot-transfer/master.key
   sudo chmod 0600 /etc/bot-transfer/master.key
   ```
2. **计算并固定主密钥指纹**：
   ```sh
   sudo python3 -c "import base64, hashlib, pathlib; raw = base64.b64decode(pathlib.Path('/etc/bot-transfer/master.key').read_text().strip()); print(hashlib.sha256(raw).hexdigest()[:16])"
   ```
   将输出填入 `.env` 中的 `BOT_TRANSFER_MASTER_KEY_FINGERPRINT`。Docker Compose 默认 `BOT_TRANSFER_REQUIRE_ENCRYPTION=1`，缺钥或指纹不匹配会直接拒绝启动，防止误以明文或错误密钥写入。
3. **只读挂载密钥目录**：通过未纳入 Git 的 `compose.override.yaml` 将 `/etc/bot-transfer` 只读挂载至容器 `/run/secrets/bot-transfer:ro`：
   ```yaml
   services:
     api:
       volumes:
         - /etc/bot-transfer:/run/secrets/bot-transfer:ro
     admin:
       volumes:
         - /etc/bot-transfer:/run/secrets/bot-transfer:ro
   ```
4. **存量明文对象迁移**（从早期版本升级时）：
   ```sh
   docker compose exec -T api python -m bot_transfer.cli encrypt-migrate
   ```
   命令会逐一校验明文 SHA-256、原子替换为 `BTENC1` 密文并更新 `objects.encrypted = 1`。

> 请务必将 `/etc/bot-transfer/master.key` 离线备份至独立安全位置；丢失主密钥将无法解密既有密文对象。

## 2. 隔离管理面板与短期会话

管理面板由独立应用 [admin_app.py](../bot_transfer/admin_app.py) 提供（Vue 3 + TypeScript 源码位于 [admin-ui/](../admin-ui/)），通过 Docker Compose 的 `admin` profile 按需启停，仅监听宿主机回环 `127.0.0.1:18081`，**严禁暴露至公网 Nginx**。

1. **准备独立管理员令牌**（≥ 16 字符，支持原地轮换文件立即令旧会话失效）：
   ```sh
   python3 -c 'import secrets; print(secrets.token_urlsafe(32))' \
     | sudo tee /etc/bot-transfer/admin.token > /dev/null
   sudo chown 10001:10001 /etc/bot-transfer/admin.token
   sudo chmod 0600 /etc/bot-transfer/admin.token
   ```
2. **启动管理服务**：
   ```sh
   docker compose --profile admin up -d --no-deps admin
   ```
3. **经 SSH 隧道访问**：
   ```sh
   ssh -N -L 18081:127.0.0.1:18081 user@your-server
   # 本地浏览器打开 http://127.0.0.1:18081/
   ```

会话与确认机制：
- 管理员令牌仅用于 `POST /admin/api/session` 换取内存短期 Bearer 会话（前端不持久化凭据，服务端空闲 15 分钟自动过期，退出或服务重启失效）。
- 高风险操作（保存存储策略、手动 GC、整空间回滚、回收站恢复与永久清理）需先调用 `POST /admin/api/confirm?path=...` 领取 60 秒一次性确认码，并通过 `X-Admin-Confirm` 头提交。
- 管理服务按单进程运行。

## 3. 按身份限流与写入保护

- **按身份请求与并发预算**（每个 API 进程内统计）：
  - 默认每身份常规请求 5 次/秒（突发 60），历史查询 30 次/分钟。
  - 单身份并发上限：下载 3、上传 2、活跃分片会话 3、ZIP 1、合并文本 2。
  - 全局并发上限：上传 8、下载 8、ZIP 与合并文本合计 3、可选归档下载独立 2。
  - 下载速率预算：普通身份与归档身份默认各 64 MiB/s。
  - 超限返回 HTTP `429` 与 `Retry-After`；与维护锁冲突返回 `503`。
- **磁盘写入保护**：数据盘使用率达到 80% 时限制单次新增 16 MiB 及以上对象；达到 85% 时暂停新增写入。

## 4. 定时巡检、容量回收与告警

API 启动后由后台线程每 10 秒检查巡检周期是否到期（数据目录级互斥锁防止多实例重复执行）。策略持久化于 SQLite，重启后保留。管理面板「存储与告警」提供三种模式：

| 模式 | 后台自动执行的操作 |
| --- | --- |
| 暂停（`paused`） | 停止定时巡检与定时告警，仍允许手动预览 |
| 仅预览（`preview`，默认） | 每 10 分钟核对磁盘、分片预留、对象完整性并生成回收估算与告警，**不删除任何文件或审计记录** |
| 自动回收（`apply`） | 执行普通 GC、清理超 24 小时的遗留临时文件、按水位回收满 24 小时的正式对象，并轮换超 30 天的本地审计记录 |

容量回收与告警规则：
- **空间充足时长期保存**：普通 GC 仅回收过期票据、暂存上传、分片会话、过期回收站记录与孤立对象，不裁剪正式版本历史。
- **按水位回收（需显式开启）**：默认使用率 ≥ 80% 或剩余空间 < 256 MiB 时触发，按最早写入时间升序回收已满 24 小时（86400 秒）的对象，直至使用率 ≤ 75% 且满足绝对余量。
- **离线标记与回传恢复**：对象被容量回收后保留版本索引并标记 `available: false`，授权下载/打包返回 `410`（无权者仍返回 `404`），关联票据立即失效。重新上传相同字节内容可使对应摘要恢复在线并重新计时。
- **告警体系**：默认 70% 预警，85% 或低于绝对余量升级为紧急告警；同时监控候选不足、对象缺失、未登记文件、中断回收、密钥校验失败、备份失败以及（在启用可选归档时）归档端超时/失败告警。告警记录于面板、服务日志与 `audit_events`。

## 5. 脱敏审计日志

- 服务端将核心读写、签票、提交、认证/权限/限流拒绝、归档确认、容量回收及所有 CLI/面板管理变更写入不可变表 `audit_events`。
- 审计模块 [audit.py](../bot_transfer/audit.py) 自动剥离 `Bearer ...`、`bt_...` 密钥与 `/d/...` 票据 URL，且绝不记录文件正文。
- 查询命令：`python -m bot_transfer.cli audit-list --limit 50 [--actor gpt] [--space projects/alpha] [--action ...]`。

## 6. 环境变量一览

配置模板见 [.env.example](../.env.example)。所有变量均需以 `BOT_TRANSFER_` 开头：

| 变量（去掉前缀） | 默认值与说明 |
| --- | --- |
| `BASE_URL` | 必填。外部访问的完整源地址（生产须为 `https://...`） |
| `PORT` / `ADMIN_PORT` | `18080` / `18081`（宿主机回环映射端口） |
| `REQUIRE_ENCRYPTION` | Compose 默认 `1`，本地独立进程默认 `0`。设为 `1` 时强制要求有效主密钥与指纹 |
| `MASTER_KEY_FILE` | 主密钥文件绝对路径（容器内推荐 `/run/secrets/bot-transfer/master.key`） |
| `MASTER_KEY_FINGERPRINT` | 主密钥 SHA-256 前 16 位十六进制指纹 |
| `ADMIN_TOKEN_FILE` | 隔离管理面板令牌文件路径（容器内推荐 `/run/secrets/bot-transfer/admin.token`） |
| `PRESSURE_HIGH` / `PRESSURE_LOW` | `80` / `75`（容量回收触发/停止百分比；面板保存的策略优先） |
| `MIN_FREE_BYTES` | `268435456`（256 MiB 绝对余量保护） |
| `MAX_FILES` / `MAX_DIRS` / `MAX_SESSIONS` | 每快照 50000 文件、10000 目录，每身份 3 个活跃分片会话 |
| `REQUEST_RATE` / `REQUEST_BURST` | `5` / `60`（单身份请求速率与突发预算） |
| `DOWNLOAD_MIB_PER_SEC` / `ARCHIVE_MIB_PER_SEC` | `64` / `64`（普通下载与归档下载速率预算） |
| `ARCHIVE_ENABLED` | 默认 `0`（关闭可选内网拉取归档） |
| `ARCHIVE_TOKEN_FILE` | 启用归档时的独立 `bta_` 令牌文件路径 |
| `MCP_ENABLED` | 默认 `0`（设为 `1` 开启远程 Streamable HTTP MCP 与 OAuth 2.1） |

## 7. 加密备份、Restic 异地备份与空环境恢复

### 7.1 内置一致备份与恢复

生产环境执行备份需使用**独立于主密钥的备份密钥**（`BOT_TRANSFER_BACKUP_KEY_FILE`）：

```sh
umask 077
snapshot="/var/backups/bt-$(date -u +%Y%m%dT%H%M%SZ).tar.gz.enc"
export BOT_TRANSFER_BACKUP_KEY_FILE=/etc/bot-transfer/backup.key

# 创建一致性加密备份（包含 SQLite 在线快照与全部在线对象）
python -m bot_transfer.cli backup "$snapshot" --encrypt

# 空环境恢复校验（核对数据库完整性、外键与每个密文对象的解密 SHA-256）
BOT_TRANSFER_MASTER_KEY_FILE=/etc/bot-transfer/master.key \
  python -m bot_transfer.cli restore "$snapshot" /tmp/bt-restore-drill
```

> **恢复安全重置**：`cli restore` 仅允许写入空目录；恢复完成后会自动停用所有客户端、撤销旧密钥、清空所有授权/票据/暂存会话、停用归档范围并将定时巡检重置为「仅预览」，防止历史泄露凭据在恢复后复活。管理员核对后按需重新启用身份并签发新密钥。

### 7.2 Restic 异地加密备份

仓库提供 [deploy/backup-restic.sh](../deploy/backup-restic.sh) 辅助脚本：使用临时容器隔离备份凭据与运行服务，生成稳定命名的加密快照并推送至 Restic 仓库（默认保留 14 天每日、8 周每周、6 个月每月快照并自动 `restic check`）。运行前需在宿主机配置 `RESTIC_REPOSITORY`、`RESTIC_PASSWORD_FILE` 与 `BOT_TRANSFER_BACKUP_KEY_FILE`（可选 `BOT_TRANSFER_DEPLOY_DIR` 与 `BOT_TRANSFER_BACKUP_STAGE`）。

## 8. 接入任意新 AI 客户端（零服务端改动）

1. 管理员创建身份并授权：
   ```sh
   KEY=$(docker compose exec -T api python -m bot_transfer.cli client-add my-bot)
   docker compose exec -T api python -m bot_transfer.cli grant my-bot alpha write
   ```
2. 将 `$KEY` 注入客户端工具层或环境变量（切勿写入聊天上下文或项目文件）。
3. 引导客户端先读取公开指南 `GET https://files.example.com/skill.md` 或 `GET /openapi.json`，随后调用 `GET /index.json` 即可接入协作。

## 9. 隔离容器全量验收环境（可选）

仓库附带无公网暴露、仅容器内回环通信的 64 MiB 内存卷测试配置 [deploy/compose.m5-test.yaml](../deploy/compose.m5-test.yaml) 与端到端验收脚本 [scripts/m5_vps_trial.py](../scripts/m5_vps_trial.py)，可在不影响正式数据卷的前提下完整验证加密传输、目录隔离、限流、备份恢复与按水位定时回收流程。
