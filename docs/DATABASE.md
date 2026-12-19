# Bot Transfer 数据库设计（Schema v7）

服务端采用 SQLite 3.37+（`STRICT` 表 + `WAL` 模式）保存元数据，二进制对象存放在私有对象目录 `objects/`（支持分块 AES-256-GCM 静态加密），分片暂存在 `chunks/`。新建数据库以 [schema.sql](../bot_transfer/schema.sql) 为准，当前数据库版本 `PRAGMA user_version = 7`。所有时间均为 UTC Unix 秒，过期条件为 `expires_at <= now`。

> 迁移过程创建的 SQLite 备份仅包含元数据，不含对象文件；完整备份与恢复请使用 `cli backup --encrypt` / `cli restore`，详见[生产运维与安全指南](OPERATIONS.md)。

## 连接、初始化与顺序迁移

1. 初始化时强制验证 `PRAGMA journal_mode = WAL`，每次连接启用 `PRAGMA foreign_keys = ON`。
2. `initialize()` 版本策略：
   - `user_version = 0`：执行 `schema.sql` 直接建库到版本 7（同时初始化单例 `shared` 空间 r0）。
   - `user_version = 7`：正常启动。
   - `user_version = 1`–`6`：拒绝直接启动，提示管理员执行 `python -m bot_transfer.cli migrate`。
   - 更高版本：拒绝启动。
3. **顺序迁移**（[002_m2.sql](../bot_transfer/migrations/002_m2.sql)–[007_m7.sql](../bot_transfer/migrations/007_m7.sql) 与 `db.migrate_database()`）：
   - 支持从 v1–v6 到 v7 连续顺序迁移；每一步迁移前先通过 SQLite 在线备份 API (`Connection.backup`) 将当前版本库完整备份至 `backups/metadata-v<N>-<timestamp>.sqlite3`。
   - `v3 → v4` 为 `objects` 增加 `encrypted` 标记并新增脱敏审计表 `audit_events`。
   - `v4 → v5` 增加写入归属表 `client_objects`、可选归档范围 `archive_spaces` 与回执 `archive_receipts`，记录 `objects.published_at`、`evicted_at` 和在线视图 `online_objects`。
   - `v5 → v6` 增加远程 MCP OAuth 2.1 表（`oauth_clients`、`mcp_approvals`、`oauth_codes`、`oauth_grants`、`oauth_tokens`），扩展 `tickets` 支持 `oauth_grant_id` 并同步扩展级联撤权触发器。
   - `v6 → v7` 增加临时上传票据表 `upload_tickets`（支持 `/u/{token}` 单次 ≤ 32 MiB 与分片 ≤ 5 GiB 上传）并扩展级联撤权触发器。
   - 每步事务提交前强制执行 `PRAGMA foreign_key_check`，提交后复核 `PRAGMA integrity_check = ok` 和 `PRAGMA foreign_key_check`。

## 定时任务与中断恢复

`runtime_state` 记录策略、到期时间、巡检摘要、当前告警和可选归档端心跳。已有 v5 原型库在初始化时补建此表。恢复备份时清空该表并停用所有归档范围，首次启动恢复到仅预览。管理员会话保存在进程内存中。

`maintenance-lock.sqlite3` 使同一数据目录只有一个巡检任务。`content-lock.sqlite3` 防止物理清理与传输、备份及加密迁移重叠。正式对象先标记离线并登记到 `pending_evictions`，再删除磁盘文件。下一次执行会检查未完成记录，文件仍在则撤销离线标记，旧票据不复活。

## 核心表结构

| 表 | 主键与关系 | 业务含义 |
| --- | --- | --- |
| `clients` | `id` 主键，`enabled` 取 0/1，`quota_bytes` 可空 | 独立身份与可选客户端配额，停用保留历史作者 |
| `api_keys` | `id` 主键，`client_id` 外键，`key_hash` 唯一 | 多把可轮换密钥，撤销写 `revoked_at` |
| `spaces` | `id` 主键，`(id, head)` 延迟外键，`quota_bytes` 可空 | 统一空间表及可选空间配额：`projects/*`、`shared`、`private/{client}` |
| `grants` | `(client_id, space_id, prefix)` 联合主键 | 目录前缀授权与可选有效期 `expires_at`（`prefix=''` 表示整空间） |
| `revisions` | `(space_id, revision)` 联合主键 | 版本头：作者（r0 与管理员回滚/恢复可为 `NULL`）、备注、时间、`pinned`、`base_revision` |
| `commit_requests` | `(space_id, client_id, request_id)` 联合主键 | 独立幂等记录表，按身份和请求 ID 识别重复提交 |
| `objects` | `sha256` 主键，`size`、`created_at`、`encrypted`、`published_at`、`evicted_at` | `encrypted=1` 表示 BTENC1 密文。按最近写入时间计算最低保护期，回收后保留摘要及离线时间 |
| `online_objects` | 视图，筛选 `evicted_at IS NULL` | 供在线用量、备份和下载使用 |
| `client_objects` | `(client_id, space_id, sha256)` | 按客户、空间和摘要登记写入归属，继承未修改的快照条目不增加归属 |
| `archive_spaces` | `space_id` | 归档范围及启停状态，独立于归档服务总开关 |
| `archive_receipts` | `(space_id, revision)` | 固定清单摘要、确认时间和归档身份 |
| `pending_evictions` | `sha256` | 追踪尚未完成的物理回收 |
| `runtime_state` | `name` | 策略、巡检结果、告警及归档端心跳，值为 JSON |
| `entries` | `(space_id, revision, path)` 联合主键（级联删） | 快照文件清单，引用 `objects(sha256)` |
| `directories` | `(space_id, revision, path)` 联合主键（级联删） | 快照显式空目录记录 |
| `uploads` | `id` 主键，绑定 `space_id`、`client_id`、`sha256` | 24 小时暂存上传，提交前不可从清单访问 |
| `upload_sessions` | `id` 主键，绑定 `space_id`、`client_id`、`total_size`、`expected_sha256` | M3 可续传分片上传会话（24 小时过期，计入空间/客户端配额预留） |
| `upload_parts` | `(session_id, part_number)` 联合主键（级联删） | 已接收分片的大小与 SHA-256 记录，用于断点续传 |
| `tickets` | `token_hash` 主键，外键级联引用 `entries` | 10 分钟临时下载票据。物理回收前撤销指向该摘要的所有票据 |
| `trash` | `id` 主键，绑定 `space_id`、`path`、`sha256` | 30 天软删除回收站；未过期且未恢复条目受普通 GC 保护，容量回收仍可使内容离线 |
| `audit_events` | `id` 自增主键（无外键） | 脱敏审计事件。自动回收模式轮换超过 30 天的记录，预览模式保留旧记录 |

## 权限撤销与触发器

访问票据时实时核验：票据未过期、密钥未撤销、身份启用，且存在一条覆盖 `t.path` 的未过期 `grants` 记录。触发器保证撤销和降权效果持久化：

| 管理操作 | 已签发票据 | 未提交上传与分片会话 |
| --- | --- | --- |
| 删除某前缀授权 | 清除该身份在该空间、匹配该前缀的票据 | 若删除的是写授权，清除该身份在该空间的上传与分片会话 |
| 将写授权降为只读 | 保留读票据 | 清除该身份在该空间的上传与分片会话 |
| 对已过期授权重新授权 | 清除旧过期会话的票据，防止重新授权复活旧票据 | — |
| 撤销密钥 | 清除该密钥签发的全部票据 | 保留客户端其他有效密钥的上传 |
| 停用身份 | 清除该身份全部票据 | 清除该身份全部上传与分片会话 |

## 保留策略与安全 GC

**普通 GC** 由 `cli gc`、管理面板或自动回收模式调用。它保留正式版本索引，依次处理以下内容。

1. 清理已过期的 `tickets`、`uploads` 与 `upload_sessions`。
2. 清理已过期及恢复已超过 30 天的 `trash` 记录。
3. 清理超过 30 天且对应版本已不存在的 `commit_requests`，移除没有快照和有效回收站引用的写入归属。
4. 对超过宽限期且没有 `entries`、`uploads` 或有效回收站引用的对象，先提交数据库删除，再核对引用并清理磁盘文件和孤立的分片目录。

**容量回收** 独立按[存储策略与告警](OPERATIONS.md#4-定时巡检容量回收与告警)运行。`storage-pressure` 默认仅预览。管理员指定 `--apply` 或开启定时回收后，空间不足时可回收写入已满 24 小时的对象（含未归档的唯一副本）。回收保留条目和摘要，撤销相关票据并从在线用量中排除。

## 加密与备份

- 对象主密钥通过 `BOT_TRANSFER_MASTER_KEY_FILE` 或 `BOT_TRANSFER_MASTER_KEY` 提供，与数据库目录独立保管；`cli encrypt-migrate` 可将既有明文对象原地原子加密。
- `cli backup` / `cli restore` 与 [deploy/backup-restic.sh](../deploy/backup-restic.sh) 提供一致性在线备份、独立密钥加密与空环境解密校验恢复。恢复后旧授权失效，详见[生产运维与安全指南](OPERATIONS.md)。
