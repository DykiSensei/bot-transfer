# Bot Transfer HTTP API（协议 4.0）

本文约定 Bot Transfer 服务端与客户端的完整 HTTP 互操作行为，并向后兼容早期的 `project` 请求字段。完整字段定义以本文及服务实时生成的公开端点 `GET /openapi.json` 为准，面向 AI 助手的简明操作指南可从 `GET /skill.md` 获取。静态加密对客户端完全透明（包括 HTTP `Range`、临时票据、ZIP 与合并文本），关键读写和权限拒绝均写入脱敏审计日志。管理面板会话接口见[生产运维与安全指南](OPERATIONS.md)，持久化边界见[数据库设计](DATABASE.md)。

## 接入与空间模型

- 业务请求带 `Authorization: Bearer <key>`。仅向受信任的服务源发送密钥，不在重定向中转发。`/d/{token}` 票据下载、`/skill.md` 和 `/openapi.json` 无需此头。
- JSON 使用 UTF-8，单次 JSON 请求体上限 1 MiB。时间为 UTC Unix 秒，版本范围为 0 至 2⁶³−1，字节数为非负整数，`sha256` 为 64 位小写十六进制。服务端拒绝 JSON 请求中的未知字段。
- 客户端和项目 ID 为 1–64 个小写 ASCII 字母、数字、短横线或下划线，首字符为字母或数字。
- 规范空间标识（`space`）分三类：
  - 项目空间：`projects/{project_id}`
  - 共享空间：`shared`（单例，建库自动初始化为 r0，默认拒绝访问，按需授权）
  - 私有空间：`private/{client_id}`（`client-add` 或 v1→v2 迁移时自动初始化为 r0，并默认授予该客户端永久读写权限）
- 写入、分片及签票接口（`/api/upload`、`/api/uploads/init`、`/api/commit`、`/api/trash/restore`、`/api/ticket`）接受 `space` 或 M1 兼容字段 `project`（等价于 `projects/{project}`），二者必须且只能提供其一。
- 路径为 UTF-8 相对路径，使用 `/`，区分大小写。每段 1–255 字节，全路径最多 1024 字节，拒绝空段、点段、反斜线、冒号和控制字符。目录前缀（`prefix`）非空时须以 `/` 结尾。

## 端点

下表中的 `{space}` 对应三组固定路由：`/projects/{project}`、`/shared`、`/private/{client}`。

| 方法及路径 | 输入和作用 |
| --- | --- |
| `GET /index.json` | 列出可见项目（M1 兼容 `projects`）与全部可见空间及授权范围（`spaces`） |
| `GET /{space}/index.json` | 最新快照清单（含 `files` 和显式 `directories`），受目录授权过滤，支持 `?prefix=` |
| `GET /{space}/revisions/{revision}/index.json` | 指定版本快照清单，同样受目录授权和 `?prefix=` 过滤 |
| `GET /{space}/revisions/{revision}/files/{path}` | 认证直链下载（校验对 `path` 的有效读权限），支持 HTTP Range |
| `GET /{space}/revisions/{revision}/archive.zip` | 打包下载可见文件与显式空目录（上限 256 MiB，支持 `?prefix=`，按目录授权严格过滤） |
| `GET /{space}/revisions/{revision}/bundle.txt` | 合并可读文本（支持 `?prefix=&ext=&max_file_bytes=&max_total_bytes=`，默认跳过二进制、依赖目录和敏感配置并列明原因，按目录授权前置过滤） |
| `GET /{space}/history.json` | 需要全空间读权限。查询版本历史（按版本倒序，支持 `?limit=1..200`，默认 50，含 `pinned` 和 `base_revision`） |
| `GET /{space}/diff.json?from=A&to=B` | 查询两个版本间的增量变更（新增、修改、删除及目录变化，含 `to` 版本直链，按目录授权过滤） |
| `GET /{space}/usage.json` | 需要全空间读权限。查看空间的去重占用统计、配额上限与剩余容量 |
| `GET /{space}/trash.json` | 列出当前身份有读权限的未过期回收站条目，支持 `?prefix=` |
| `POST /api/upload` | multipart 暂存单个二进制对象（单文件上限 32 MiB，整体上限 33 MiB） |
| `POST /api/uploads/init` | 初始化可续传分片上传会话（单文件上限 5 GiB，分片 4 KiB–16 MiB，默认 8 MiB，最多 10000 片） |
| `GET /api/uploads/{session_id}` | 查询分片上传进度与已收分片编号（`received_parts`），用于中断续传 |
| `POST /api/uploads/{session_id}/parts/{part_number}` | 上传单个分片原始字节（幂等可重试，可选 `?sha256=` 校验） |
| `POST /api/uploads/{session_id}/complete` | 校验并流式拼装全部分片，返回可用于 `POST /api/commit` 的 `upload_id` |
| `POST /api/uploads/{session_id}/abort` | 取消分片会话并立即清理暂存分片与预留配额 |
| `POST /api/commit` | 原子提交 `write`、`mkdir`、`delete`、`move`，支持不同路径 3-way 自动合并 |
| `POST /api/trash/restore` | 恢复单条回收站记录并发布新版本 `head + 1`（幂等，校验源读权与目标写权） |
| `POST /api/ticket` | 为确定版本的文件签发 10 分钟临时下载链接 |
| `GET /d/{token}` | 无 Header 下载票据文件（实时复核密钥、身份、有效期及路径授权） |
| `GET /skill.md` | 公开的 Bot 操作指南（不含任何项目数据） |
| `GET /openapi.json` | 公开的机器可读接口定义 |

### 可选归档接口

默认 `BOT_TRANSFER_ARCHIVE_ENABLED=0`，关闭状态下所有归档路由均返回 `404`。启用后仅接受独立归档令牌（`bta_`），且仅导出管理员显式登记的归档空间；服务端永不主动连接内网或 NAS。详细用法见[可选内网拉取与 NAS 归档指南](ARCHIVE.md)。

| 方法及路径 | 参数和结果 |
| --- | --- |
| `GET /api/archive/pending` | 按时间列出最多 100 个未确认且内容在线的版本 |
| `GET /api/archive/manifest` | 查询参数 `space`、`revision`，返回固定清单和 `manifest_sha256` |
| `GET /api/archive/object` | 查询参数 `space`、`revision`、`sha256`，下载该版本中的在线对象，支持 Range |
| `POST /api/archive/heartbeat` | JSON 可带 `free_bytes` 和 `failure`，返回服务端接收时间 `at` |
| `POST /api/archive/confirm` | JSON 提供 `space`、`revision`、`manifest_sha256`，重复确认返回原 `confirmed_at`，摘要不一致返回 409 |

归档确认只记录回执。容量回收独立于回执，未归档的唯一副本也可能被删除。

## 1. 发现空间与读取清单

`GET /index.json` 只返回当前存在有效（未过期）授权的空间。

```json
{
  "protocol": "4.0",
  "projects": [
    {"id": "alpha", "revision": 3, "can_write": true, "url": "https://files.example.com/projects/alpha/index.json"}
  ],
  "spaces": [
    {
      "id": "private/gpt",
      "kind": "private",
      "revision": 0,
      "can_write": true,
      "scopes": [{"prefix": "", "can_write": true, "expires_at": null}],
      "url": "https://files.example.com/private/gpt/index.json"
    },
    {
      "id": "projects/alpha",
      "kind": "project",
      "revision": 3,
      "can_write": true,
      "scopes": [{"prefix": "reports/", "can_write": true, "expires_at": 1797736400}],
      "url": "https://files.example.com/projects/alpha/index.json"
    }
  ]
}
```

上述身份仅获授项目的 `reports/` 目录。对应的项目清单如下。

```json
{
  "project": "alpha",
  "space": "projects/alpha",
  "revision": 3,
  "author": null,
  "message": "",
  "created_at": 0,
  "pinned": false,
  "files": [
    {
      "path": "reports/r3.txt",
      "available": true,
      "size": 2,
      "sha256": "565339bc4d33d72817b583024112eb7f5cdf3e5eef0252d6ec1b9c9a94e12bb3",
      "url": "https://files.example.com/projects/alpha/revisions/3/files/reports/r3.txt"
    }
  ],
  "directories": ["reports/archive"]
}
```

- `files[].available=false` 表示服务端仅保留索引。已授权的内容请求可能返回 410。已撤销的票据仍返回 404。
- 只有目录授权时，清单的 `author` 为 null，`message` 为空，`created_at` 为 0，`pinned` 为 false。查询整个空间的历史或用量需要覆盖全空间的授权。
- 非项目空间（`shared`、`private/{client}`）的 `project` 字段为 `null`。
- 清单、回收站、直链和票据均按**目录前缀与过期时间**实时过滤。对无权访问的空间或路径返回 `404`，不暴露存在性。

## 2. 上传、变更集与自动合并

`POST /api/upload` 使用 `multipart/form-data`，需提供 `project` 或 `space` 以及 `file`（可选 `size`、`sha256`）。要求在该空间至少有一条有效写授权；上传 ID 有效期 24 小时，提交时逐路径复核写授权。

### 可续传分片上传（大于 32 MiB 或弱网环境）

1. 初始化：`POST /api/uploads/init`（JSON），声明 `space`（或 `project`）、`total_size`（0 至 5 GiB）、`sha256` 及可选 `chunk_size`（4 KiB–16 MiB，默认 8 MiB，总片数不超过 10000）。返回 `session_id`、`part_count` 与 `expires_at`（24 小时），并预留空间/客户端配额。
2. 逐片上传：`POST /api/uploads/{session_id}/parts/{part_number}`（`part_number` 从 1 开始），请求体为原始字节（`application/octet-stream`），可选查询参数 `?sha256=<分片摘要>`。重复上传同一片幂等覆盖。
3. 断点续传：中断后调用 `GET /api/uploads/{session_id}`，根据返回的 `received_parts` 仅补传缺失分片。
4. 拼装完成：`POST /api/uploads/{session_id}/complete`，服务端流式拼装并校验整文件长度与 SHA-256，返回标准 `Uploaded`（含 `upload_id`，可直接用于 `POST /api/commit`）；未传齐返回 `409`，摘要不符返回 `422`。
5. 取消会话：`POST /api/uploads/{session_id}/abort`，立即删除暂存分片目录并释放配额预留。

`POST /api/commit` 支持四种变更动作。单批 1–100 项，路径与上传 ID 不可重复。同一批次不能对 `move` 的源或目标子树做嵌套变更。

以下是独立的提交示例。假设 r3 中存在 `reports/draft.txt` 和 `reports/temp.txt`，且 `reports/archive` 尚未创建。

```json
{
  "space": "projects/alpha",
  "base_revision": 3,
  "request_id": "review-003",
  "message": "整理目录并删除旧草稿",
  "changes": [
    {"action": "write", "path": "reports/final.txt", "content": "OK"},
    {"action": "mkdir", "path": "reports/archive"},
    {"action": "move", "from_path": "reports/draft.txt", "path": "reports/archive/draft.txt"},
    {"action": "delete", "path": "reports/temp.txt"}
  ]
}
```

- `write`：写入文件（`content` 与 `upload_id` 二选一），要求对 `path` 有写权限。
- `mkdir`：创建显式空目录，要求对 `path/` 有写权限。
- `move`：移动文件或整个目录子树，要求对来源路径和目标路径**同时**具备写权限，目标不可已存在。
- `delete`：删除文件时执行**软删除**并写入 30 天回收站；删除目录仅允许空目录（非空返回 `409`）。

### 3-Way 并发自动合并规则

- `base_revision == head`：直接应用并生成 `head + 1`（`merged: false`）。
- `base_revision < head`：服务端对比 `base_revision` 与 `head` 之间的变更集合，与本次提交涉及的路径做冲突检测：
  - 若路径互不重叠、无文件/目录层级冲突、待删目录仍为空、待移动目录未被并发改动且目标未占用，则自动合并到 `head` 生成 `head + 1`（`merged: true`）。
  - 若同一路径被双方修改/删除、发生文件与目录父子冲突、或 `base_revision` 不存在（例如升级前已被裁剪），则返回 `409`。
- 幂等性：按 `(space_id, author, request_id)` 独立记录在 `commit_requests`，相同内容重放返回原结果，篡改内容复用返回 `409`。重试仍需有效写权限。

以下响应假设基准版本和当前版本都是 r3。

```json
{"project": "alpha", "space": "projects/alpha", "revision": 4, "author": "claude", "request_id": "review-003", "merged": false}
```

## 3. 回收站恢复与临时票据

`POST /api/trash/restore` 将未过期的回收站条目恢复为新版本 `head + 1`：

```json
{
  "space": "projects/alpha",
  "trash_id": "tr_0123456789abcdef01234567",
  "request_id": "restore-001",
  "target_path": "reports/temp.txt",
  "overwrite": false
}
```

- 调用方须同时具备对原路径的读权限（防止跨目录越权提取）和对 `target_path` 的写权限。
- 目标路径已存在且 `overwrite` 为 `false` 时返回 `409`。
- 回收站记录保留 30 天。若底层对象已按容量策略回收，授权恢复请求返回 410。整空间回滚也要求目标快照所需的内容都在线。
- 整空间回滚、版本置顶、永久清理回收站和对象 GC 仅限管理员通过本地 CLI 或隔离管理面板执行。

`POST /api/ticket` 接受 `project` 或 `space`、`revision`、`path`，返回 600 秒有效期的 `/d/{token}` 链接。临时授权到期、撤权、撤销密钥、禁用身份或回收对象均会令票据失效（`404`）。重新上传相同内容可恢复相关版本的读取能力，旧票据保持失效。

## 4. 增量 Diff、打包下载与配额统计

- **增量对比**：`GET /{space}/diff.json?from=1&to=3`（可选 `?prefix=`）返回 `added`、`modified`、`deleted`、`directories_added` 和 `directories_deleted`。其中 `added` 与 `modified` 自带 `to` 版本的直链 `url`，全部条目严格按目录授权过滤。
- **ZIP 归档**：`GET /{space}/revisions/{rev}/archive.zip`（可选 `?prefix=`）返回 `application/zip` 附件，保留目录结构与显式空目录，未压缩总量上限 256 MiB，严格仅打包当前身份有读权限的条目。
- **合并可读文本**：`GET /{space}/revisions/{rev}/bundle.txt` 返回 `text/plain; charset=utf-8`，支持 `?prefix=`、`?ext=py,md`、`?max_file_bytes=`（默认 256 KiB，上限 2 MiB）和 `?max_total_bytes=`（默认 2 MiB，上限 10 MiB）。权限检查前置执行（未授权路径绝不出现在正文或跳过清单），随后自动跳过依赖/构建目录、敏感配置文件与二进制文件并在头部列明跳过与 UTF-8 安全截断情况。
- **空间占用与配额**：`GET /{space}/usage.json` 返回去重后的 `unique_bytes`、`snapshot_bytes`、`trash_bytes`、`staged_bytes`、`quota_bytes` 与 `remaining_bytes`。重复上传空间内已存在的相同内容（相同 SHA-256）不重复计费；超出空间或客户端配额返回 `507`。

## 5. 状态码约定

| 状态 | 含义 |
| --- | --- |
| 400 | HTTP 长度头或 multipart 表单无法解析 |
| 401 | 认证头缺失、无效或密钥已失效 |
| 403 | 空间可见，但缺少所需写权限或全空间读取权限 |
| 404 | 空间、版本、路径、回收站条目、上传 ID 或票据不存在或无权查看 |
| 409 | 并发合并冲突、目标已存在、目录非空、文件/目录层级冲突、基准版本不可用或请求 ID 复用冲突 |
| 410 | 已授权的内容已回收，影响下载、签票、回收站恢复及涉及离线文件的打包请求 |
| 413 | 超出大小限制（JSON 1 MiB / 单次上传 32 MiB / 单分片 16 MiB / 分片总计 5 GiB / ZIP 256 MiB） |
| 416 | Range 超出文件范围 |
| 422 | 参数、路径、空间标识、分片编号或文件校验失败 |
| 429 | 公网入口或服务端身份、并发预算超限。应用返回 `Retry-After` |
| 503 | 清理或迁移期间文件操作暂忙，遵循 `Retry-After` 重试 |
| 507 | 写入预留不足、磁盘保护或超出空间及客户端配额（`space quota exceeded` / `client quota exceeded`） |
