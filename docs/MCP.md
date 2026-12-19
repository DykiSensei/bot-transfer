# 远程 MCP（Streamable HTTP + OAuth 2.1）接入指南

Bot Transfer 内置原生远程 **Model Context Protocol (MCP)** 服务端（Streamable HTTP）与完整的 **OAuth 2.1 授权服务端**，专用于将 **ChatGPT / Claude 等云端 AI 客户端**安全接入到自托管服务，**彻底避免将长期 API Key 暴露在模型提示词或对话上下文中**。

> 默认开关为关闭（`BOT_TRANSFER_MCP_ENABLED=0`），关闭时 `/mcp`、`/oauth/*` 与 `/.well-known/oauth-*` 均返回 `404`。在 `.env` 中设置 `BOT_TRANSFER_MCP_ENABLED=1` 即可启用。

## 1. 安全设计：一次性管理员授权码（公网无常驻密码）

为了让云端 AI 平台完成浏览器 OAuth 授权，同时**不在公网上暴露任何常驻管理员密码**：

1. 你先通过本地 CLI（`cli mcp-approve <bot_id>`）或 SSH 隧道管理面板「MCP 授权」页，为指定 Bot 身份（如 `gpt`、`claude`）生成一个 **5 分钟有效、单次使用**的授权码（`btm_...`）。
2. 在 ChatGPT 或 Claude 中添加远程 MCP 服务器地址 `https://files.example.com/mcp`，平台会自动完成 RFC 9728 / RFC 8414 元数据发现、RFC 7591 动态客户端注册并打开浏览器授权确认页 `https://files.example.com/oauth/authorize`。
3. 你在页面核对申请客户端名称与回调域名后，粘贴一次性授权码点「批准授权」。
4. 服务端完成 **PKCE (`S256`)** 与 **RFC 8707 `resource`** 校验，向平台底层颁发**短期 Access Token（1 小时，`bto_...`）与轮换式 Refresh Token（30 天，`btr_...`）**。
5. **全程零密钥泄漏**：令牌托管在平台连接器基础设施层，不进入 LLM 上下文；Access Token 受众严格限定在 `/mcp`，无法访问管理面板、归档接口或其他 REST 入口；检测到授权码重放或旧 Refresh Token 复用时自动吊销整组授权。

## 2. 启用与绑定步骤

### 第一步：在服务端开启远程 MCP

在 `.env`（或 `compose.override.yaml`）中设置：

```env
BOT_TRANSFER_MCP_ENABLED=1
```

重启 `api`（以及按需重启 `admin`）：

```sh
docker compose up -d api
curl -sS https://files.example.com/.well-known/oauth-protected-resource/mcp
```

预期返回 JSON，其中 `resource` 为 `https://files.example.com/mcp`。

### 第二步：准备 Bot 身份与空间权限

MCP OAuth 授权严格继承目标 Bot 身份现有的空间、目录前缀与限时权限：

```sh
docker compose exec -T api python -m bot_transfer.cli project-add alpha
docker compose exec -T api python -m bot_transfer.cli client-add claude
docker compose exec -T api python -m bot_transfer.cli grant claude alpha write
```

### 第三步：生成一次性授权码并在云端客户端完成连接

- **方式 A（管理面板）**：经 SSH 隧道打开 `http://127.0.0.1:18081/` → 进入「**MCP 授权**」页 → 选择目标 Bot 身份（如 `claude`）、填写备注（如 `Claude Duet`）→ 点击「**生成一次性授权码**」。
- **方式 B（CLI）**：
  ```sh
  docker compose exec -T api python -m bot_transfer.cli mcp-approve claude --label "Claude Duet"
  ```
- 在 ChatGPT / Claude 的远程 MCP 配置中填写 `https://files.example.com/mcp`，浏览器跳转至授权确认页后粘贴 `btm_...` 授权码点击批准即可。

## 3. 暴露的 MCP 工具清单

所有工具均通过服务端内部模块直接执行（无 Token 透传），严格应用空间/目录授权、目录元数据隐藏、AES-256-GCM 解密、配额、限流与脱敏审计：

| 工具名 | 性质 | 作用 |
| --- | --- | --- |
| `list_spaces` | 只读 | 列出当前身份可见的空间、最新版本与权限范围 |
| `list_files` | 只读 | 列出指定空间快照的文件与显式目录（支持 `revision`、`prefix`） |
| `read_file` | 只读 | 读取并自动解密 UTF-8 文本文件（上限 512 KiB；二进制/大文件提示改用临时票据） |
| `read_bundle` | 只读 | 合并读取多个可读文本文件（自动跳过二进制、依赖目录与 `.env`/密钥等敏感配置） |
| `get_diff` | 只读 | 对比两个版本间的新增、修改与删除清单 |
| `get_history` | 只读 | 查看版本历史（需全空间读权限） |
| `get_usage` | 只读 | 查看空间去重占用与配额余量（需全空间读权限） |
| `commit_changes` | 写入 | 原子提交 1–100 项 `write`（UTF-8 `content` 或大文件 `upload_id`）/ `mkdir` / `move` / `delete`，支持 3-Way 自动合并与幂等重试 |
| `list_trash` | 只读 | 查看当前可见的 30 天回收站条目 |
| `restore_trash` | 写入 | 从回收站恢复文件并生成新版本 |
| `create_download_ticket` | 只读 | 为大文件或二进制文件签发 10 分钟纯 URL 下载票据 `/d/{token}` |
| `create_upload_ticket` | 写入 | 为二进制或大文件签发临时纯 URL 上传票据 `/u/{token}`（单次最高 32 MiB，分片续传最高 5 GiB），上传后把返回的 `upload_id` 传入 `commit_changes` |

### 通过 MCP 上传二进制与大文件（≤ 32 MiB 单次 / ≤ 5 GiB 分片）

为避免把大文件或二进制塞进模型上下文、同时不向模型暴露长期 API Key，上传采用与下载票据 `/d/{token}` 对称的**临时上传票据 `/u/{token}`**（默认 15 分钟有效，仅限目标空间写入权限，撤权立即失效）：

1. 模型调用 MCP 工具 `create_upload_ticket(space="projects/alpha")`，获取 `upload_url`（`https://.../u/{token}`）和 `chunked_init_url`（`https://.../u/{token}/init`）。
2. **≤ 32 MiB 单次上传**：直接向 `upload_url` 发送 `HTTP POST`（支持原始二进制字节流或 `multipart/form-data` 的 `file` 字段，无需 `Authorization` 头），响应返回 `upload_id`。
3. **> 32 MiB 至 5 GiB 分片断点续传**：
   - `POST {chunked_init_url}`（JSON：`total_size`、`sha256`、可选 `chunk_size`）获取 `session_id`、`part_url_template`、`complete_url`；
   - 逐片 `POST` 原始字节至 `part_url_template`（每片 4 KiB–16 MiB，支持 `GET status_url` 断点续传）；
   - `POST {complete_url}` 完成流式拼装与 SHA-256 校验，响应返回 `upload_id`。
4. 模型调用 `commit_changes`，在 `changes` 中用 `{"action": "write", "path": "assets/report.pdf", "upload_id": "up_..."}` 完成原子提交。

## 4. 查看与即时撤销

- **管理面板**：「MCP 授权」页可查看全部连接及其最近使用时间，点击「撤销」立即失效。
- **CLI**：
  ```sh
  docker compose exec -T api python -m bot_transfer.cli mcp-list
  docker compose exec -T api python -m bot_transfer.cli mcp-revoke <grant_id>
  ```
- **级联生效**：撤销 MCP 授权、通过 `POST /oauth/revoke` 注销、停用 Bot 身份（`client-disable`）、撤销写权限或执行 `cli restore` 恢复备份时，关联的 Access Token、Refresh Token 以及由该连接签发的 `/d/{token}` 下载票据与 `/u/{token}` 上传票据均**立即失效**。
