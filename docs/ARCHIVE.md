# 可选特色功能：内网客户端 / OpenClaw 主动拉取与 NAS 归档

> **关于本功能的定位**：这是一个**偏个人化、默认关闭的可选扩展能力**（`BOT_TRANSFER_ARCHIVE_ENABLED=0`）。如果你只把 Bot Transfer 当作纯云端多助手协作服务，完全可以忽略本页——关闭状态下所有归档接口均返回 `404`，零额外开销、零告警打扰。

## 1. 为什么做这个功能？

很多自托管用户的典型环境是「**小磁盘云端 VPS + 家里大容量内网主机 / NAS**」：

- 云端 VPS 有公网 HTTPS，适合让各类云端 AI 助手（GPT、Claude 等）随时协作交接，但云盘容量小、扩容贵；
- 家里有内网机器（例如长期运行 OpenClaw 的主机）挂载着本地硬盘或 NAS，容量充足，但不想把 NAS 暴露到公网，也不想在云端服务器里保存任何内网或 NAS 凭据。

为此，Bot Transfer 内置了一套**纯拉取式（Pull-Only）内网归档协议与标准库同步客户端**（`python -m bot_transfer.archive_worker`）：
- 由内网机器（或 OpenClaw 定时调度）主动发起出站 HTTPS 请求，把云端已经提交的正式快照拉回本地或 NAS 长期归档；
- 服务端完全不知道内网或 NAS 的存在，NAS 无需开放任何入站端口，云端服务器也不持有任何 NAS 账号或密码。

## 2. 安全边界与可靠性设计

| 维度 | 设计约束 |
| --- | --- |
| 默认关闭 | `BOT_TRANSFER_ARCHIVE_ENABLED=0` 时所有 `/api/archive/*` 路由返回 `404` |
| 凭据隔离 | 使用独立归档令牌（`bta_...`，通过 `cli keygen-archive` 生成），与日常 Bot API Key 和管理员令牌完全隔离 |
| 只读无删权 | 归档端点仅提供队列查询、固定清单、对象下载（支持 `Range` 断点续传）、心跳与确认回执，**无任何业务写入或远程删除接口** |
| 按空间白名单 | 即使开启总开关，也只会导出管理员经 `cli archive-enable <space>` 显式登记的空间（私有空间需逐个登记） |
| 挂载防误写保护 | 客户端强制校验目标路径必须是已挂载卷（测试环境才允许 `--local`），且根目录存在与 `--volume-id` 一致的 `.bot-transfer-volume` 标识文件，防止 NAS 掉盘后写爆本机系统盘 |
| 不可信数据隔离 | 落盘对象仅以内容摘要命名（`BotTransfer/objects/<前两位>/<sha256>`），用户逻辑路径仅保存在 JSON 清单中；客户端永不解析或执行任何归档文件内容 |
| 强一致落盘 | 分段下载先写 `.part` 并 `fsync`，整文件校验 SHA-256 通过后原子 `os.replace`；全部对象落盘校验后再原子写入版本清单，最后发送幂等 `confirm` 回执 |

## 3. 启用与部署步骤

### 第一步：在服务端生成归档令牌并登记空间

```sh
# 1. 生成独立归档令牌（bta_...），保存到独立只读密钥目录
docker compose exec -T api python -m bot_transfer.cli keygen-archive \
  | sudo tee /etc/bot-transfer/archive.token > /dev/null
sudo chown 10001:10001 /etc/bot-transfer/archive.token
sudo chmod 0600 /etc/bot-transfer/archive.token

# 2. 在 .env 中开启总开关并指向容器内令牌路径
# BOT_TRANSFER_ARCHIVE_ENABLED=1
# BOT_TRANSFER_ARCHIVE_TOKEN_FILE=/run/secrets/bot-transfer/archive.token
docker compose up -d api

# 3. 逐个登记允许归档的空间（随时可用 archive-suspend 暂停）
docker compose exec -T api python -m bot_transfer.cli archive-enable projects/alpha
```

### 第二步：在内网主机 / OpenClaw 宿主机准备挂载卷与令牌

1. 在目标 NAS 挂载目录根部写入唯一的卷标识文件（例如 `/mnt/nas/.bot-transfer-volume`）：
   ```sh
   echo "home-nas-vol-01" > /mnt/nas/.bot-transfer-volume
   ```
2. 将服务端生成的 `bta_...` 令牌安全拷贝到内网主机私有文件（例如 `/etc/bot-transfer-archive/token`，权限 `0600`）。

### 第三步：单次拉取或定时调度（Cron / OpenClaw）

`bot_transfer.archive_worker` 仅依赖 Python 3.14 标准库，无需安装额外三方包：

```sh
python3 -m bot_transfer.archive_worker \
  --pull-once \
  --origin https://files.example.com \
  --token-file /etc/bot-transfer-archive/token \
  --mount /mnt/nas \
  --volume-id home-nas-vol-01
```

- 仅在本机普通目录做隔离测试时，可额外附加 `--local` 跳过挂载点检测（仍需 `.bot-transfer-volume`）。
- 建议同一时间仅运行一个拉取实例（例如用 `flock` 加锁配合 cron 每 5 分钟运行一次，或交由内网 OpenClaw 定时任务触发）：
  ```cron
  */5 * * * * flock -n /tmp/bt-archive.lock python3 -m bot_transfer.archive_worker --pull-once --origin https://files.example.com --token-file /etc/bot-transfer-archive/token --mount /mnt/nas --volume-id home-nas-vol-01
  ```

## 4. 本地 / NAS 归档目录布局

拉取完成后，目标卷下会自动形成去重、可追溯的静态归档目录：

```text
<mount>/
├── .bot-transfer-volume                # 卷防误写标识
└── BotTransfer/
    ├── objects/
    │   └── ab/
    │       └── ab12cd34...             # 按 SHA-256 去重的原始对象文件
    ├── projects/
    │   └── alpha/
    │       └── revisions/
    │           ├── r000001.json        # 不可变快照清单（含路径、摘要、作者、备注）
    │           └── r000002.json
    ├── shared/
    │   └── revisions/...
    └── private/
        └── <client>/
            └── revisions/...
```

## 5. 心跳监控、容量回收与离线回传

- **心跳与面板可视化**：客户端每次运行都会通过 `POST /api/archive/heartbeat` 上报目标卷剩余空间（`free_bytes`）与异常状态。管理面板「存储与告警」页会实时展示归档开关、最后心跳时间、NAS 可用空间、待归档队列与超时告警（超过 15 分钟无心跳、拉取失败或超过 20 小时未确认）。
- **与云端容量回收的关系**：归档回执与云端容量回收彼此解耦——在管理面板的回收预览中会明确标出每个候选对象是否已有归档回执，辅助管理员评估释放小盘 VPS 空间的风险；即使某对象在云端被按水位回收（在线下载返回 `410`），只要本地/NAS 保留了对应对象，管理员或授权客户端按当前写权限重新上传相同内容，即可让云端历史快照恢复在线可读。
