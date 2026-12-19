<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import StoragePanel from "./StoragePanel.vue";
import McpPanel from "./McpPanel.vue";
import {
  adminRequest,
  formatBytes,
  formatTime,
  type AuditEvent,
  type ClientRow,
  type Overview,
  type RevisionRow,
  type SpaceRow,
  type TrashRow,
} from "./api";

type Tab = "overview" | "clients" | "spaces" | "history" | "audit" | "storage" | "mcp";

const tokenInput = ref("");
sessionStorage.removeItem("bt_admin_token");
const token = ref("");
let idle: number;
function resetIdle(){ window.clearTimeout(idle); if(token.value) idle=window.setTimeout(logout,900000); }
const tab = ref<Tab>("overview");
const busy = ref(false);
const errorMsg = ref("");
const noticeMsg = ref("");
const oneTimeSecret = ref<{ client: string; keyId: string; secret: string } | null>(null);

const overview = ref<Overview | null>(null);
const clients = ref<ClientRow[]>([]);
const spaces = ref<SpaceRow[]>([]);
const selectedSpace = ref("");
const revisions = ref<RevisionRow[]>([]);
const trashItems = ref<TrashRow[]>([]);
const auditEvents = ref<AuditEvent[]>([]);

const newClientId = ref("");
const newProjectId = ref("");
const grantForm = ref({
  client: "",
  space: "",
  mode: "write" as "read" | "write",
  prefix: "",
  ttl: "",
});
const auditFilter = ref({ actor: "", space: "", action: "" });

const isAuthed = computed(() => Boolean(token.value));

async function runAction(fn: () => Promise<void>) {
  errorMsg.value = "";
  noticeMsg.value = "";
  busy.value = true;
  try {
    await fn();
    resetIdle();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    errorMsg.value = msg;
    if (msg.includes("401") || msg.includes("admin credentials")) {
      logout();
    }
  } finally {
    busy.value = false;
  }
}

async function login() {
  const candidate = tokenInput.value.trim();
  if (!candidate) return;
  await runAction(async () => {
    token.value = (await adminRequest<{session:string}>(candidate,"/session",{method:"POST"})).session;
    tokenInput.value = "";
    await refreshAll();
  });
}

function logout() {
  if(token.value) void adminRequest(token.value,"/logout",{method:"POST"}).catch(()=>{});
  window.clearTimeout(idle);
  token.value = "";
  tokenInput.value = "";
  tab.value = "overview";
  clients.value = []; spaces.value = []; overview.value=null; revisions.value=[]; trashItems.value=[]; auditEvents.value=[];
  oneTimeSecret.value = null;
}

async function refreshAll() {
  if (!token.value) return;
  const [ov, cl, sp] = await Promise.all([
    adminRequest<Overview>(token.value, "/overview"),
    adminRequest<{ clients: ClientRow[] }>(token.value, "/clients"),
    adminRequest<{ spaces: SpaceRow[] }>(token.value, "/spaces"),
  ]);
  overview.value = ov;
  clients.value = cl.clients;
  spaces.value = sp.spaces;
  if (!selectedSpace.value && sp.spaces.length > 0) {
    selectedSpace.value = sp.spaces[0].id;
  }
  if (!grantForm.value.client && cl.clients.length > 0) {
    grantForm.value.client = cl.clients[0].id;
  }
  if (!grantForm.value.space && sp.spaces.length > 0) {
    grantForm.value.space = sp.spaces[0].id;
  }
  if (tab.value === "history" && selectedSpace.value) {
    await loadSpaceDetails();
  }
  if (tab.value === "audit") {
    await loadAudit();
  }
}

async function loadSpaceDetails() {
  if (!selectedSpace.value) return;
  const q = encodeURIComponent(selectedSpace.value);
  const [revRes, trashRes] = await Promise.all([
    adminRequest<{ revisions: RevisionRow[] }>(token.value, `/spaces/revisions?space=${q}&limit=50`),
    adminRequest<{ items: TrashRow[] }>(token.value, `/spaces/trash?space=${q}`),
  ]);
  revisions.value = revRes.revisions;
  trashItems.value = trashRes.items;
}

async function loadAudit() {
  const params = new URLSearchParams({ limit: "100" });
  if (auditFilter.value.actor.trim()) params.set("actor", auditFilter.value.actor.trim());
  if (auditFilter.value.space.trim()) params.set("space", auditFilter.value.space.trim());
  if (auditFilter.value.action.trim()) params.set("action", auditFilter.value.action.trim());
  const res = await adminRequest<{ events: AuditEvent[] }>(token.value, `/audit?${params}`);
  auditEvents.value = res.events;
}

async function switchTab(next: Tab) {
  tab.value = next;
  await runAction(async () => {
    if (next === "history") await loadSpaceDetails();
    else if (next === "audit") await loadAudit();
    else await refreshAll();
  });
}

async function createClient() {
  const id = newClientId.value.trim();
  if (!id) return;
  await runAction(async () => {
    const res = await adminRequest<{ id: string; key_id: string; secret: string }>(
      token.value,
      "/clients",
      { method: "POST", body: { id } }
    );
    oneTimeSecret.value = { client: res.id, keyId: res.key_id, secret: res.secret };
    newClientId.value = "";
    noticeMsg.value = `已创建客户端 ${res.id} 并初始化 private/${res.id}`;
    await refreshAll();
  });
}

async function toggleClient(c: ClientRow) {
  await runAction(async () => {
    const action = c.enabled ? "disable" : "enable";
    await adminRequest(token.value, `/clients/${c.id}/${action}`, { method: "POST" });
    noticeMsg.value = `已${c.enabled ? "停用" : "启用"}客户端 ${c.id}`;
    await refreshAll();
  });
}

async function issueKey(clientId: string) {
  await runAction(async () => {
    const res = await adminRequest<{ client: string; key_id: string; secret: string }>(
      token.value,
      `/clients/${clientId}/keys`,
      { method: "POST" }
    );
    oneTimeSecret.value = { client: res.client, keyId: res.key_id, secret: res.secret };
    noticeMsg.value = `已为 ${clientId} 签发新密钥`;
    await refreshAll();
  });
}

async function revokeKey(keyId: string) {
  await runAction(async () => {
    await adminRequest(token.value, `/keys/${encodeURIComponent(keyId)}/revoke`, { method: "POST" });
    noticeMsg.value = `已永久撤销密钥 ${keyId}`;
    await refreshAll();
  });
}

async function createProject() {
  const id = newProjectId.value.trim();
  if (!id) return;
  await runAction(async () => {
    await adminRequest(token.value, "/projects", { method: "POST", body: { id } });
    newProjectId.value = "";
    noticeMsg.value = `已创建项目 projects/${id}`;
    await refreshAll();
  });
}

async function submitGrant() {
  const ttl = grantForm.value.ttl.trim() ? Number(grantForm.value.ttl.trim()) : null;
  await runAction(async () => {
    await adminRequest(token.value, "/grants", {
      method: "POST",
      body: {
        client: grantForm.value.client,
        space: grantForm.value.space,
        mode: grantForm.value.mode,
        prefix: grantForm.value.prefix.trim(),
        ttl_seconds: ttl,
      },
    });
    noticeMsg.value = `已更新授权：${grantForm.value.client} -> ${grantForm.value.space}`;
    await refreshAll();
  });
}

async function revokeGrant(client: string, space: string, prefix: string) {
  await runAction(async () => {
    await adminRequest(token.value, "/grants/revoke", {
      method: "POST",
      body: { client, space, prefix, all: false },
    });
    noticeMsg.value = `已撤销授权：${client} (${space} ${prefix || "*"})`;
    await refreshAll();
  });
}

async function setQuota(space: string) {
  const raw = window.prompt(`为 ${space} 设置配额（字节数，留空表示无限制）：`);
  if (raw === null) return;
  const quota_bytes = raw.trim() === "" ? null : Number(raw.trim());
  await runAction(async () => {
    await adminRequest(token.value, "/spaces/quota", {
      method: "POST",
      body: { space, quota_bytes },
    });
    noticeMsg.value = `已更新 ${space} 配额`;
    await refreshAll();
  });
}

async function togglePin(rev: RevisionRow) {
  await runAction(async () => {
    await adminRequest(token.value, "/spaces/pin", {
      method: "POST",
      body: { space: selectedSpace.value, revision: rev.revision, pinned: !rev.pinned },
    });
    await loadSpaceDetails();
  });
}

async function doRollback(rev: RevisionRow) {
  if (!window.confirm(`确认将 ${selectedSpace.value} 回滚至 r${rev.revision}？（将生成新版本，保留历史）`)) {
    return;
  }
  await runAction(async () => {
    const res = await adminRequest<{ revision: number }>(token.value, "/spaces/rollback", {
      method: "POST",
      body: { space: selectedSpace.value, revision: rev.revision },
    });
    noticeMsg.value = `已回滚至 r${rev.revision}，新版本为 r${res.revision}`;
    await refreshAll();
    await loadSpaceDetails();
  });
}

async function doRestoreTrash(item: TrashRow) {
  if(!window.confirm("确认恢复此文件并覆盖同名文件？")) return;
  await runAction(async () => {
    const res = await adminRequest<{ revision: number }>(token.value, "/spaces/trash/restore", {
      method: "POST",
      body: { space: selectedSpace.value, trash_id: item.id, overwrite: true },
    });
    noticeMsg.value = `已恢复 ${item.path}，生成版本 r${res.revision}`;
    await refreshAll();
    await loadSpaceDetails();
  });
}

async function doPurgeTrash(item: TrashRow) {
  if (!window.confirm(`确认永久移除回收站条目 ${item.path}？`)) return;
  await runAction(async () => {
    await adminRequest(token.value, "/spaces/trash/purge", {
      method: "POST",
      body: { space: selectedSpace.value, mode: "id", trash_id: item.id },
    });
    noticeMsg.value = `已移除回收站条目 ${item.id}`;
    await loadSpaceDetails();
  });
}

async function triggerGc() {
  if(!window.confirm("确认清理过期临时数据和无引用对象？")) return;
  await runAction(async () => {
    const stats = await adminRequest<Record<string, number>>(token.value, "/gc", { method: "POST" });
    noticeMsg.value = `GC 完成：裁剪版本 ${stats.pruned_revisions}，删除孤立对象 ${stats.deleted_objects}，清理过期会话 ${stats.expired_sessions}`;
    await refreshAll();
  });
}

async function copySecret() {
  if (!oneTimeSecret.value) return;
  await navigator.clipboard.writeText(oneTimeSecret.value.secret);
  noticeMsg.value = "已复制密钥至剪贴板，请立即妥善保存";
}

onMounted(() => {
  resetIdle();
});
onUnmounted(()=>window.clearTimeout(idle));
</script>

<template>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <strong>Bot Transfer</strong>
        <span class="badge">管理面板</span>
      </div>
      <nav v-if="isAuthed" class="nav">
        <button :class="{ active: tab === 'overview' }" @click="switchTab('overview')">总览</button>
        <button :class="{ active: tab === 'storage' }" @click="switchTab('storage')">存储与告警</button>
        <button :class="{ active: tab === 'mcp' }" @click="switchTab('mcp')">MCP 授权</button>
        <button :class="{ active: tab === 'clients' }" @click="switchTab('clients')">客户端与密钥</button>
        <button :class="{ active: tab === 'spaces' }" @click="switchTab('spaces')">空间与授权</button>
        <button :class="{ active: tab === 'history' }" @click="switchTab('history')">版本与回收站</button>
        <button :class="{ active: tab === 'audit' }" @click="switchTab('audit')">审计日志</button>
        <button class="ghost" @click="logout">退出</button>
      </nav>
    </header>

    <main class="container">
      <section v-if="!isAuthed" class="card login-card">
        <h1>管理员认证</h1>
        <p class="muted">仅限通过 SSH 隧道或私有网络访问。请输入服务端配置的管理员令牌。</p>
        <form class="row" @submit.prevent="login">
          <input
            v-model="tokenInput"
            type="password"
            placeholder="BOT_TRANSFER_ADMIN_TOKEN"
            autocomplete="off"
            required
          />
          <button type="submit" :disabled="busy">登录</button>
        </form>
        <p v-if="errorMsg" class="alert error">{{ errorMsg }}</p>
      </section>

      <template v-else>
        <div v-if="errorMsg" class="alert error">{{ errorMsg }}</div>
        <div v-if="noticeMsg" class="alert ok">{{ noticeMsg }}</div>

        <div v-if="oneTimeSecret" class="alert secret">
          <div>
            <strong>一次性密钥（仅显示一次）</strong> · 客户端 <code>{{ oneTimeSecret.client }}</code> ·
            ID <code>{{ oneTimeSecret.keyId }}</code>
          </div>
          <div class="row" style="margin-top: 8px">
            <code class="secret-val">{{ oneTimeSecret.secret }}</code>
            <button @click="copySecret">复制</button>
            <button class="ghost" @click="oneTimeSecret = null">我已保存</button>
          </div>
        </div>

        <div v-if="tab!=='storage' && overview?.alert_count" class="alert secret row between">
          <strong>有 {{ overview.alert_count }} 条存储告警待查看</strong>
          <button class="ghost" @click="switchTab('storage')">查看详情</button>
        </div>
        <!-- Overview -->
        <section v-if="tab === 'overview' && overview" class="stack">
          <div class="grid">
            <div class="card kpi">
              <span>客户端（启用/总数）</span>
              <strong>{{ overview.clients_enabled }} / {{ overview.clients_total }}</strong>
            </div>
            <div class="card kpi">
              <span>活跃密钥</span>
              <strong>{{ overview.keys_active }}</strong>
            </div>
            <div class="card kpi">
              <span>工作空间</span>
              <strong>{{ overview.spaces_total }}</strong>
            </div>
            <div class="card kpi">
              <span>对象存储（已加密/总数）</span>
              <strong>{{ overview.objects_encrypted }} / {{ overview.objects_total }}</strong>
              <small class="muted">{{ formatBytes(overview.total_bytes) }}</small>
            </div>
          </div>

          <div class="card row between">
            <div>
              <strong>静态加密状态：</strong>
              <span :class="overview.encryption_active ? 'tag ok' : 'tag warn'">
                {{ overview.encryption_active ? `已启用 (指纹 ${overview.master_key_fingerprint})` : "未配置主密钥（明文模式）" }}
              </span>
            </div>
            <button :disabled="busy" @click="triggerGc">立即执行安全 GC</button>
          </div>

          <div class="card">
            <h2>最近审计事件</h2>
            <table>
              <thead>
                <tr><th>时间</th><th>操作者</th><th>动作</th><th>空间/目标</th><th>状态</th><th>摘要</th></tr>
              </thead>
              <tbody>
                <tr v-for="e in overview.recent_audit" :key="e.id">
                  <td>{{ formatTime(e.created_at) }}</td>
                  <td>{{ e.actor || "—" }}</td>
                  <td><code>{{ e.action }}</code></td>
                  <td>{{ e.space_id || e.target || "—" }}</td>
                  <td>{{ e.status }}</td>
                  <td class="muted">{{ e.detail || "—" }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <StoragePanel v-if="tab === 'storage'" :token="token" @expired="logout" @activity="resetIdle"
          @alerts="count => { if (overview) overview.alert_count = count }" />

        <McpPanel v-if="tab === 'mcp'" :token="token" :clients="clients" @expired="logout" @activity="resetIdle" />

        <!-- Clients -->
        <section v-if="tab === 'clients'" class="stack">
          <div class="card">
            <h2>新增客户端</h2>
            <form class="row" @submit.prevent="createClient">
              <input v-model="newClientId" placeholder="客户端 ID（如 bot-4）" required />
              <button type="submit" :disabled="busy">创建并签发密钥</button>
            </form>
          </div>

          <div v-for="c in clients" :key="c.id" class="card">
            <div class="row between">
              <div>
                <strong>{{ c.id }}</strong>
                <span :class="c.enabled ? 'tag ok' : 'tag warn'">{{ c.enabled ? "已启用" : "已停用" }}</span>
                <span class="muted">已用 {{ formatBytes(c.used_bytes) }} / 配额 {{ formatBytes(c.quota_bytes) }}</span>
              </div>
              <div class="row">
                <button :disabled="busy || !c.enabled" @click="issueKey(c.id)">签发新密钥</button>
                <button class="ghost" :disabled="busy" @click="toggleClient(c)">
                  {{ c.enabled ? "停用" : "启用" }}
                </button>
              </div>
            </div>
            <table>
              <thead><tr><th>密钥 ID</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead>
              <tbody>
                <tr v-for="k in c.keys" :key="k.id">
                  <td><code>{{ k.id }}</code></td>
                  <td>{{ k.status }}</td>
                  <td>{{ formatTime(k.created_at) }}</td>
                  <td>
                    <button v-if="k.status !== 'revoked'" class="danger" :disabled="busy" @click="revokeKey(k.id)">
                      撤销
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- Spaces & Grants -->
        <section v-if="tab === 'spaces'" class="stack">
          <div class="grid-2">
            <div class="card">
              <h2>新建项目空间</h2>
              <form class="row" @submit.prevent="createProject">
                <input v-model="newProjectId" placeholder="项目 ID（如 alpha）" required />
                <button type="submit" :disabled="busy">创建项目</button>
              </form>
            </div>
            <div class="card">
              <h2>授予空间/目录权限</h2>
              <form class="stack-sm" @submit.prevent="submitGrant">
                <div class="row">
                  <select v-model="grantForm.client">
                    <option v-for="c in clients" :key="c.id" :value="c.id">{{ c.id }}</option>
                  </select>
                  <select v-model="grantForm.space">
                    <option v-for="s in spaces" :key="s.id" :value="s.id">{{ s.id }}</option>
                  </select>
                  <select v-model="grantForm.mode">
                    <option value="read">只读</option>
                    <option value="write">读写</option>
                  </select>
                </div>
                <div class="row">
                  <input v-model="grantForm.prefix" placeholder="目录前缀（留空为整空间，如 reports/）" />
                  <input v-model="grantForm.ttl" placeholder="限时秒数（留空为永久）" />
                  <button type="submit" :disabled="busy">授权</button>
                </div>
              </form>
            </div>
          </div>

          <div v-for="s in spaces" :key="s.id" class="card">
            <div class="row between">
              <div>
                <strong>{{ s.id }}</strong>
                <span class="tag">{{ s.kind }}</span>
                <span class="muted">当前 r{{ s.head }}（共 {{ s.revisions_count }} 版）</span>
                <span class="muted">· 占用 {{ formatBytes(s.usage.unique_bytes) }} / 配额 {{ formatBytes(s.usage.quota_bytes) }}</span>
              </div>
              <button class="ghost" :disabled="busy" @click="setQuota(s.id)">设置配额</button>
            </div>
            <table v-if="s.grants.length">
              <thead><tr><th>客户端</th><th>前缀</th><th>模式</th><th>有效期</th><th>操作</th></tr></thead>
              <tbody>
                <tr v-for="g in s.grants" :key="g.client + ':' + g.prefix">
                  <td>{{ g.client }}</td>
                  <td><code>{{ g.prefix || "*" }}</code></td>
                  <td>{{ g.mode }}</td>
                  <td>{{ g.expires_at ? formatTime(g.expires_at) : "永久" }}</td>
                  <td>
                    <button class="danger" :disabled="busy" @click="revokeGrant(g.client, s.id, g.prefix)">
                      撤权
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- History & Trash -->
        <section v-if="tab === 'history'" class="stack">
          <div class="card row">
            <label>选择空间：</label>
            <select v-model="selectedSpace" @change="runAction(loadSpaceDetails)">
              <option v-for="s in spaces" :key="s.id" :value="s.id">{{ s.id }} (r{{ s.head }})</option>
            </select>
          </div>

          <div class="card">
            <h2>版本历史</h2>
            <table>
              <thead><tr><th>版本</th><th>作者</th><th>备注</th><th>时间</th><th>置顶</th><th>操作</th></tr></thead>
              <tbody>
                <tr v-for="r in revisions" :key="r.revision">
                  <td><code>r{{ r.revision }}</code></td>
                  <td>{{ r.author || "系统/管理员" }}</td>
                  <td>{{ r.message || "—" }}</td>
                  <td>{{ formatTime(r.created_at) }}</td>
                  <td>{{ r.pinned ? "已置顶" : "—" }}</td>
                  <td class="row">
                    <button class="ghost" :disabled="busy" @click="togglePin(r)">
                      {{ r.pinned ? "取消置顶" : "置顶" }}
                    </button>
                    <button :disabled="busy" @click="doRollback(r)">回滚到此版</button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="card">
            <h2>回收站</h2>
            <p v-if="!trashItems.length" class="muted">当前空间无活跃回收站条目。</p>
            <table v-else>
              <thead><tr><th>路径</th><th>大小</th><th>删除者</th><th>到期时间</th><th>操作</th></tr></thead>
              <tbody>
                <tr v-for="t in trashItems" :key="t.id">
                  <td><code>{{ t.path }}</code></td>
                  <td>{{ formatBytes(t.size) }}</td>
                  <td>{{ t.deleted_by }}</td>
                  <td>{{ formatTime(t.expires_at) }}</td>
                  <td class="row">
                    <button :disabled="busy" @click="doRestoreTrash(t)">恢复</button>
                    <button class="danger" :disabled="busy" @click="doPurgeTrash(t)">永久移除</button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- Audit -->
        <section v-if="tab === 'audit'" class="stack">
          <div class="card">
            <form class="row" @submit.prevent="runAction(loadAudit)">
              <input v-model="auditFilter.actor" placeholder="操作者（如 gpt / admin）" />
              <input v-model="auditFilter.space" placeholder="空间（如 projects/alpha）" />
              <input v-model="auditFilter.action" placeholder="动作（如 commit.publish）" />
              <button type="submit" :disabled="busy">筛选</button>
            </form>
          </div>
          <div class="card">
            <h2>脱敏审计日志</h2>
            <table>
              <thead>
                <tr><th>ID</th><th>时间</th><th>操作者</th><th>密钥 ID</th><th>动作</th><th>空间</th><th>目标</th><th>状态</th><th>详情</th></tr>
              </thead>
              <tbody>
                <tr v-for="e in auditEvents" :key="e.id">
                  <td>{{ e.id }}</td>
                  <td>{{ formatTime(e.created_at) }}</td>
                  <td>{{ e.actor || "—" }}</td>
                  <td><code>{{ e.key_id || "—" }}</code></td>
                  <td><code>{{ e.action }}</code></td>
                  <td>{{ e.space_id || "—" }}</td>
                  <td>{{ e.target || "—" }}</td>
                  <td>{{ e.status }}</td>
                  <td class="muted">{{ e.detail || "—" }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>
    </main>
  </div>
</template>

<style>
:root {
  color-scheme: light;
  font-family: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background: #f5f7fa;
  color: #1f2937;
}
* { box-sizing: border-box; }
body { margin: 0; }
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  padding: 12px 24px; background: #0f172a; color: #f8fafc;
}
.brand { display: flex; align-items: center; gap: 10px; font-size: 16px; }
.badge { font-size: 12px; padding: 2px 8px; border-radius: 999px; background: #1e293b; color: #93c5fd; }
.nav { display: flex; gap: 8px; flex-wrap: wrap; }
.nav button { background: transparent; color: #cbd5e1; border: 1px solid transparent; padding: 6px 12px; border-radius: 6px; cursor: pointer; }
.nav button.active { background: #1d4ed8; color: #fff; }
.container { max-width: 1120px; margin: 24px auto; padding: 0 16px 40px; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px 20px; }
.login-card { max-width: 480px; margin: 64px auto; }
.stack { display: flex; flex-direction: column; gap: 16px; }
.stack-sm { display: flex; flex-direction: column; gap: 8px; }
.row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.between { justify-content: space-between; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
.kpi { display: flex; flex-direction: column; gap: 6px; }
.kpi strong { font-size: 24px; }
h1, h2 { margin: 0 0 12px; font-size: 17px; }
input, select { padding: 7px 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 14px; }
button { background: #2563eb; color: #fff; border: none; padding: 7px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; }
button:disabled { opacity: 0.5; cursor: not-allowed; }
button.ghost { background: #e2e8f0; color: #1e293b; }
button.danger { background: #dc2626; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { text-align: left; padding: 8px; border-bottom: 1px solid #e2e8f0; }
th { color: #64748b; font-weight: 600; }
.muted { color: #64748b; font-size: 13px; }
.tag { display: inline-block; font-size: 12px; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; margin: 0 6px; }
.tag.ok { background: #dcfce7; color: #166534; }
.tag.warn { background: #fef3c7; color: #92400e; }
.alert { padding: 12px 14px; border-radius: 8px; margin-bottom: 12px; font-size: 14px; }
.alert.error { background: #fee2e2; color: #991b1b; }
.alert.ok { background: #dcfce7; color: #166534; }
.alert.secret { background: #fef9c3; color: #854d0e; border: 1px solid #fde047; }
.secret-val { background: #fff; padding: 4px 8px; border-radius: 4px; word-break: break-all; }
@media(max-width:800px){
  .topbar {flex-direction:column;align-items:flex-start;gap:12px}
  .nav {gap:4px}
  .card {max-width:100%;overflow:auto}
  .grid-2 {grid-template-columns:1fr}
}
</style>
