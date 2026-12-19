<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { adminRequest, formatTime, type ClientRow } from "./api";

interface McpApproval {
  id: string;
  client: string;
  label: string;
  created_at: number;
  expires_at: number;
}

interface McpGrant {
  id: string;
  oauth_client_id: string;
  client: string;
  client_name: string;
  label: string;
  resource: string;
  scope: string;
  created_at: number;
  last_used_at: number | null;
  revoked_at: number | null;
  status: "active" | "disabled" | "revoked";
}

interface McpStatus {
  enabled: boolean;
  approvals: McpApproval[];
  grants: McpGrant[];
}

const props = defineProps<{ token: string; clients: ClientRow[] }>();
const emit = defineEmits(["expired", "activity"]);

const status = ref<McpStatus | null>(null);
const busy = ref(false);
const error = ref("");
const notice = ref("");
const selectedClient = ref("");
const label = ref("");
const ttlSeconds = ref(300);
const oneTimeCode = ref<{ client: string; label: string; code: string; expires_at: number } | null>(null);

const enabledClients = computed(() => props.clients.filter((c) => c.enabled));

async function load() {
  busy.value = true;
  error.value = "";
  try {
    status.value = await adminRequest<McpStatus>(props.token, "/mcp");
    if (!selectedClient.value && enabledClients.value.length > 0) {
      selectedClient.value = enabledClients.value[0].id;
    }
    emit("activity");
  } catch (e) {
    error.value = String(e);
    if (error.value.includes("401")) emit("expired");
  } finally {
    busy.value = false;
  }
}

async function generateApproval() {
  if (!selectedClient.value) return;
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    const res = await adminRequest<{
      id: string;
      client: string;
      label: string;
      code: string;
      expires_at: number;
    }>(props.token, "/mcp/approvals", {
      method: "POST",
      body: {
        client: selectedClient.value,
        label: label.value.trim(),
        ttl_seconds: Number(ttlSeconds.value) || 300,
      },
    });
    oneTimeCode.value = {
      client: res.client,
      label: res.label,
      code: res.code,
      expires_at: res.expires_at,
    };
    label.value = "";
    notice.value = `已为 ${res.client} 生成一次性 MCP 授权码`;
    await load();
  } catch (e) {
    error.value = String(e);
    if (error.value.includes("401")) emit("expired");
  } finally {
    busy.value = false;
  }
}

async function copyCode() {
  if (!oneTimeCode.value) return;
  await navigator.clipboard.writeText(oneTimeCode.value.code);
  notice.value = "已复制一次性授权码至剪贴板";
}

async function revokeGrant(g: McpGrant) {
  if (!window.confirm(`确认撤销 MCP 授权 ${g.id}（绑定身份 ${g.client}）？撤销后该连接的访问令牌、刷新令牌及临时票据立即失效。`)) {
    return;
  }
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    await adminRequest(props.token, `/mcp/grants/${encodeURIComponent(g.id)}/revoke`, {
      method: "POST",
    });
    notice.value = `已撤销 MCP 授权 ${g.id}`;
    await load();
  } catch (e) {
    error.value = String(e);
    if (error.value.includes("401")) emit("expired");
  } finally {
    busy.value = false;
  }
}

onMounted(() => load());
</script>

<template>
  <section class="stack">
    <div class="row between">
      <div>
        <h1>远程 MCP 授权（OAuth 2.1）</h1>
        <small class="muted">
          使用一次性授权码将云端 AI 客户端（ChatGPT / Claude）绑定到指定 Bot 身份，长期密钥不进入模型上下文。
        </small>
      </div>
      <button class="ghost" :disabled="busy" @click="load">刷新</button>
    </div>

    <div v-if="error" class="alert error">{{ error }}</div>
    <div v-if="notice" class="alert ok">{{ notice }}</div>

    <div v-if="status" class="card row between">
      <div>
        <strong>远程 MCP 开关状态：</strong>
        <span :class="status.enabled ? 'tag ok' : 'tag warn'">
          {{ status.enabled ? "已启用 (/mcp + OAuth 2.1)" : "未启用 (BOT_TRANSFER_MCP_ENABLED=0)" }}
        </span>
      </div>
      <small class="muted">连接地址：<code>https://&lt;your-domain&gt;/mcp</code></small>
    </div>

    <div v-if="oneTimeCode" class="alert secret">
      <div>
        <strong>一次性 MCP 授权码（仅显示一次）</strong> · 绑定身份 <code>{{ oneTimeCode.client }}</code>
        <span v-if="oneTimeCode.label"> · 备注 {{ oneTimeCode.label }}</span>
        · 有效期至 {{ formatTime(oneTimeCode.expires_at) }}
      </div>
      <div class="row" style="margin-top: 8px">
        <code class="secret-val">{{ oneTimeCode.code }}</code>
        <button @click="copyCode">复制</button>
        <button class="ghost" @click="oneTimeCode = null">关闭</button>
      </div>
    </div>

    <div class="card">
      <h2>生成一次性授权码</h2>
      <p class="muted" style="margin-bottom: 12px">
        在 ChatGPT / Claude 添加远程 MCP 并在浏览器跳转到授权确认页时，粘贴此授权码即可完成 OAuth 绑定。
      </p>
      <form class="row wrap" @submit.prevent="generateApproval">
        <select v-model="selectedClient" required>
          <option disabled value="">选择已启用的 Bot 身份</option>
          <option v-for="c in enabledClients" :key="c.id" :value="c.id">{{ c.id }}</option>
        </select>
        <input v-model="label" placeholder="备注（如 Claude Duet / GPT Dots）" maxlength="80" />
        <input
          v-model.number="ttlSeconds"
          type="number"
          min="30"
          max="3600"
          style="max-width: 140px"
          placeholder="有效期秒"
        />
        <button type="submit" :disabled="busy || !selectedClient">生成一次性授权码</button>
      </form>
      <p v-if="enabledClients.length === 0" class="muted" style="margin-top: 8px">
        请先在「客户端与密钥」中创建并启用目标 Bot 身份，再为其生成 MCP 授权码。
      </p>
    </div>

    <div v-if="status && status.approvals.length > 0" class="card">
      <h2>待使用授权码（未消耗）</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>目标身份</th><th>备注</th><th>创建时间</th><th>过期时间</th></tr>
        </thead>
        <tbody>
          <tr v-for="a in status.approvals" :key="a.id">
            <td><code>{{ a.id }}</code></td>
            <td><strong>{{ a.client }}</strong></td>
            <td>{{ a.label || "—" }}</td>
            <td>{{ formatTime(a.created_at) }}</td>
            <td>{{ formatTime(a.expires_at) }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>已连接的 MCP OAuth 授权</h2>
      <table v-if="status && status.grants.length > 0">
        <thead>
          <tr>
            <th>授权 ID</th>
            <th>绑定身份</th>
            <th>客户端名称</th>
            <th>备注</th>
            <th>创建时间</th>
            <th>最近使用</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="g in status.grants" :key="g.id">
            <td><code>{{ g.id }}</code></td>
            <td><strong>{{ g.client }}</strong></td>
            <td>{{ g.client_name || g.oauth_client_id }}</td>
            <td>{{ g.label || "—" }}</td>
            <td>{{ formatTime(g.created_at) }}</td>
            <td>{{ formatTime(g.last_used_at) }}</td>
            <td>
              <span :class="g.status === 'active' ? 'tag ok' : 'tag warn'">{{ g.status }}</span>
            </td>
            <td>
              <button
                v-if="g.status !== 'revoked'"
                class="danger"
                :disabled="busy"
                @click="revokeGrant(g)"
              >
                撤销
              </button>
              <span v-else class="muted">—</span>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted">暂无 MCP OAuth 连接记录。</p>
    </div>
  </section>
</template>
