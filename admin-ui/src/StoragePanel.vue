<script setup lang="ts">
import { onMounted, ref } from "vue";
import { adminRequest, formatBytes, formatTime, type AuditEvent } from "./api";

type Policy = { mode:"off"|"preview"|"apply"; minutes:number; low:number; high:number; warn:number };
type Check = {at?:number; deleted_objects?:number; failure?:string; objects_bytes?:number; chunks_bytes?:number;
  missing_objects?:number; unregistered_objects?:number; temporary_files?:number };
interface Status {
  policy: Policy;
  disk: { total_bytes:number; free_bytes:number; used_percent:number; reserved_bytes:number; min_free_bytes:number };
  last: Check; scheduled: Check; due:number;
  upcoming: {sha256:string; published_at:number; size:number}[];
  alerts: {code:string;level:string;message:string;since:number}[];
  events: AuditEvent[];
  archive: {enabled:boolean; failure:boolean; heartbeat:number|null; free_bytes:number|null; last_confirmed:number|null;
    pending:number; overdue:number; queue:{space_id:string; revision:number; created_at:number; missing:number}[]};
  plan: null | {count:number; without_receipt:number; planned_bytes:number; shortfall_bytes:number;
    items:{sha256:string;published_at:number;disk_bytes:number;all_confirmed:boolean}[]};
}
const props = defineProps<{token:string}>();
const emit = defineEmits(["expired","activity","alerts"]);
const state = ref<Status>();
const form = ref<Policy>();
const busy = ref(false);
const error = ref("");
const notice = ref("");
const names = {off:"暂停",preview:"仅预览",apply:"自动回收"};
async function load(action = "") {
  if (busy.value) return;
  if (action === "/policy" && form.value) {
    const p = form.value;
    if (p.low >= p.high || p.warn >= p.high) { error.value="停止和预警阈值都必须低于触发阈值。"; return; }
    const msg = "确认保存策略？" + names[p.mode] + "，每 " + p.minutes + " 分钟检查，" + p.high + "% 触发，" + p.low + "% 停止。";
    if (!window.confirm(msg)) return;
    if (p.mode==="apply" && window.prompt("可能永久删除未归档的唯一副本。输入「启用回收」确认。") !== "启用回收") return;
  }
  busy.value=true;
  error.value=notice.value="";
  try {
    const result = await adminRequest<Status>(props.token,"/storage"+action,
      action ? {method:"POST",body:action==="/policy"?form.value:undefined} : {});
    state.value=result;
    form.value={...result.policy};
    emit("alerts",result.alerts.length);
    emit("activity");
    if(action==="/policy") notice.value="已保存定时策略。";
    if(action==="/preview" && !result.last.failure) notice.value="已完成一次巡检，未删除业务文件。";
  } catch(e) {
    error.value=String(e);
    if(error.value.includes("401")) emit("expired");
  } finally {busy.value=false;}
}
onMounted(()=>load());
</script>

<template>
<section class="stack monitor">
  <div class="row between">
    <div><h1>存储与告警</h1><small class="muted">按写入时间从早到晚回收，保护最近 24 小时的文件。</small></div>
    <div class="row"><button class="ghost" :disabled="busy" @click="load()">刷新</button>
      <button :disabled="busy" @click="load('/preview')">立即巡检预览</button></div>
  </div>
  <div v-if="error" role="alert" class="alert error">{{ error }}</div>
  <div v-if="notice" role="status" class="alert ok">{{ notice }}</div>
  <template v-if="state && form">
    <div class="grid">
      <div class="card kpi"><span>数据盘使用率</span><strong>{{ state.disk.used_percent }}%</strong>
        <progress max="100" :value="state.disk.used_percent"></progress>
        <small class="muted">可用 {{ formatBytes(state.disk.free_bytes) }} / {{ formatBytes(state.disk.total_bytes) }}</small></div>
      <div class="card kpi"><span>分片和合并预留</span><strong>{{ formatBytes(state.disk.reserved_bytes) }}</strong>
        <small class="muted">已写分片 {{ state.last.chunks_bytes == null?'待巡检':formatBytes(state.last.chunks_bytes) }}</small></div>
      <div class="card kpi"><span>定时策略 · 每 {{ state.policy.minutes }} 分钟</span><strong>{{ names[state.policy.mode] }}</strong>
        <small class="muted">下次 {{ state.policy.mode==='off'?'已暂停':formatTime(state.due) }}</small></div>
      <div class="card kpi"><span>当前告警</span><strong :class="{red:state.alerts.length}">{{ state.alerts.length }} 条</strong>
        <small class="muted">上次巡检 {{ formatTime(state.last.at ?? null) }}</small></div>
    </div>
    <div v-if="state.last.failure" class="alert error">巡检未完成 · {{ state.last.failure }}</div>
    <div v-for="a in state.alerts" :key="a.code" class="alert" :class="a.level==='critical'?'error':'secret'">
      <b>{{ a.level==='critical'?'紧急':'提醒' }}</b>　{{ a.message }}　<small>{{ formatTime(a.since) }}</small>
    </div>
    <div class="card">
      <h2>定时巡检与容量回收</h2>
      <form @submit.prevent="load('/policy')">
        <fieldset :disabled="busy" class="row">
          <label>运行模式<select v-model="form.mode"><option value="off">暂停</option><option value="preview">仅预览</option><option value="apply">自动回收</option></select></label>
          <label>间隔（分钟）<input type="number" required min="1" max="1440" v-model.number="form.minutes" /></label>
          <label>预警 %<input type="number" required min="1" max="98" v-model.number="form.warn" /></label>
          <label>触发 %<input type="number" required min="2" max="100" v-model.number="form.high" /></label>
          <label>停止 %<input type="number" required min="1" max="99" v-model.number="form.low" /></label>
          <button type="submit" :class="{danger:form.mode==='apply'}">保存策略</button>
        </fieldset>
      </form>
      <p :class="form.mode==='apply'?'red':'muted'">自动回收可能永久删除唯一副本，包含置顶和最新版本。剩余空间低于 {{formatBytes(state.disk.min_free_bytes)}} 同样触发。仅预览模式不会回收文件。</p>
      <p class="muted">写入保护独立生效，使用率达到 80% 时限制大文件，达到 85% 时暂停新增写入。暂停巡检也会暂停定时告警。</p>
      <small class="muted">上次定时任务 {{ formatTime(state.scheduled.at ?? null) }}　回收 {{ state.scheduled.deleted_objects ?? 0 }} 个对象　缺失 {{ state.last.missing_objects ?? '—' }}　未登记 {{ state.last.unregistered_objects ?? '—' }}</small>
    </div>
    <div class="card">
      <p class="muted">未来一小时满 24 小时的对象（最多 10 个） · {{ state.upcoming.length }} 个</p>
      <details v-if="state.upcoming.length"><summary>查看保护期结束时间</summary><p v-for="r in state.upcoming" :key="r.sha256"><code>{{r.sha256.slice(0,16)}}</code>　{{formatBytes(r.size)}}　{{formatTime(r.published_at+86400)}}</p></details>
      <h2>回收预览 <span class="tag">最早优先</span></h2>
      <template v-if="state.plan">
        <p v-if="state.plan.count">候选 {{ state.plan.count }} 个 · 预计释放 {{ formatBytes(state.plan.planned_bytes) }} · 未完整归档 {{ state.plan.without_receipt }} 个</p>
        <p v-else class="muted">当前没有待回收文件。</p>
        <p v-if="state.plan.shortfall_bytes" class="red">距离目标仍差 {{ formatBytes(state.plan.shortfall_bytes) }}</p>
        <table v-if="state.plan.count"><thead><tr><th>对象摘要（最多展示 30 个）</th><th>最近写入</th><th>容量</th><th>归档回执</th></tr></thead>
        <tbody><tr v-for="i in state.plan.items" :key="i.sha256"><td :title="i.sha256"><code>{{ i.sha256.slice(0,16) }}…</code></td><td>{{ formatTime(i.published_at) }}</td>
        <td>{{ formatBytes(i.disk_bytes) }}</td><td>{{ i.all_confirmed?'完整':'不完整' }}</td></tr></tbody></table>
      </template>
      <div v-else class="red">预览失败，请检查文件完整性。</div>
    </div>
    <div class="card">
      <h2>归档端 <span class="tag" :class="{ok:state.archive.enabled}">{{ state.archive.enabled?'已启用':'已关闭' }}</span></h2>
      <div v-if="!state.archive.enabled" class="muted">未启用拉取。定时巡检不会连接 Claw 或 NAS。</div>
      <template v-else>
        <p v-if="state.archive.failure" class="red">上次归档失败。未确认的在线版本会在归档端下次拉取时重试。</p>
        <p>待归档 {{ state.archive.pending }}　已超时 {{ state.archive.overdue }}　上次心跳 {{ formatTime(state.archive.heartbeat) }}　最后确认 {{ formatTime(state.archive.last_confirmed) }}　可用空间 {{ state.archive.free_bytes===null?'未知':formatBytes(state.archive.free_bytes) }}</p>
        <table><thead><tr><th>空间</th><th>版本</th><th>提交时间</th><th>状态</th></tr></thead>
        <tbody><tr v-for="q in state.archive.queue" :key="q.space_id+':'+q.revision"><td>{{ q.space_id }}</td><td>r{{ q.revision }}</td><td>{{ formatTime(q.created_at) }}</td><td>{{ q.missing?'内容缺失':'等待拉取' }}</td></tr></tbody></table>
      </template>
    </div>
    <div class="card"><h2>近期巡检与回收记录</h2>
      <p v-if="!state.events.length" class="muted">暂无运行记录。</p>
      <table v-else><thead><tr><th>时间</th><th>动作</th><th>结果</th><th>详情</th></tr></thead>
        <tbody><tr v-for="(e,index) in state.events" :key="index"><td>{{ formatTime(e.created_at) }}</td><td>{{ e.action }}</td><td>{{ e.status }}</td><td><span v-if="e.space_id">{{ e.space_id }} r{{e.revision}}　</span>{{ e.detail }} {{ e.target?.slice(0,16) }}</td></tr></tbody></table>
    </div>
  </template>
</section>
</template>

<style scoped>
.monitor .card {overflow:auto; min-width:0}
.monitor .alert {margin:0}
.monitor h1 {font-size:22px;margin-bottom:4px}
.monitor progress {accent-color:#2563eb;width:100%;height:10px}
.monitor .red {color:#b91c1c}
.monitor fieldset {border:0;padding:0;margin:0;align-items:flex-end;gap:16px;min-width:0}
.monitor label {display:grid;gap:6px;color:#475569;font-size:13px}
.monitor input {width:106px}
.monitor td {overflow-wrap:anywhere}
.monitor th {white-space:nowrap}
</style>
