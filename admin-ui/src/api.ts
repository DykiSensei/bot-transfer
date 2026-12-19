export interface AuditEvent {
  id: number;
  created_at: number;
  actor: string | null;
  key_id: string | null;
  action: string;
  space_id: string | null;
  target: string | null;
  revision: number | null;
  status: number;
  detail: string;
}

export interface Overview {
  alert_count: number;
  clients_total: number;
  clients_enabled: number;
  keys_active: number;
  spaces_total: number;
  objects_total: number;
  objects_encrypted: number;
  total_bytes: number;
  active_trash: number;
  encryption_active: boolean;
  master_key_fingerprint: string | null;
  recent_audit: AuditEvent[];
}

export interface ClientKey {
  id: string;
  created_at: number;
  revoked_at: number | null;
  status: "active" | "disabled" | "revoked";
}

export interface ClientGrant {
  space: string;
  prefix: string;
  mode: "read" | "write";
  expires_at: number | null;
  active: boolean;
}

export interface ClientRow {
  id: string;
  enabled: boolean;
  quota_bytes: number | null;
  used_bytes: number;
  keys: ClientKey[];
  grants: ClientGrant[];
}

export interface SpaceUsage {
  unique_bytes: number;
  snapshot_bytes: number;
  trash_bytes: number;
  staged_bytes: number;
  quota_bytes: number | null;
  remaining_bytes: number | null;
}

export interface SpaceRow {
  id: string;
  kind: "project" | "shared" | "private";
  owner: string | null;
  head: number;
  revisions_count: number;
  usage: SpaceUsage;
  grants: Array<{
    client: string;
    prefix: string;
    mode: "read" | "write";
    expires_at: number | null;
    active: boolean;
  }>;
}

export interface RevisionRow {
  revision: number;
  author: string | null;
  message: string;
  created_at: number;
  pinned: boolean;
  base_revision: number | null;
}

export interface TrashRow {
  id: string;
  path: string;
  size: number;
  sha256: string;
  deleted_by: string;
  source_revision: number;
  deleted_in_revision: number;
  deleted_at: number;
  expires_at: number;
}

export async function adminRequest<T>(
  token: string,
  path: string,
  options?: { method?: "GET" | "POST"; body?: unknown }
): Promise<T> {
  let confirmation: string | undefined;
  if (["/gc","/spaces/rollback","/spaces/trash/purge","/spaces/trash/restore","/storage/policy"].includes(path)) {
    confirmation = (await adminRequest<{confirmation:string}>(token,
      "/confirm?path=" + encodeURIComponent(path), {method:"POST"})).confirmation;
  }
  const res = await fetch(`/admin/api${path}`, {
    method: options?.method ?? "GET",
    headers: {
      ...(confirmation ? {"X-Admin-Confirm":confirmation} : {}),
      Authorization: `Bearer ${token}`,
      ...(options?.body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    const detail = typeof data?.detail === "string" ? data.detail : `HTTP ${res.status}`;
    throw new Error(`HTTP ${res.status} · ${detail}`);
  }
  return data as T;
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null) return "无限制";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[idx]}`;
}

export function formatTime(unix: number | null): string {
  if (!unix) return "—";
  return new Date(unix * 1000).toLocaleString("zh-CN", { hour12: false });
}
