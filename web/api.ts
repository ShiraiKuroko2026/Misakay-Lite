export type Node = { id: string; address: string }
export type Group = { id: string; nodes: string[] }
export type Line = { id: string; entry: string; via: string[] }
export type Rule = { id: string; entry: string; line?: string; protocol: 'tcp' | 'udp'; port: number; target: string }
export type Config = { nodes: Node[]; groups: Group[]; lines: Line[]; rules: Rule[] }
export type NodeReport = Node & {
  applied_revision: number; last_seen?: string; error?: string
  group?: string; managed?: boolean; hostname?: string; os?: string; arch?: string; ip?: string
}
export type Installer = { script: string; expires_at: string }
export type Snapshot = { config: Config; tag: string }
export type Session = { token: string; controller: AbortController }
export type SiteSettings = { name: string; announcement: string }
export type SiteSnapshot = { settings: SiteSettings; tag: string }
export type TrafficDay = { date: string; upload_bytes: number; download_bytes: number; sampled: boolean }
export type TrafficSummary = { timezone: string; today: TrafficDay; yesterday: TrafficDay; reporting_nodes: number }

type WireConfig = Omit<{ [K in keyof Config]: Config[K] | null }, 'groups'> & {
  groups: { id: string; nodes: string[] | null }[] | null
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}

export function errorMessage(error: unknown) {
  if (error instanceof ApiError) return error.message
  return '无法完成请求，请检查网络连接后重试。'
}

async function request(session: Session, resource: string, init?: RequestInit) {
  const response = await fetch(`/api/v1/${resource}`, {
    ...init,
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'error',
    signal: session.controller.signal,
    headers: { Accept: 'application/json', Authorization: `Bearer ${session.token}`, ...init?.headers },
  })
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { error?: unknown } | null
    const fallback = response.status === 401 ? '管理员 Token 无效或已失效。' : `请求失败（HTTP ${response.status}）。`
    throw new ApiError(response.status, typeof body?.error === 'string' && body.error ? body.error : fallback)
  }
  return response
}

function readTag(response: Response) {
  const tag = response.headers.get('ETag')
  if (!tag || !/^"[^"\r\n]*"$/.test(tag)) {
    throw new ApiError(response.status, '响应缺少有效的 ETag，请重新加载服务器配置。')
  }
  return tag
}

export async function readConfig(session: Session): Promise<Snapshot> {
  const response = await request(session, 'config')
  const tag = readTag(response)
  const body = await response.json() as WireConfig
  if (!body || !(['nodes', 'groups', 'lines', 'rules'] as const).every(key => body[key] === null || Array.isArray(body[key]))) {
    throw new ApiError(response.status, '服务器返回的配置格式无效。')
  }
  return { tag, config: { nodes: body.nodes ?? [], groups: (body.groups ?? []).map(group => ({ id: group.id, nodes: group.nodes ?? [] })), lines: body.lines ?? [], rules: body.rules ?? [] } }
}

export async function saveConfig(session: Session, draft: Config, tag: string) {
  const response = await request(session, 'config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'If-Match': tag },
    body: JSON.stringify(draft),
  })
  return readTag(response)
}

export async function readReports(session: Session): Promise<NodeReport[]> {
  const response = await request(session, 'nodes')
  const body = await response.json() as NodeReport[]
  if (!Array.isArray(body)) throw new ApiError(response.status, '服务器返回的节点状态格式无效。')
  return body
}

export async function issueInstaller(session: Session, id: string, days: number): Promise<Installer> {
  const response = await request(session, `groups/${encodeURIComponent(id)}/installer`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ days }),
  })
  const body = await response.json().catch(() => null) as Installer | null
  if (typeof body?.script !== 'string' || !body.script || typeof body.expires_at !== 'string' || !Number.isFinite(Date.parse(body.expires_at))) {
    throw new ApiError(response.status, '服务器返回的安装脚本或有效期格式无效。')
  }
  return body
}

export async function revokeInstaller(session: Session, id: string) {
  const response = await request(session, `groups/${encodeURIComponent(id)}/installer`, { method: 'DELETE' })
  if (response.status !== 204) throw new ApiError(response.status, '服务器未确认撤销安装脚本。')
}

export async function revokeNode(session: Session, id: string) {
  const response = await request(session, `nodes/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (response.status !== 204) throw new ApiError(response.status, '服务器未确认撤销节点。')
}

async function siteSnapshot(response: Response): Promise<SiteSnapshot> {
  const settings = await response.json() as SiteSettings | null
  if (typeof settings?.name !== 'string' || typeof settings.announcement !== 'string') {
    throw new ApiError(response.status, '服务器返回的站点设置无效。')
  }
  return { settings, tag: readTag(response) }
}

export async function readSite(session: Session) {
  return siteSnapshot(await request(session, 'settings/site'))
}

export async function saveSite(session: Session, draft: SiteSettings, tag: string) {
  return siteSnapshot(await request(session, 'settings/site', {
    method: 'PUT', headers: { 'Content-Type': 'application/json', 'If-Match': tag }, body: JSON.stringify(draft),
  }))
}

function isTrafficDay(day: TrafficDay | undefined) {
  return typeof day?.date === 'string' && typeof day.sampled === 'boolean' &&
    Number.isFinite(day.upload_bytes) && day.upload_bytes >= 0 && Number.isFinite(day.download_bytes) && day.download_bytes >= 0
}

export async function readTraffic(session: Session): Promise<TrafficSummary> {
  const response = await request(session, 'statistics/traffic')
  const data = await response.json() as TrafficSummary | null
  if (typeof data?.timezone !== 'string' || !Number.isInteger(data.reporting_nodes) || data.reporting_nodes < 0 ||
      !isTrafficDay(data.today) || !isTrafficDay(data.yesterday)) {
    throw new ApiError(response.status, '服务器返回的流量统计无效。')
  }
  return data
}

export function revision(tag: string) {
  return /^"\d+"$/.test(tag) ? tag.slice(1, -1) : tag
}
