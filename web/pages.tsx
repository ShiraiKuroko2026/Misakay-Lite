import type { ReactNode } from 'react'
import { revision, type Config, type Group, type Node, type NodeReport, type TrafficDay, type TrafficSummary } from './api'
import { labels, type Entity, type Kind } from './model'

export type Page = 'overview' | 'site' | Kind
export const sections: { page: Page; label: string; navLabel?: string }[] = [
  { page: 'overview', label: '仪表盘' },
  { page: 'site', label: '站点管理', navLabel: '站点' },
  { page: 'nodes', label: '节点' },
  { page: 'groups', label: '节点组' },
  { page: 'lines', label: '预设线路', navLabel: '线路' },
  { page: 'rules', label: '转发规则', navLabel: '规则' },
]

const heartbeatPeriod = 15_000
const dateTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium', hour12: false })

function seenAt(report?: NodeReport) {
  return report?.last_seen ? Date.parse(report.last_seen) : NaN
}

function heartbeat(report: NodeReport | undefined, now: number) {
  const time = seenAt(report)
  if (!Number.isFinite(time)) return { label: '未上报', tone: 'neutral' } as const
  if (now - time > heartbeatPeriod * 3) return { label: '心跳超时', tone: 'warning' } as const
  return { label: '心跳正常', tone: 'good' } as const
}

function ReportCells({ report, now, tag, available }: { report?: NodeReport; now: number; tag: string; available: boolean }) {
  const status = available ? heartbeat(report, now) : { label: '未知', tone: 'neutral' }
  const lastSeen = seenAt(report)
  const seen = Number.isFinite(lastSeen)
  const applied = seen && report?.applied_revision !== undefined ? String(report.applied_revision) : undefined
  const current = revision(tag)
  return <>
    <td><span className={`badge ${status.tone}`}><span className="status-dot" />{status.label}</span></td>
    <td className="date-cell">{seen ? <time dateTime={report?.last_seen}>{dateTime.format(lastSeen)}</time> : <span className="muted">—</span>}</td>
    <td>{applied !== undefined ? <div className="revision-cell"><code>r{applied}</code>{/^\d+$/.test(current) && applied !== current && <span className="badge warning">版本不同</span>}</div> : <span className="muted">—</span>}</td>
    <td>{report?.error ? <span className="node-error">{report.error}</span> : <span className="muted">—</span>}</td>
  </>
}

function Empty({ title, children }: { title: string; children: ReactNode }) {
  return <div className="empty"><strong>{title}</strong><p>{children}</p></div>
}

type Live = { reports: NodeReport[] | null; now: number; tag: string }

function managedNodes(config: Config, reports: NodeReport[] | null) {
  const staticIds = new Set(config.nodes.map(node => node.id))
  return reports?.filter(report => report.managed && !staticIds.has(report.id)) ?? []
}

const byteUnits = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
const byteNumber = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 })

function formatBytes(bytes: number) {
  let unit = 0
  while (bytes >= 1024 && unit < byteUnits.length - 1) {
    bytes /= 1024
    unit++
  }
  return `${byteNumber.format(bytes)} ${byteUnits[unit]}`
}

function TrafficPeriod({ label, day }: { label: string; day: TrafficDay }) {
  return <div className="traffic-period">
    <div className="traffic-heading"><h3>{label}</h3><time dateTime={day.date}>{day.date}</time></div>
    {day.sampled ? <dl className="traffic-directions">
      <div><dt>上行</dt><dd>{formatBytes(day.upload_bytes)}</dd></div>
      <div><dt>下行</dt><dd>{formatBytes(day.download_bytes)}</dd></div>
    </dl> : <p className="traffic-meta">暂无有效采样</p>}
  </div>
}

export function Overview({ config, reports, now, tag, traffic, onPage }: Live & { config: Config; traffic: TrafficSummary | null; onPage: (page: Page) => void }) {
  const nodes = [...config.nodes, ...managedNodes(config, reports)]
  const byId = new Map(reports?.map(report => [report.id, report]))
  const counts = { good: 0, warning: 0, neutral: 0 }
  for (const node of nodes) counts[heartbeat(byId.get(node.id), now).tone]++
  const recent = reports?.filter(report => Number.isFinite(seenAt(report))).sort((a, b) => seenAt(b) - seenAt(a)).slice(0, 6) ?? []
  const totals = { nodes: reports ? nodes.length : '—', groups: config.groups.length, lines: config.lines.length, rules: config.rules.length }
  return <>
    <ul className="stats" role="list" aria-label="配置与节点概况">{(['nodes', 'groups', 'lines', 'rules'] as const).map(kind => <li key={kind}>
      <button type="button" className="stat" onClick={() => onPage(kind)}>
        <span className="stat-label">{labels[kind]}</span><strong>{totals[kind]}</strong>
        {kind === 'nodes' && <span className="stat-detail">{reports ? `正常 ${counts.good} · 超时 ${counts.warning} · 未上报 ${counts.neutral}` : `状态待获取 · 手动 ${config.nodes.length} 个`}</span>}
      </button>
    </li>)}</ul>
    <section className="traffic-section" aria-labelledby="traffic-title">
      <div className="panel-heading"><h2 id="traffic-title">入口流量</h2>{traffic && <span className="traffic-meta">{traffic.timezone} · 近 45 秒上报：{traffic.reporting_nodes} 个节点</span>}</div>
      {traffic ? <div className="traffic-grid">
        <TrafficPeriod label="今日" day={traffic.today} />
        <TrafficPeriod label="昨日" day={traffic.yesterday} />
      </div> : <p className="empty">流量数据未获取</p>}
    </section>
    <section className="panel" aria-labelledby="recent-title">
      <div className="panel-heading"><h2 id="recent-title">近期心跳</h2><button className="button quiet" onClick={() => onPage('nodes')}>全部节点</button></div>
      {recent.length > 0 ? <NodeTable nodes={recent} reports={reports} now={now} tag={tag} /> : <p className="empty">{reports ? '暂无心跳记录，等待 Agent 上报。' : '等待获取节点状态。'}</p>}
    </section>
  </>
}

type Actions = {
  edit: (entity: Entity) => void; remove: (entity: Entity) => void; disabled: boolean
  installer: (id: string) => void; revoke: (id: string) => void
}

function RowActions({ entity, actions }: { entity: Entity; actions: Actions }) {
  return <div className="row-actions">
    {'nodes' in entity && <button className="button subtle compact" disabled={actions.disabled} aria-label={`生成安装脚本：${entity.id}`} onClick={() => actions.installer(entity.id)}>生成安装脚本</button>}
    <button className="button quiet compact" disabled={actions.disabled} aria-label={`编辑 ${entity.id}`} onClick={() => actions.edit(entity)}>编辑</button>
    <button className="button remove compact" disabled={actions.disabled} aria-label={`删除 ${entity.id}`} onClick={() => actions.remove(entity)}>删除</button>
  </div>
}

function NodeTable({ nodes, reports, now, tag, actions }: Live & { nodes: (Node | NodeReport)[]; actions?: Actions }) {
  const byId = new Map(reports?.map(report => [report.id, report]))
  return <div className="table-wrap" tabIndex={0} role="region" aria-label="节点状态表">
    <table><thead><tr><th scope="col">节点 ID / 互联地址</th><th scope="col">来源 / 节点组</th><th scope="col">心跳状态</th><th scope="col">最后心跳</th><th scope="col">已应用版本</th><th scope="col">上报错误</th>{actions && <th scope="col" className="end">操作</th>}</tr></thead>
      <tbody>{nodes.map(node => {
        const report = byId.get(node.id)
        const managed = 'managed' in node && node.managed
        const platform = managed ? [node.os, node.arch].filter(Boolean).join(' / ') : ''
        const metadata = managed ? [node.hostname, platform, node.ip].filter(Boolean).join(' · ') : ''
        return <tr key={node.id}>
          <td><div className="identity"><code>{node.id}</code>{node.address && <span>{node.address}</span>}{metadata && <span>{metadata}</span>}</div></td>
          <td><div className="chips"><span className={`badge ${managed ? 'good' : 'neutral'}`}>{managed ? '自动注册' : '手动配置'}</span>{managed && node.group && <code className="chip">{node.group}</code>}</div></td>
          <ReportCells report={report} now={now} tag={tag} available={reports !== null} />
          {actions && <td className="end">{managed ? <div className="row-actions"><button className="button remove compact" disabled={actions.disabled} aria-label={`撤销节点 ${node.id}`} onClick={() => actions.revoke(node.id)}>撤销节点</button></div> : <RowActions entity={node} actions={actions} />}</td>}
        </tr>
      })}</tbody></table>
  </div>
}

function GroupMembers({ group, managed, available }: { group: Group; managed: NodeReport[]; available: boolean }) {
  return <div className="identity">
    <span>{available ? `共 ${group.nodes.length + managed.length} 个 · 自动注册 ${managed.length} 个 · 手动 ${group.nodes.length} 个` : `手动 ${group.nodes.length} 个 · 自动注册状态待获取`}</span>
    {managed.length > 0 && <div className="chips">{managed.map(node => <code key={node.id} className="chip" title={node.hostname}>{node.id}</code>)}</div>}
    {group.nodes.length > 0 && <div className="chips">{group.nodes.map(id => <code key={id} className="chip">{id}</code>)}</div>}
  </div>
}

export function Listing({ kind, config, reports, now, tag, actions, onAdd, onGroups }: Live & { kind: Kind; config: Config; actions: Actions; onAdd: () => void; onGroups: () => void }) {
  const description: Record<Kind, string> = {
    nodes: '在节点组中生成并运行安装脚本后，自动注册的 Agent 会显示在此处。',
    groups: '创建空节点组后，即可为该组生成安装脚本。',
    lines: '至少有两个不同的节点组后，即可创建预设线路。',
    rules: '至少有一个节点组后，即可设置监听与转发目标。',
  }
  const managed = managedNodes(config, reports)
  const nodes = [...managed, ...config.nodes]
  const count = kind === 'nodes' ? nodes.length : config[kind].length
  const prerequisite = kind === 'lines' && config.groups.length < 2 ? '请先准备至少两个节点组。'
    : kind === 'rules' && config.groups.length === 0 ? '请先新增节点组。' : ''
  return <section className="panel" aria-labelledby="page-title">
    <div className="panel-heading">
      <span className="panel-count">{kind === 'nodes' && reports === null ? `手动配置 ${count} 个 · 自动注册状态未获取` : `共 ${count} 项`}</span>
      {kind === 'nodes' ? <div className="row-actions">
        <button className="button primary" disabled={actions.disabled} onClick={onGroups}>前往节点组</button>
        <button className="button subtle" disabled={actions.disabled} onClick={onAdd}>手动新增节点</button>
      </div> : <button className="button primary" disabled={actions.disabled || !!prerequisite} title={prerequisite || undefined} onClick={onAdd}>新增{labels[kind]}</button>}
    </div>
    {count === 0 ? <Empty title={kind === 'nodes' && reports === null ? '等待节点状态' : `暂无${labels[kind]}`}>{description[kind]}</Empty>
      : kind === 'nodes' ? <NodeTable nodes={nodes} reports={reports} now={now} tag={tag} actions={actions} />
        : <div className="table-wrap" tabIndex={0} role="region" aria-label={`${labels[kind]}列表`}>
          <table><thead><tr><th scope="col">{labels[kind]} ID</th>
            {kind === 'groups' ? <th scope="col">成员节点</th> : <th scope="col">入口组</th>}
            {kind === 'lines' && <th scope="col">途经顺序 / 出口</th>}
            {kind === 'rules' && <><th scope="col">出站方式</th><th scope="col">协议 / 监听端口</th><th scope="col">目标地址</th></>}
            <th scope="col" className="end">操作</th>
          </tr></thead><tbody>{config[kind].map(entity => <tr key={entity.id}>
            <td><code>{entity.id}</code></td>
            {'nodes' in entity ? <td><GroupMembers group={entity} managed={managed.filter(node => node.group === entity.id)} available={reports !== null} /></td> : <td><code>{entity.entry}</code></td>}
            {'via' in entity && <td><ol className="route">{entity.via.map((id, index) => <li key={id}>{index > 0 && <span aria-hidden="true">→</span>}<code className="chip">{id}</code>{index === entity.via.length - 1 && <span className="badge good">出口</span>}</li>)}</ol></td>}
            {'protocol' in entity && <><td>{entity.line ? <code>{entity.line}</code> : <span className="badge neutral">直接出站</span>}</td><td><span className="badge neutral">{entity.protocol.toUpperCase()}</span> <code>:{entity.port}</code></td><td><code>{entity.target}</code></td></>}
            <td className="end"><RowActions entity={entity} actions={actions} /></td>
          </tr>)}</tbody></table>
        </div>}
  </section>
}
