import type { Config, Group, Line, Node, Rule } from './api'

export type Kind = keyof Config
export type Entity = Node | Group | Line | Rule
export const labels: Record<Kind, string> = { nodes: '节点', groups: '节点组', lines: '预设线路', rules: '转发规则' }

const idPattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/
export function validAddress(value: string) {
  const match = /^(?:\[([^\[\]\s/\\]+)\]|([^:\[\]\s/\\]+)):(\d+)$/.exec(value)
  return !!match && Number(match[3]) >= 1 && Number(match[3]) <= 65535
}

export function checkId(config: Config, kind: Kind, id: string, oldId?: string) {
  if (!idPattern.test(id)) return 'ID 须以英文字母或数字开头，最多 64 字符，仅允许字母、数字、下划线和连字符。'
  if (id !== oldId && config[kind].some(item => item.id === id)) return '该 ID 已存在。'
}

export function references(config: Config, kind: Kind, id: string) {
  switch (kind) {
    case 'nodes': return config.groups.filter(g => g.nodes.includes(id)).map(g => `节点组 ${g.id}`)
    case 'groups': return [
      ...config.lines.filter(l => l.entry === id || l.via.includes(id)).map(l => `线路 ${l.id}`),
      ...config.rules.filter(r => r.entry === id).map(r => `规则 ${r.id}`),
    ]
    case 'lines': return config.rules.filter(r => r.line === id).map(r => `规则 ${r.id}`)
    case 'rules': return []
  }
}

export function upsert(config: Config, kind: Kind, entity: Entity, oldId?: string): Config {
  const list: Entity[] = config[kind]
  const next: Config = { ...config, [kind]: oldId === undefined ? [...list, entity] : list.map(item => item.id === oldId ? entity : item) }
  if (oldId === undefined || oldId === entity.id) return next
  const rename = (id: string) => id === oldId ? entity.id : id
  if (kind === 'nodes') next.groups = config.groups.map(g => ({ ...g, nodes: g.nodes.map(rename) }))
  if (kind === 'groups') {
    next.lines = config.lines.map(l => ({ ...l, entry: rename(l.entry), via: l.via.map(rename) }))
    next.rules = config.rules.map(r => ({ ...r, entry: rename(r.entry) }))
  }
  if (kind === 'lines') next.rules = config.rules.map(r => r.line === oldId ? { ...r, line: entity.id } : r)
  return next
}

export function validateConfig(config: Config) {
  const nodes = new Set(config.nodes.map(n => n.id))
  const groups = new Map(config.groups.map(g => [g.id, g]))
  const lines = new Map(config.lines.map(l => [l.id, l]))
  for (const line of config.lines) {
    if (!groups.has(line.entry) || line.via.length < 1 || line.via.length > 8 ||
      new Set([line.entry, ...line.via]).size !== line.via.length + 1 || line.via.some(id => !groups.has(id))) {
      return `线路 ${line.id} 的入口或途经组无效。`
    }
  }
  for (const group of config.groups) {
    if (new Set(group.nodes).size !== group.nodes.length || group.nodes.some(id => !nodes.has(id))) {
      return `节点组 ${group.id} 的手动成员必须是现有节点，且不能重复。`
    }
  }
  const listeners = new Map<string, string>()
  for (const rule of config.rules) {
    const group = groups.get(rule.entry)
    if (!group || (rule.line && lines.get(rule.line)?.entry !== rule.entry)) return `规则 ${rule.id} 的线路不属于其入口组。`
    for (const [scope, id] of [['节点组', group.id], ...group.nodes.map(id => ['节点', id])]) {
      const key = `${scope}/${id}/${rule.protocol}/${rule.port}`
      const existing = listeners.get(key)
      if (existing) return `${scope} ${id} 上的规则 ${existing} 和 ${rule.id} 使用了相同的 ${rule.protocol.toUpperCase()} 端口 ${rule.port}。`
      listeners.set(key, rule.id)
    }
  }
}
