import { useState, type FormEvent } from 'react'
import type { Config, Installer, Rule } from './api'
import { checkId, labels, references, upsert, validAddress, validateConfig, type Entity, type Kind } from './model'

export type EditorState = { kind: Kind; mode: 'add' } | { kind: Kind; mode: 'edit' | 'delete'; original: Entity }

const installerDate = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'long', hour12: false })

export function InstallerPanel({ id, installer, busy, onIssue, onRevoke, onClose }: {
  id: string; installer: Installer | null; busy: boolean
  onIssue: (days: number) => void; onRevoke: () => void; onClose: () => void
}) {
  const [days, setDays] = useState('30')
  const [copyStatus, setCopyStatus] = useState('')

  async function copy() {
    if (!installer) return
    try {
      await navigator.clipboard.writeText(installer.script)
      setCopyStatus('已复制安装脚本。')
    } catch {
      setCopyStatus('无法访问剪贴板，请手动选择脚本内容或保存文件。')
    }
  }

  function save() {
    if (!installer) return
    const url = URL.createObjectURL(new Blob([installer.script], { type: 'text/plain;charset=utf-8' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `${id}-agent-install.sh`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 0)
  }

  return <section className="panel editor" aria-labelledby="installer-title">
    <div className="panel-heading">
      <div><div className="eyebrow">Agent 自动注册</div><h2 id="installer-title"><code>{id}</code> 安装脚本</h2></div>
      <button className="button subtle" onClick={onClose} disabled={busy}>关闭</button>
    </div>
    <form className="editor-body installer-body" onSubmit={event => {
      event.preventDefault()
      const value = Number(days)
      if (!busy && Number.isInteger(value) && value >= 1 && value <= 365) {
        setCopyStatus('')
        onIssue(value)
      }
    }}>
      <p>在运行 systemd 的 Linux 主机上以 root 身份运行脚本，Agent 会自动加入此组并获取转发规则。生成新脚本或撤销旧脚本都不会影响已注册的节点。</p>
      <p className="muted">控制端使用注册连接的来源 IP。用作中继或出口时，上一跳节点必须能访问该 IP 的 TCP 9443 端口；安装脚本不会修改防火墙。</p>
      <p className="notice warning">脚本包含注册凭据，请勿分发或公开。控制台仅在当前面板内存中保留脚本，关闭后无法再次查看。</p>
      <div className="installer-actions">
        <label className="field">有效期（天）<input required type="number" min={1} max={365} step={1} value={days} disabled={busy} onChange={event => setDays(event.target.value)} /></label>
        <button className="button primary" disabled={busy}>生成安装脚本</button>
        <button type="button" className="button danger" disabled={busy} onClick={() => { setCopyStatus(''); onRevoke() }}>撤销安装脚本</button>
      </div>
      {busy && <p className="muted" role="status">处理中…</p>}
      {installer && <>
        <p>失效时间：<time dateTime={installer.expires_at}>{installerDate.format(Date.parse(installer.expires_at))}</time></p>
        <label className="field">安装脚本<textarea className="installer-script" value={installer.script} readOnly rows={8} wrap="off" spellCheck={false} /></label>
        <div className="installer-actions">
          <button type="button" className="button subtle" disabled={busy} onClick={() => void copy()}>复制脚本</button>
          <button type="button" className="button subtle" disabled={busy} onClick={save}>保存脚本</button>
          {copyStatus && <span className="muted" role="status">{copyStatus}</span>}
        </div>
      </>}
    </form>
  </section>
}

type Props = {
  config: Config
  editor: EditorState
  busy: boolean
  needsReload: boolean
  onClose: () => void
  onSave: (config: Config) => void
}

export function Editor(props: Props) {
  const { config, editor } = props
  const current = editor.mode === 'add' ? undefined : config[editor.kind].find(item => item.id === editor.original.id)
  const changed = editor.mode !== 'add' && current && JSON.stringify(current) !== JSON.stringify(editor.original)
  return <section className="panel editor" aria-labelledby="editor-title">
    <div className="panel-heading">
      <div><div className="eyebrow">配置变更</div><h2 id="editor-title">{editor.mode === 'add' ? '新增' : editor.mode === 'edit' ? '编辑' : '删除'}{labels[editor.kind]}</h2></div>
      <button className="button subtle" onClick={props.onClose} disabled={props.busy}>关闭</button>
    </div>
    {editor.mode !== 'add' && !current && <p className="notice warning" role="status">该对象在最新配置中已不存在。本次操作不能提交；如需恢复，可关闭后重新新增。</p>}
    {changed && <p className="notice warning" role="status">该对象已在服务器上变更。下方仍保留你的原始输入；请对照列表中的最新配置，再决定是否覆盖。</p>}
    {editor.mode === 'delete'
      ? <DeletePanel {...props} original={editor.original} disabled={!current} />
      : <EditForm {...props} original={editor.mode === 'edit' ? editor.original : undefined} changed={!!changed} disabled={editor.mode === 'edit' && !current} />}
  </section>
}

function DeletePanel({ config, editor, original, busy, needsReload, disabled, onSave }: Props & { original: Entity; disabled: boolean }) {
  const refs = references(config, editor.kind, original.id)
  return <div className="editor-body">
    <p>要从服务器配置中删除 <code>{original.id}</code> 吗？</p>
    {refs.length > 0 && <p className="notice warning">正在被 {refs.join('、')} 引用。请先修改或删除这些引用。</p>}
    <div className="editor-actions">
      <button className="button danger" disabled={busy || needsReload || disabled || !!refs.length}
        onClick={() => onSave({ ...config, [editor.kind]: config[editor.kind].filter(item => item.id !== original.id) })}>
        {busy ? '处理中…' : '确认删除'}
      </button>
    </div>
  </div>
}

function EditForm({ config, editor, original, busy, needsReload, disabled, changed, onSave }: Props & { original?: Entity; disabled: boolean; changed: boolean }) {
  const { kind } = editor
  const [id, setId] = useState(original?.id ?? '')
  const [address, setAddress] = useState(original && 'address' in original ? original.address : '')
  const [members, setMembers] = useState(original && 'nodes' in original ? original.nodes : [])
  const [entry, setEntry] = useState(original && 'entry' in original ? original.entry : '')
  const [via, setVia] = useState(original && 'via' in original ? original.via : [''])
  const [line, setLine] = useState(original && 'protocol' in original ? original.line ?? '' : '')
  const [protocol, setProtocol] = useState<Rule['protocol']>(original && 'protocol' in original ? original.protocol : 'tcp')
  const [port, setPort] = useState(original && 'port' in original ? String(original.port) : '')
  const [target, setTarget] = useState(original && 'target' in original ? original.target : '')
  const [error, setError] = useState('')

  const lines = config.lines.filter(item => item.entry === entry)
  const groupIds = config.groups.map(item => item.id)
  const nodeIds = new Set(config.nodes.map(item => item.id))
  const canAddHop = via.length < 8 && groupIds.some(group => group !== entry && !via.includes(group))
  const hasEntry = groupIds.includes(entry)

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || needsReload || disabled) return
    const cleanId = id.trim()
    const idError = checkId(config, kind, cleanId, original?.id)
    if (idError) { setError(idError); return }
    let entity: Entity
    switch (kind) {
      case 'nodes':
        if (!validAddress(address.trim())) { setError('互联地址须为主机:端口，IPv6 请用方括号包裹。'); return }
        entity = { id: cleanId, address: address.trim() }; break
      case 'groups':
        if (members.some(member => !nodeIds.has(member))) { setError('请移除已不存在的手动成员。'); return }
        entity = { id: cleanId, nodes: members }; break
      case 'lines':
        if (!hasEntry || via.some(group => !groupIds.includes(group)) || new Set([entry, ...via]).size !== via.length + 1) {
          setError('请选择入口和每一跳；所有组不能重复。'); return
        }
        entity = { id: cleanId, entry, via }; break
      case 'rules':
        if (!hasEntry || (line && !lines.some(item => item.id === line))) { setError('请选择现有的入口组及其预设线路，或选择直接出站。'); return }
        if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) { setError('监听端口须为 1–65535 的整数。'); return }
        if (!validAddress(target.trim())) { setError('目标地址须为主机:端口，IPv6 请用方括号包裹。'); return }
        entity = { id: cleanId, entry, protocol, port: Number(port), target: target.trim(), ...(line ? { line } : {}) }; break
    }
    const next = upsert(config, kind, entity, original?.id)
    const invalid = validateConfig(next)
    if (invalid) { setError(invalid); return }
    setError('')
    onSave(next)
  }

  function moveHop(index: number, change: number) {
    const next = [...via]
    const other = index + change
    ;[next[index], next[other]] = [next[other], next[index]]
    setVia(next)
  }

  return <form className="editor-body" onSubmit={submit}>
    <fieldset disabled={busy || disabled}>
      <div className="fields">
        <label className="field">{labels[kind]} ID<input required maxLength={64} value={id} onChange={event => setId(event.target.value)} placeholder="例如 edge-sh-01" /></label>
        {kind === 'nodes' && <label className="field">节点互联地址<input required value={address} onChange={event => setAddress(event.target.value)} placeholder="10.0.0.8:5443" autoComplete="off" /></label>}
        {(kind === 'lines' || kind === 'rules') && <label className="field">入口组<select required value={entry} onChange={event => {
          setEntry(event.target.value)
          if (kind === 'rules') setLine('')
          else setVia(via.map(group => group === event.target.value ? '' : group))
        }}>
          <option value="">选择入口组</option>
          {entry && !hasEntry && <option value={entry}>{entry}（已不存在）</option>}
          {groupIds.map(group => <option key={group} value={group}>{group}</option>)}
        </select></label>}
        {kind === 'rules' && <>
          <label className="field">出站方式<select value={line} disabled={!hasEntry} onChange={event => setLine(event.target.value)}>
            <option value="">直接出站</option>
            {line && !lines.some(item => item.id === line) && <option value={line}>{line}（不可用）</option>}
            {lines.map(item => <option key={item.id} value={item.id}>{item.id}</option>)}
          </select></label>
          <label className="field">协议<select value={protocol} onChange={event => setProtocol(event.target.value === 'udp' ? 'udp' : 'tcp')}><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
          <label className="field">监听端口<input required type="number" min={1} max={65535} step={1} value={port} onChange={event => setPort(event.target.value)} placeholder="443" /></label>
          <label className="field">目标地址<input required value={target} onChange={event => setTarget(event.target.value)} placeholder="service.internal:443" autoComplete="off" /></label>
        </>}
      </div>
      {kind === 'groups' && <>
        <p className="muted">{original ? '自动注册的 Agent 不在此表单中修改。' : '可直接保存空节点组，再生成安装脚本让 Agent 自动注册并下载规则。'}</p>
        {(nodeIds.size > 0 || members.length > 0) && <fieldset className="subfield"><legend>手动成员（可选） <span>已选 {members.length}</span></legend>
          <div className="member-list">{[...nodeIds, ...members.filter(member => !nodeIds.has(member))].map(member => <label className="member" key={member}>
            <input type="checkbox" checked={members.includes(member)} onChange={event => setMembers(event.target.checked ? [...members, member] : members.filter(item => item !== member))} />
            <code>{member}</code>{!nodeIds.has(member) && <span className="muted">（已不存在）</span>}
          </label>)}</div>
        </fieldset>}
      </>}
      {kind === 'lines' && <fieldset className="subfield"><legend>有序途经组 <span>{via.length} / 8</span></legend>
        <p className="muted">按顺序经过 1–8 个不同的节点组。最后一组为出口，入口组不可再次使用。</p>
        <ol className="hop-list">{via.map((group, index) => <li key={index}>
          <label className="hop-label" htmlFor={`hop-${index}`}>第 {index + 1} 跳{index === via.length - 1 && <span className="badge good">出口</span>}</label>
          <select id={`hop-${index}`} required value={group} onChange={event => setVia(via.map((id, order) => order === index ? event.target.value : id))}>
            <option value="">选择节点组</option>
            {group && !groupIds.includes(group) && <option value={group}>{group}（已不存在）</option>}
            {groupIds.filter(id => id === group || (id !== entry && !via.includes(id))).map(id => <option key={id} value={id}>{id}</option>)}
          </select>
          <div className="row-actions">
            <button type="button" className="button subtle compact" disabled={index === 0} onClick={() => moveHop(index, -1)} aria-label={`上移第 ${index + 1} 跳`}>上移</button>
            <button type="button" className="button subtle compact" disabled={index === via.length - 1} onClick={() => moveHop(index, 1)} aria-label={`下移第 ${index + 1} 跳`}>下移</button>
            <button type="button" className="button remove compact" disabled={via.length === 1} onClick={() => setVia(via.filter((_, order) => order !== index))} aria-label={`移除第 ${index + 1} 跳`}>移除</button>
          </div>
        </li>)}</ol>
        <button type="button" className="button subtle" disabled={!canAddHop} onClick={() => setVia([...via, ''])}>＋ 添加一跳</button>
      </fieldset>}
      {original && original.id !== id.trim() && kind !== 'rules' && <p className="muted">保存时同步更新引用此 ID 的配置。</p>}
      {error && <p className="notice error" role="alert">{error}</p>}
      <div className="editor-actions"><button className="button primary" disabled={needsReload}>{busy ? '保存中…' : changed ? '确认覆盖并保存' : '保存到服务器'}</button></div>
    </fieldset>
  </form>
}
