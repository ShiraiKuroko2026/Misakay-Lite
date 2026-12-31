import { useEffect, useRef, useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { ApiError, errorMessage, issueInstaller, readConfig, readReports, readSite, readTraffic, revision, revokeInstaller, revokeNode, saveConfig, saveSite, type Config, type Installer, type NodeReport, type Session, type SiteSettings, type SiteSnapshot, type Snapshot, type TrafficSummary } from './api'
import { Editor, InstallerPanel, type EditorState } from './editor'
import { Listing, Overview, sections, type Page } from './pages'
import './styles.css'

function Brand() {
  return <div className="brand">Misakay <span>Lite</span></div>
}

function App() {
  const activeSession = useRef<Session | null>(null)
  const configLock = useRef(false)
  const reportLock = useRef(false)
  const refreshQueued = useRef(false)
  const membershipVersion = useRef(0)
  const enrollmentLock = useRef(false)
  const [session, setSession] = useState<Session | null>(null)
  const [token, setToken] = useState('')
  const [loginError, setLoginError] = useState('')
  const [loggingIn, setLoggingIn] = useState(false)
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [page, setPage] = useState<Page>('overview')
  const [editor, setEditor] = useState<EditorState | null>(null)
  const [installerGroup, setInstallerGroup] = useState<string | null>(null)
  const [installer, setInstaller] = useState<Installer | null>(null)
  const [enrollmentBusy, setEnrollmentBusy] = useState(false)
  const [busy, setBusy] = useState<'load' | 'save' | null>(null)
  const [needsReload, setNeedsReload] = useState(false)
  const [feedback, setFeedback] = useState<{ text: string; tone: 'error' | 'warning' | 'success' } | null>(null)
  const [reports, setReports] = useState<NodeReport[] | null>(null)
  const [reportError, setReportError] = useState('')
  const [updatingReports, setUpdatingReports] = useState(false)
  const [now, setNow] = useState(Date.now)
  const editorHost = useRef<HTMLDivElement>(null)
  const [site, setSite] = useState<SiteSnapshot | null>(null)
  const [siteDraft, setSiteDraft] = useState<SiteSettings | null>(null)
  const [siteFeedback, setSiteFeedback] = useState<{ text: string; tone: 'error' | 'warning' | 'success' } | null>(null)
  const [siteBusy, setSiteBusy] = useState(false)
  const [siteConflict, setSiteConflict] = useState(false)
  const siteLock = useRef(false)
  const [traffic, setTraffic] = useState<TrafficSummary | null>(null)
  const [trafficError, setTrafficError] = useState('')
  const siteDirty = !!site && !!siteDraft && (siteDraft.name !== site.settings.name || siteDraft.announcement !== site.settings.announcement)

  function resetSession(message = '') {
    const previous = activeSession.current
    activeSession.current = null
    previous?.controller.abort()
    configLock.current = false
    reportLock.current = false
    refreshQueued.current = false
    enrollmentLock.current = false
    setInstallerGroup(null)
    setInstaller(null)
    setEnrollmentBusy(false)
    setSession(null)
    setToken('')
    setLoginError(message)
    setLoggingIn(false)
    setSnapshot(null)
    setPage('overview')
    setEditor(null)
    setBusy(null)
    setNeedsReload(false)
    setFeedback(null)
    setReports(null)
    setReportError('')
    setUpdatingReports(false)
    siteLock.current = false
    setSite(null)
    setSiteDraft(null)
    setSiteBusy(false)
    setSiteConflict(false)
    setSiteFeedback(null)
    setTraffic(null)
    setTrafficError('')
  }

  function handleUnauthorized(error: unknown, current: Session) {
    if (activeSession.current !== current) return true
    if (error instanceof ApiError && error.status === 401) {
      resetSession(error.message)
      return true
    }
    return false
  }

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const value = token.trim()
    if (!value || activeSession.current) return
    const current = { token: value, controller: new AbortController() }
    activeSession.current = current
    setToken('')
    setLoginError('')
    setLoggingIn(true)
    try {
      const initial = await readConfig(current)
      if (activeSession.current !== current) return
      setSnapshot(initial)
      setSession(current)
    } catch (error) {
      if (activeSession.current === current) resetSession(errorMessage(error))
    } finally {
      if (activeSession.current === current) setLoggingIn(false)
    }
  }

  async function refreshReports(current: Session) {
    if (activeSession.current !== current || reportLock.current) return
    reportLock.current = true
    const version = membershipVersion.current
    setUpdatingReports(true)
    try {
      const latest = await readReports(current)
      if (activeSession.current !== current || membershipVersion.current !== version) return
      setReports(latest)
      setReportError('')
      setNow(Date.now())
    } catch (error) {
      if (!handleUnauthorized(error, current)) setReportError(errorMessage(error))
    } finally {
      if (activeSession.current === current) {
        reportLock.current = false
        if (refreshQueued.current) {
          refreshQueued.current = false
          void refreshReports(current)
        } else setUpdatingReports(false)
      }
    }
  }

  async function updateSite(current: Session, draft?: SiteSettings) {
    if (activeSession.current !== current || siteLock.current || (draft && (!site || siteConflict))) return
    siteLock.current = true
    setSiteBusy(true)
    setSiteFeedback(null)
    try {
      const latest = draft && site ? await saveSite(current, draft, site.tag) : await readSite(current)
      if (activeSession.current !== current) return
      setSite(latest)
      if (draft || !siteDirty) setSiteDraft(latest.settings)
      setSiteConflict(false)
      if (draft) setSiteFeedback({ tone: 'success', text: '站点设置已保存，不影响 Agent 的转发配置。' })
      else if (siteDirty) setSiteFeedback({ tone: 'warning', text: '已读取最新设置，草稿仍保留。请与下方服务器当前值核对后再保存。' })
    } catch (error) {
      if (handleUnauthorized(error, current)) return
      if (draft && (!(error instanceof ApiError) || error.status === 412 || error.status < 400 || error.status >= 500)) {
        setSiteConflict(true)
        setSiteFeedback({ tone: 'warning', text: `${errorMessage(error)}。草稿已保留，请先重新读取。` })
      } else setSiteFeedback({ tone: 'error', text: errorMessage(error) })
    } finally {
      if (activeSession.current === current) {
        siteLock.current = false
        setSiteBusy(false)
      }
    }
  }

  useEffect(() => {
    document.title = site ? `${site.settings.name} · Misakay Lite` : 'Misakay Lite'
  }, [site])

  useEffect(() => {
    if (!session) return
    void updateSite(session)
    void refreshReports(session)
    const poll = window.setInterval(() => void refreshReports(session), 15_000)
    const clock = window.setInterval(() => setNow(Date.now()), 1_000)
    return () => { window.clearInterval(poll); window.clearInterval(clock) }
  }, [session])

  useEffect(() => {
    if (!session || page !== 'overview') return
    let active = true
    let loading = false
    async function refresh() {
      if (!session || loading) return
      loading = true
      try {
        const latest = await readTraffic(session)
        if (active && activeSession.current === session) {
          setTraffic(latest)
          setTrafficError('')
        }
      } catch (error) {
        if (active && !handleUnauthorized(error, session)) setTrafficError(errorMessage(error))
      } finally {
        loading = false
      }
    }
    void refresh()
    const poll = window.setInterval(() => void refresh(), 15_000)
    return () => { active = false; window.clearInterval(poll) }
  }, [session, page])

  useEffect(() => {
    if (editor || installerGroup) {
      const element = editorHost.current
      element?.focus({ preventScroll: true })
      element?.scrollIntoView({ block: 'nearest' })
    }
  }, [editor, installerGroup])

  async function reload() {
    if (!session || activeSession.current !== session || configLock.current || enrollmentLock.current || installerGroup) return
    const recovering = needsReload
    configLock.current = true
    setBusy('load')
    setFeedback(null)
    try {
      const latest = await readConfig(session)
      if (activeSession.current !== session) return
      setSnapshot(latest)
      setNeedsReload(false)
      setFeedback({ tone: 'success', text: recovering && editor ? '已加载最新配置，未保存的表单仍保留。请对照最新配置后再提交。' : '已加载最新配置。' })
      void refreshReports(session)
    } catch (error) {
      if (handleUnauthorized(error, session)) return
      setNeedsReload(true)
      setFeedback({ tone: 'error', text: errorMessage(error) })
    } finally {
      if (activeSession.current === session) {
        configLock.current = false
        setBusy(null)
      }
    }
  }

  async function publish(next: Config) {
    if (!session || !snapshot || activeSession.current !== session || configLock.current || needsReload) return
    configLock.current = true
    setBusy('save')
    setFeedback(null)
    try {
      const tag = await saveConfig(session, next, snapshot.tag)
      if (activeSession.current !== session) return
      setSnapshot({ config: next, tag })
      setEditor(null)
      setFeedback({ tone: 'success', text: `配置已保存（修订 ${revision(tag)}）。节点的实际应用版本以其上报为准。` })
      void refreshReports(session)
    } catch (error) {
      if (handleUnauthorized(error, session)) return
      if (error instanceof ApiError && error.status === 412) {
        setNeedsReload(true)
        setFeedback({ tone: 'warning', text: `${error.message}。本次变更未提交，表单已保留；请重新加载配置后核对再提交。` })
      } else if (!(error instanceof ApiError) || error.status < 400 || error.status >= 500) {
        setNeedsReload(true)
        setFeedback({ tone: 'warning', text: `${errorMessage(error)} 保存结果未确认，表单已保留；请先重新加载配置。` })
      } else {
        setFeedback({ tone: 'error', text: errorMessage(error) })
      }
    } finally {
      if (activeSession.current === session) {
        configLock.current = false
        setBusy(null)
      }
    }
  }

  async function changeEnrollment(action: { kind: 'issue'; days: number } | { kind: 'revoke-installer' } | { kind: 'revoke-node'; id: string }) {
    if (!session || !snapshot || activeSession.current !== session || configLock.current || enrollmentLock.current || needsReload) return
    const id = action.kind === 'revoke-node' ? action.id : installerGroup
    if (!id) return
    if (action.kind === 'revoke-node') {
      if (!reports?.some(node => node.id === id && node.managed) || snapshot.config.nodes.some(node => node.id === id)) return
      if (!window.confirm(`撤销节点 ${id}？它将从节点组移除。旧 Agent 收到撤销通知后停止转发；离线时无法立即通知。`)) return
    } else {
      if (!snapshot.config.groups.some(group => group.id === id)) return
      if (action.kind === 'revoke-installer' && !window.confirm(`撤销节点组 ${id} 的安装脚本？已注册的节点不受影响。`)) return
      setInstaller(null)
    }

    enrollmentLock.current = true
    setEnrollmentBusy(true)
    setFeedback(null)
    try {
      if (action.kind === 'issue') {
        const result = await issueInstaller(session, id, action.days)
        if (activeSession.current !== session) return
        setInstaller(result)
      } else if (action.kind === 'revoke-installer') {
        await revokeInstaller(session, id)
        if (activeSession.current !== session) return
        setFeedback({ tone: 'success', text: '安装脚本已撤销，已注册的节点不受影响。' })
      } else {
        await revokeNode(session, id)
        if (activeSession.current !== session) return
        membershipVersion.current++
        setReports(previous => previous?.filter(node => node.id !== id) ?? null)
        setFeedback({ tone: 'success', text: `已撤销节点 ${id}。` })
        if (reportLock.current) refreshQueued.current = true
        else void refreshReports(session)
      }
    } catch (error) {
      if (handleUnauthorized(error, session)) return
      const operation = action.kind === 'issue' ? '生成安装脚本' : action.kind === 'revoke-installer' ? '撤销安装脚本' : '撤销节点'
      setFeedback({ tone: 'error', text: `${operation}失败：${errorMessage(error)}` })
    } finally {
      if (activeSession.current === session) {
        enrollmentLock.current = false
        setEnrollmentBusy(false)
      }
    }
  }

  function closeInstaller() {
    setInstallerGroup(null)
    setInstaller(null)
  }

  function mayCloseEditor() {
    return !configLock.current && !enrollmentLock.current && (!editor || editor.mode === 'delete' || window.confirm('关闭会丢弃此表单中尚未保存的内容。继续吗？'))
  }

  function navigate(next: Page) {
    if (next === page || siteLock.current || !mayCloseEditor()) return
    setPage(next)
    setFeedback(null)
    setEditor(null)
    if (installerGroup) {
      closeInstaller()
      setFeedback(null)
    }
  }

  if (!session || !snapshot) return <main className="login-main">
    <form className="login-card" onSubmit={login}>
      <Brand />
      <h1>登录控制台</h1>
      <p className="muted">Token 仅保留在当前页面内存中。</p>
      <label className="field">管理员 Token<input type="password" required autoComplete="off" spellCheck={false} value={token} disabled={loggingIn} onChange={event => setToken(event.target.value)} /></label>
      {loginError && <p role="alert" className="notice error">{loginError}</p>}
      <div className="login-actions"><button className="button primary" disabled={loggingIn || !token.trim()}>{loggingIn ? '正在验证…' : '登录'}</button>{loggingIn && <button type="button" className="button subtle" onClick={() => resetSession()}>取消</button>}</div>
    </form>
  </main>

  const section = sections.find(item => item.page === page)!
  const showMonitor = page === 'overview' || page === 'nodes' || page === 'groups'
  const controlsBusy = !!busy || enrollmentBusy || siteBusy
  return <>
    <header className="topbar">
      <div className="topbar-inner">
        <div className="site-identity">
          <Brand />
          {site && site.settings.name !== 'Misakay' && site.settings.name !== 'Misakay Lite' && <span className="site-name">{site.settings.name}</span>}
        </div>
        <nav className="navigation" aria-label="主导航">{sections.map(item => <button key={item.page} className="nav-item" aria-current={page === item.page ? 'page' : undefined} disabled={controlsBusy} onClick={() => navigate(item.page)}>{item.navLabel ?? item.label}</button>)}</nav>
        <button className="button quiet logout" onClick={() => {
          if ((!editor && !enrollmentBusy && !siteDirty && !siteBusy) || window.confirm('退出会清除页面内未保存的内容；已发送的变更可能已生效。确定退出？')) resetSession()
        }}>退出</button>
      </div>
    </header>
    <main className="workspace">
      <header className="page-heading">
        <div className="page-title">
          <h1 id="page-title">{section.label}</h1>
          {page !== 'site' && <div className="revision-meta">配置修订 <code>{revision(snapshot.tag)}</code>{needsReload && <span>需重新加载</span>}</div>}
        </div>
        <div className="page-actions">
          {page !== 'site' && <button className="button subtle" disabled={controlsBusy || !!installerGroup} onClick={() => void reload()}>{busy === 'load' ? '加载中…' : '重载配置'}</button>}
          {showMonitor && <button className="button subtle" disabled={updatingReports} onClick={() => void refreshReports(session)}>{updatingReports ? '刷新中…' : '刷新节点状态'}</button>}
          {page === 'site' && <button className="button subtle" disabled={siteBusy} onClick={() => void updateSite(session)}>{siteBusy ? '处理中…' : '重新读取'}</button>}
        </div>
      </header>
      {feedback && <div className={`notice ${feedback.tone}`} role={feedback.tone === 'success' ? 'status' : 'alert'}>{feedback.text}</div>}
      {showMonitor && reportError && <p className="notice warning" role="status">节点状态刷新失败：{reportError}{reports && ' 当前显示上次取得的状态。'}</p>}
      {(editor || installerGroup) && <div ref={editorHost} tabIndex={-1}>
        {editor && <Editor config={snapshot.config} editor={editor} busy={!!busy} needsReload={needsReload} onClose={() => { if (mayCloseEditor()) setEditor(null) }} onSave={config => void publish(config)} />}
        {installerGroup && <InstallerPanel key={installerGroup} id={installerGroup} installer={installer} busy={enrollmentBusy}
          onIssue={days => void changeEnrollment({ kind: 'issue', days })} onRevoke={() => void changeEnrollment({ kind: 'revoke-installer' })} onClose={closeInstaller} />}
      </div>}
      {page === 'overview' && site?.settings.announcement && <section className="site-announcement" aria-labelledby="announcement-title">
        <h2 id="announcement-title">站点公告</h2>
        <p>{site.settings.announcement}</p>
      </section>}
      {page === 'overview' && trafficError && <p className="notice warning" role="status">流量统计刷新失败：{trafficError}{traffic && ' 当前显示上次取得的数据。'}</p>}
      {page === 'overview'
        ? <Overview config={snapshot.config} reports={reports} now={now} tag={snapshot.tag} traffic={traffic} onPage={navigate} />
        : page === 'site' ? <section className="panel" aria-labelledby="page-title">
          <form className="site-form" onSubmit={event => { event.preventDefault(); if (siteDirty && siteDraft) void updateSite(session, siteDraft) }}>
            {siteFeedback && <p className={`notice ${siteFeedback.tone}`} role={siteFeedback.tone === 'success' ? 'status' : 'alert'}>{siteFeedback.text}</p>}
            {site && siteDraft ? <>
              <label className="field">站点名称<input required disabled={siteBusy} value={siteDraft.name} onChange={event => setSiteDraft({ ...siteDraft, name: event.target.value })} /></label>
              <label className="field">站点公告<textarea rows={5} disabled={siteBusy} value={siteDraft.announcement} onChange={event => setSiteDraft({ ...siteDraft, announcement: event.target.value })} placeholder="留空则不显示公告" /></label>
              <p className="muted">名称最多 64 个字符；公告最多 2000 个字符，以纯文本显示在登录后的仪表盘。</p>
              {siteDirty && siteFeedback?.tone === 'warning' && !siteConflict && <div className="notice warning">服务器站点名称：{site.settings.name}<br />服务器公告：{site.settings.announcement || '（无）'}</div>}
              <div className="row-actions"><button type="submit" className="button primary" disabled={siteBusy || siteConflict || !siteDirty || !siteDraft.name.trim() || [...siteDraft.name.trim()].length > 64 || [...siteDraft.announcement.trim()].length > 2000}>{siteBusy ? '处理中…' : '保存设置'}</button><button type="button" className="button subtle" disabled={siteBusy || !siteDirty} onClick={() => setSiteDraft(site.settings)}>还原草稿</button></div>
            </> : siteBusy && <p role="status">正在加载站点设置…</p>}
          </form>
        </section>
        : <Listing kind={page} config={snapshot.config} reports={reports} now={now} tag={snapshot.tag} actions={{
          disabled: controlsBusy || !!editor || !!installerGroup || needsReload,
          edit: original => { setFeedback(null); setEditor({ kind: page, mode: 'edit', original }) },
          remove: original => { setFeedback(null); setEditor({ kind: page, mode: 'delete', original }) },
          installer: id => { setFeedback(null); setInstallerGroup(id) },
          revoke: id => void changeEnrollment({ kind: 'revoke-node', id }),
        }} onAdd={() => { setFeedback(null); setEditor({ kind: page, mode: 'add' }) }} onGroups={() => navigate('groups')} />}
    </main>
  </>
}

createRoot(document.getElementById('root')!).render(<App />)
