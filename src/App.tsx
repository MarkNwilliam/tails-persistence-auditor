import { useCallback, useEffect, useState } from 'react'

const API = 'http://localhost:8792'
const COMMAND = 'python3 local/audit.py'

type Health = { ok: boolean; service: string; port: number; python: string }
type Entry = { source: string; paths: string[]; type: string; warning: string }
type AuditResponse = {
  ok: boolean
  persistenceEnabled: boolean
  configPath: string
  bootHasToram: boolean
  entries: Entry[]
  likelySurvive: string[]
  warnings: string[]
  amnesic: boolean
  error?: string
}

async function request<T>(path: string): Promise<T> {
  const response = await fetch(`${API}${path}`)
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from local helper`)
  }
  return (await response.json()) as T
}

function typeBadge(type: string) {
  if (['ssh', 'gpg', 'dotfiles', 'browser', 'network'].includes(type)) return 'warn'
  if (type === 'tor') return 'info'
  return 'muted'
}

export default function App() {
  const [status, setStatus] = useState<'checking' | 'online' | 'offline'>('checking')
  const [audit, setAudit] = useState<AuditResponse | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    setBusy(true)
    setError('')
    try {
      try {
        await request<Health>('/health')
        setStatus('online')
      } catch {
        setStatus('offline')
        setError(`Local helper unreachable at ${API}. Start it with: ${COMMAND}`)
        setAudit(null)
        return
      }
      const data = await request<AuditResponse>('/audit')
      setAudit(data)
      if (data.error) setError(data.error)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(COMMAND)
      setNotice('Helper command copied to clipboard')
    } catch {
      setNotice(`Run: ${COMMAND}`)
    }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">TA</div>
          <div>
            <h1>Tails Persistence Auditor</h1>
            <p className="tagline">Review persistence configuration and identify data that may survive a reboot.</p>
          </div>
        </div>
        <div className="local-pill">
          <span className={`dot ${status}`} />
          {status === 'checking' ? 'checking helper' : status === 'online' ? 'helper online' : 'helper offline'}
        </div>
      </header>

      <div className="layout">
        <div className="notice">
          <strong>Verify before publishing sensitive work.</strong> This audit is a configuration check, not a guarantee of anonymity.
          Confirm the result on the machine you are using before you share findings, files or identifiers.
        </div>

        <div className="helper-bar">
          <span>Local helper: <code>{COMMAND}</code> listening on <code>{API}</code></span>
          <span className="row">
            <button className="btn" onClick={() => void copyCommand()}>Copy command</button>
            <button className="btn btn-primary" disabled={busy} onClick={() => void refresh()}>Refresh audit</button>
          </span>
        </div>

        {notice && <p className="tagline">{notice}</p>}

        <div className="grid">
          <section className="card">
            <div className="card-head">
              <div>
                <h2 className="card-title">Session status</h2>
                <p className="card-sub">Derived from persistence configuration and the kernel command line.</p>
              </div>
              <span className={`badge ${audit?.amnesic ? 'good' : 'danger'}`}>
                {audit ? (audit.amnesic ? 'amnesic' : 'not amnesic') : 'unknown'}
              </span>
            </div>
            <div className="kv"><span className="muted">Persistence enabled</span><span className="mono">{audit ? String(audit.persistenceEnabled) : '—'}</span></div>
            <div className="kv"><span className="muted">toram detected</span><span className="mono">{audit ? String(audit.bootHasToram) : '—'}</span></div>
            <div className="kv"><span className="muted">Config path</span><span className="mono">{audit?.configPath || '—'}</span></div>
            <div className="kv"><span className="muted">Configured sources</span><span className="mono">{audit?.entries.length ?? 0}</span></div>
          </section>

          <section className="card">
            <div className="card-head">
              <div>
                <h2 className="card-title">Warnings</h2>
                <p className="card-sub">Anything that reduces amnesia or exposes sensitive data.</p>
              </div>
              <span className={`badge ${audit?.warnings.length ? 'warn' : 'good'}`}>{audit?.warnings.length ?? 0} found</span>
            </div>
            {audit?.warnings.length ? (
              <ul className="warning-list">
                {audit.warnings.map((item, index) => <li key={index}>{item}</li>)}
              </ul>
            ) : (
              <div className="empty">No warnings reported.</div>
            )}
          </section>
        </div>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Persistence entries</h2>
              <p className="card-sub">Source names and paths from persistence.conf.</p>
            </div>
          </div>
          {audit?.entries.length ? (
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Type</th>
                  <th>Paths</th>
                  <th>Warning</th>
                </tr>
              </thead>
              <tbody>
                {audit.entries.map((entry, index) => (
                  <tr key={`${entry.source}-${index}`}>
                    <td className="mono">{entry.source}</td>
                    <td><span className={`badge ${typeBadge(entry.type)}`}>{entry.type}</span></td>
                    <td className="mono">{entry.paths.join(', ')}</td>
                    <td className="small muted">{entry.warning}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="empty">No persistence entries found.</div>
          )}
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">What may survive</h2>
              <p className="card-sub">Configured files and settings that persist across reboots.</p>
            </div>
            <span className={`badge ${audit?.likelySurvive.length ? 'warn' : 'muted'}`}>{audit?.likelySurvive.length ?? 0} items</span>
          </div>
          {audit?.likelySurvive.length ? (
            <ul className="warning-list">
              {audit.likelySurvive.map((item, index) => <li key={index} className="mono">{item}</li>)}
            </ul>
          ) : (
            <div className="empty">Nothing configured to survive a reboot.</div>
          )}
        </section>

        {error && (
          <section className="card">
            <div className="card-head">
              <h2 className="card-title">Raw error</h2>
              <span className="badge danger">action needed</span>
            </div>
            <div className="error-panel">{error}</div>
          </section>
        )}
      </div>

      <footer className="footer">
        The helper reads local configuration only and returns a safe generic result when it is not running on Tails.
      </footer>
    </div>
  )
}
