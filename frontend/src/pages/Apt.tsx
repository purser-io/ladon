import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Package, Plus, Globe, Lock, KeyRound, RefreshCw, Copy, Check } from 'lucide-react'
import { aptAPI, AptRepoSummary, Remote, BACKEND_BASE_URL } from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useErrorHandler } from '../components/ErrorBoundary'
import { useToast } from '../contexts/ToastContext'
import { Modal } from '../components/ui/Modal'
import { formatBytes, formatRelative } from '../lib/utils'

export default function Apt() {
  const { user } = useAuth()
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [hosted, setHosted] = useState<AptRepoSummary[]>([])
  const [remotes, setRemotes] = useState<Remote[]>([])
  const mirrors = remotes.filter((r) => r.mirror && r.mirror.suites?.length)
  const caches = remotes.filter((r) => !(r.mirror && r.mirror.suites?.length))
  const [fingerprint, setFingerprint] = useState('')
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState({ name: '', description: '', private: false })
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const isAdmin = !!user?.isAdmin
  const endpoint = BACKEND_BASE_URL || window.location.origin

  const load = async () => {
    setLoading(true)
    const res = await aptAPI.list()
    if (res.error) handleError(res.error)
    else {
      setHosted(res.data?.items || [])
      setRemotes(res.data?.remotes || [])
      setFingerprint(res.data?.fingerprint || '')
    }
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    const res = await aptAPI.create(form)
    setBusy(false)
    if (res.error) {
      setError(res.error)
      return
    }
    showToast(`Created APT repository ${form.name}`, 'success')
    setCreateOpen(false)
    setForm({ name: '', description: '', private: false })
    load()
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground">APT repositories</h1>
          <p className="text-foreground/70">Mirrors of Ubuntu and NVIDIA archives, pull-through caches, and Debian packages hosted here</p>
        </div>
        {isAdmin && (
          <button onClick={() => setCreateOpen(true)} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90">
            <Plus size={16} aria-hidden="true" />
            New hosted repository
          </button>
        )}
      </div>

      {loading ? (
        <p className="text-foreground/70">Loading…</p>
      ) : (
        <>
          {mirrors.length > 0 && (
            <section aria-labelledby="mirror-heading" className="space-y-3">
              <div>
                <h2 id="mirror-heading" className="font-semibold">
                  Mirrors
                </h2>
                <p className="text-sm text-foreground/70">Complete copies of upstream archives, refreshed on a schedule. Clients keep the vendor's signing keys.</p>
              </div>
              <ul className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                {mirrors.map((r) => (
                  <MirrorCard key={r.name} remote={r} endpoint={endpoint} />
                ))}
              </ul>
            </section>
          )}

          {caches.length > 0 && (
            <section aria-labelledby="remote-heading" className="space-y-3">
              <div>
                <h2 id="remote-heading" className="font-semibold">
                  Pull-through caches
                </h2>
                <p className="text-sm text-foreground/70">Packages are fetched from the upstream on first request and kept.</p>
              </div>
              <ul className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {caches.map((r) => (
                  <li key={r.name} className={`bg-card rounded-lg border border-border p-5 ${r.enabled ? '' : 'opacity-70'}`}>
                    <div className="flex items-center gap-2 mb-1">
                      <Globe size={18} className="text-primary" aria-hidden="true" />
                      <h3 className="font-semibold font-mono">{r.name}</h3>
                      {!r.enabled && <span className="text-xs px-2 py-0.5 rounded bg-secondary">disabled</span>}
                    </div>
                    <p className="text-sm font-mono text-foreground/80 truncate">{r.url}</p>
                    <p className="text-xs text-foreground/70 mt-1">
                      Cache: {r.cache?.files ?? 0} files, {formatBytes(r.cache?.bytes)}
                    </p>
                    <pre className="mt-3 bg-secondary/50 rounded-md p-2 text-xs font-mono overflow-x-auto">{`deb ${endpoint}/apt/${r.name} noble main restricted universe multiverse`}</pre>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section aria-labelledby="hosted-heading" className="space-y-3">
            <h2 id="hosted-heading" className="font-semibold">
              Hosted
            </h2>
            {hosted.length === 0 ? (
              <p className="text-sm text-foreground/70">
                No hosted repositories.{isAdmin ? ' Create one for your own .deb packages; they are signed with this server\'s key.' : ''}
                {mirrors.length === 0 && caches.length === 0 && isAdmin && ' To mirror Ubuntu or NVIDIA, add an APT remote under Settings → Remotes and turn on Full mirror.'}
              </p>
            ) : (
              <>
                <div className="bg-card rounded-lg border border-border p-4 text-sm flex flex-col sm:flex-row sm:items-center gap-3">
                  <KeyRound size={18} className="text-primary shrink-0" aria-hidden="true" />
                  <div className="flex-1 min-w-0">
                    <p>
                      Hosted repositories are signed with this server's key{fingerprint && <> (fingerprint <code className="font-mono text-xs">{fingerprint}</code>)</>}. Install it once per machine:
                    </p>
                    <pre className="mt-2 bg-secondary/50 rounded-md p-2 text-xs font-mono overflow-x-auto">{`curl -fsSL ${endpoint}/apt/public.key | sudo gpg --dearmor -o /etc/apt/keyrings/ladon.gpg`}</pre>
                  </div>
                </div>
                <ul className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {hosted.map((r) => (
                    <li key={r.name} className="bg-card rounded-lg border border-border p-5 hover:border-primary/50 transition-colors">
                      <Link to={`/apt/${r.name}`} className="block group">
                        <div className="flex items-center gap-2 mb-1">
                          <Package size={18} className="text-primary" aria-hidden="true" />
                          <h3 className="font-semibold font-mono group-hover:text-primary group-hover:underline">{r.name}</h3>
                          {r.private && <Lock size={14} className="text-foreground/70" aria-label="Private" />}
                        </div>
                        {r.description && <p className="text-sm text-foreground/70 mb-2">{r.description}</p>}
                        <p className="text-xs text-foreground/70">
                          {r.packages} {r.packages === 1 ? 'package' : 'packages'} · {formatBytes(r.bytes)}
                          {r.distributions.length > 0 && <> · {r.distributions.join(', ')}</>} · updated {formatRelative(r.updatedAt)}
                        </p>
                      </Link>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>
        </>
      )}

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="New hosted APT repository">
        <form onSubmit={create} className="space-y-4" noValidate>
          {error && (
            <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-3 dark:bg-red-900/20 dark:text-red-300 dark:border-red-800">
              {error}
            </p>
          )}
          <div>
            <label htmlFor="apt-name" className="block text-sm font-medium mb-1">
              Name
            </label>
            <input id="apt-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value.trim().toLowerCase() })} className="w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" placeholder="internal" required autoFocus />
            <p className="text-xs text-foreground/70 mt-1">
              Clients will use <code className="font-mono">{endpoint}/apt/{form.name || 'name'}</code>.
            </p>
          </div>
          <div>
            <label htmlFor="apt-description" className="block text-sm font-medium mb-1">
              Description
            </label>
            <input id="apt-description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" />
          </div>
          <label className="flex items-start gap-3 text-sm cursor-pointer">
            <input type="checkbox" className="mt-0.5" checked={form.private} onChange={(e) => setForm({ ...form, private: e.target.checked })} />
            <span>
              <span className="font-medium">Private</span>
              <span className="block text-foreground/70">apt clients must authenticate (auth.conf with an API token as the password).</span>
            </span>
          </label>
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={() => setCreateOpen(false)} className="px-4 py-2 border border-border rounded-md hover:bg-secondary">
              Cancel
            </button>
            <button type="submit" disabled={busy} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
              Create
            </button>
          </div>
        </form>
      </Modal>
    </div>
  )
}

interface MirrorSync {
  running?: boolean
  phase?: string
  done?: number
  total?: number
  finishedAt?: string
  nextAt?: string
  error?: string
  mirror?: { packages: number; totalBytes: number; suites: number; blocked?: number }
}

/** One mirror: totals, sync state and a correct sources line per release. */
function MirrorCard({ remote, endpoint }: { remote: Remote; endpoint: string }) {
  const m = remote.mirror!
  const sync = (remote as unknown as { sync?: MirrorSync }).sync
  const offline = Boolean((remote as unknown as { offline?: boolean }).offline)
  const base = `${endpoint}/apt/${remote.name}`
  // Group suites into releases: jammy, jammy-updates, jammy-security -> jammy.
  const releases = m.flat ? m.suites : Array.from(new Set(m.suites.map((s) => s.split('-')[0])))
  const [release, setRelease] = useState(releases[releases.length - 1] || '')
  const components = (m.components && m.components.length ? m.components : ['main']).join(' ')
  const lines = m.flat
    ? [`deb [signed-by=/usr/share/keyrings/${remote.name}.gpg] ${base}/${release === '.' ? '' : release + '/'} /`]
    : m.suites.filter((s) => s.split('-')[0] === release).map((s) => `deb ${base} ${s} ${components}`)
  const isUbuntu = /ubuntu\.com/.test(remote.url)
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(lines.join('\n'))
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard unavailable */
    }
  }
  return (
    <li className={`bg-card rounded-lg border border-border p-5 space-y-3 ${remote.enabled ? '' : 'opacity-70'}`}>
      <div className="flex flex-wrap items-center gap-2">
        <Globe size={18} className="text-primary" aria-hidden="true" />
        <h3 className="font-semibold font-mono">{remote.name}</h3>
        {sync?.running ? (
          <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300">
            <RefreshCw size={11} className="animate-spin" aria-hidden="true" /> syncing {sync.total ? `${Math.round(((sync.done || 0) / sync.total) * 100)}%` : ''}
          </span>
        ) : sync?.error ? (
          <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300" title="The previous snapshot is still served">
            {sync.error}
          </span>
        ) : offline ? (
          <span className="text-xs px-2 py-0.5 rounded bg-secondary" title="Imported from an air-gap bundle; it never contacts the upstream">offline · imported</span>
        ) : sync?.finishedAt ? (
          <span className="text-xs px-2 py-0.5 rounded bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300">up to date</span>
        ) : (
          <span className="text-xs px-2 py-0.5 rounded bg-secondary">not synced yet</span>
        )}
      </div>
      {remote.description && <p className="text-sm text-foreground/70">{remote.description}</p>}
      <dl className="grid grid-cols-3 gap-2 text-sm">
        <div>
          <dt className="text-xs text-foreground/60">Packages</dt>
          <dd className="font-semibold">{sync?.mirror ? sync.mirror.packages.toLocaleString() : '—'}</dd>
        </div>
        <div>
          <dt className="text-xs text-foreground/60">Size</dt>
          <dd className="font-semibold">{sync?.mirror ? formatBytes(sync.mirror.totalBytes) : formatBytes(remote.cache?.bytes)}</dd>
        </div>
        <div>
          <dt className="text-xs text-foreground/60">{m.flat ? 'Directories' : 'Suites'}</dt>
          <dd className="font-semibold">{m.suites.length}</dd>
        </div>
      </dl>
      <p className="text-xs text-foreground/70">
        {(sync?.mirror?.blocked || 0) > 0 && <>{sync!.mirror!.blocked!.toLocaleString()} package files refused by the vulnerability gate · </>}
        {offline ? (
          <>Updated by importing transfer bundles · source <span className="font-mono">{remote.url}</span></>
        ) : (
          <>
            {sync?.finishedAt ? <>Synced {formatRelative(sync.finishedAt)}</> : 'Never synced'}
            {sync?.nextAt && !sync.running && <> · next sync {formatRelative(sync.nextAt)}</>} · upstream <span className="font-mono">{remote.url}</span>
          </>
        )}
      </p>
      <div className="space-y-1">
        <div className="flex items-center gap-2 text-xs">
          <label htmlFor={`rel-${remote.name}`} className="text-foreground/70">
            {m.flat ? 'Directory' : 'Release'}
          </label>
          <select id={`rel-${remote.name}`} value={release} onChange={(e) => setRelease(e.target.value)} className="px-2 py-1 bg-background border border-input rounded text-xs font-mono">
            {releases.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <button type="button" onClick={copy} className="ml-auto inline-flex items-center gap-1 px-2 py-1 rounded border border-border hover:bg-secondary" aria-label={`Copy sources for ${remote.name}`}>
            {copied ? <Check size={12} /> : <Copy size={12} />} Copy
          </button>
        </div>
        <pre className="bg-secondary/50 rounded-md p-2 text-xs font-mono overflow-x-auto">{lines.join('\n')}</pre>
        <p className="text-xs text-foreground/70">
          {isUbuntu
            ? 'Uses the stock Ubuntu keyring. Or replace the archive or security URL in the existing sources with this mirror.'
            : m.flat
              ? "Install the vendor's key to the signed-by path first; for CUDA the cuda-keyring package in this mirror provides it."
              : "Uses the vendor's signing key."}
        </p>
      </div>
    </li>
  )
}
