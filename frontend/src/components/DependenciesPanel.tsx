import { useEffect, useState } from 'react'
import { Package, Globe, Link2, Plus, Trash2, Download, Copy, Check, Sparkles, RefreshCw, AlertTriangle } from 'lucide-react'
import { dependencyAPI, jobAPI, remoteAPI, Dependency, DependencyKind, DependencyPreset, DependencyStatus, Job, Remote, RepoType, BACKEND_BASE_URL } from '../services/api'
import { useErrorHandler } from './ErrorBoundary'
import { useToast } from '../contexts/ToastContext'
import { useAuth } from '../contexts/AuthContext'
import { formatBytes, formatRelative } from '../lib/utils'

interface Props {
  type: RepoType
  namespace: string
  name: string
  canEdit: boolean
}

const KIND_LABEL: Record<DependencyKind, string> = { hub: 'Hub repository', url: 'File from URL', pip: 'Python package' }
const KIND_ICON: Record<DependencyKind, typeof Package> = { hub: Globe, url: Link2, pip: Package }

function stateBadge(s?: DependencyStatus) {
  const state = s?.state || 'missing'
  const cls =
    state === 'cached'
      ? 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300'
      : state === 'partial'
        ? 'bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300'
        : state === 'error'
          ? 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300'
          : 'bg-secondary text-foreground/70'
  return <span className={`px-2 py-0.5 rounded text-xs ${cls}`}>{state}</span>
}

function describe(d: Dependency) {
  switch (d.kind) {
    case 'hub':
      return `${d.repo}${d.repoType && d.repoType !== 'model' ? ` (${d.repoType})` : ''}`
    case 'url':
      return `${d.collection}/${d.path}`
    case 'pip':
      return `${d.package}${d.version ? `==${d.version}` : ''}`
  }
}

export default function DependenciesPanel({ type, namespace, name, canEdit }: Props) {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const { user } = useAuth()
  const isAdmin = !!user?.isAdmin
  const [deps, setDeps] = useState<Dependency[]>([])
  const [status, setStatus] = useState<Record<string, DependencyStatus>>({})
  const [fetchedAt, setFetchedAt] = useState<string | undefined>()
  const [suggestions, setSuggestions] = useState<DependencyPreset[]>([])
  const [job, setJob] = useState<Job | null>(null)
  const [remotes, setRemotes] = useState<Remote[]>([])
  const [adding, setAdding] = useState<Dependency | null>(null)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState<string | null>(null)

  const load = async () => {
    const res = await dependencyAPI.get(namespace, name, type)
    if (res.error) {
      handleError(res.error)
      return
    }
    const data = res.data!
    setDeps(data.dependencies || [])
    const map: Record<string, DependencyStatus> = {}
    for (const it of data.status?.items || []) map[it.key] = it
    setStatus(map)
    setFetchedAt(data.status?.fetchedAt)
    setSuggestions(data.suggestions || [])
    setJob(data.job || null)
  }

  useEffect(() => {
    load()
    remoteAPI.list().then((r) => setRemotes(r.data || []))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [type, namespace, name])

  useEffect(() => {
    if (!job || job.status !== 'running') return
    let cancelled = false
    const tick = async () => {
      const res = await jobAPI.get(job.id, true)
      if (cancelled) return
      if (res.data) {
        setJob(res.data)
        if (res.data.status !== 'running') {
          showToast(res.data.status === 'done' ? 'All dependencies cached' : `Fetch finished with errors: ${res.data.error}`, res.data.status === 'done' ? 'success' : 'error')
          load()
          return
        }
      }
      setTimeout(tick, 1000)
    }
    tick()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job?.id, job?.status])

  const save = async (next: Dependency[]) => {
    setBusy(true)
    const res = await dependencyAPI.set(namespace, name, { dependencies: next }, type)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return false
    }
    setDeps(res.data!.dependencies || [])
    const map: Record<string, DependencyStatus> = {}
    for (const it of res.data!.status?.items || []) map[it.key] = it
    setStatus(map)
    return true
  }

  const applyPreset = async (id: string) => {
    setBusy(true)
    const res = await dependencyAPI.set(namespace, name, { preset: id }, type)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast('Preset added', 'success')
    load()
  }

  const fetchAll = async () => {
    const res = await dependencyAPI.fetch(namespace, name, type)
    if (res.error) {
      handleError(res.error)
      return
    }
    setJob(res.data!)
  }

  const copy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(key)
      setTimeout(() => setCopied(null), 1500)
    } catch {
      showToast('Copy failed', 'error')
    }
  }

  const keyOf = (d: Dependency) => {
    switch (d.kind) {
      case 'hub':
        return `hub:${d.repoType || 'model'}:${d.repo}`
      case 'url':
        return `url:${d.collection || 'external'}/${d.path}`
      case 'pip':
        return `pip:${d.index || ''}:${d.package}==${d.version || ''}`
    }
  }

  const endpoint = BACKEND_BASE_URL || window.location.origin
  const hubRemotes = remotes.filter((r) => r.type === 'huggingface' && r.enabled)
  const pypiRemotes = remotes.filter((r) => r.type === 'pypi' && r.enabled)
  const usedHub = deps.find((d) => d.kind === 'hub')?.remote || hubRemotes[0]?.name
  const usedPypi = Array.from(new Set(deps.filter((d) => d.kind === 'pip').map((d) => d.index || pypiRemotes[0]?.name).filter(Boolean)))
  const tiktokenDeps = deps.filter((d) => d.kind === 'url' && d.collection === 'tiktoken')
  const inputClass = 'w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring'

  const snippetLines: string[] = []
  if (deps.some((d) => d.kind === 'hub') && usedHub) snippetLines.push(`export HF_ENDPOINT=${endpoint}/remotes/${usedHub}   # kernels and other Hub repos come from this server`)
  if (usedPypi.length > 0) {
    snippetLines.push(`export PIP_INDEX_URL=${endpoint}/pypi/${usedPypi[0]}/simple/`)
    if (usedPypi.length > 1) snippetLines.push(`export PIP_EXTRA_INDEX_URL="${usedPypi.slice(1).map((n) => `${endpoint}/pypi/${n}/simple/`).join(' ')}"`)
  }
  if (tiktokenDeps.length > 0) {
    snippetLines.push(`export TIKTOKEN_ENCODINGS_BASE=${endpoint}/files/tiktoken   # openai-harmony`)
    snippetLines.push(`export TIKTOKEN_CACHE_DIR=$HOME/.cache/tiktoken && mkdir -p $TIKTOKEN_CACHE_DIR`)
    for (const d of tiktokenDeps) {
      const st = status[keyOf(d)]
      if (st?.detail?.cacheKey) snippetLines.push(`curl -fsSL ${endpoint}/files/tiktoken/${d.path} -o $TIKTOKEN_CACHE_DIR/${st.detail.cacheKey}   # tiktoken caches by sha1(url)`)
    }
  }
  const otherUrl = deps.filter((d) => d.kind === 'url' && d.collection !== 'tiktoken')
  for (const d of otherUrl) snippetLines.push(`curl -fsSL ${endpoint}/files/${d.collection}/${d.path} -o ${d.path}`)

  return (
    <div className="space-y-6">
      <div className="bg-card rounded-lg border border-border p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-semibold">External dependencies</h2>
            <p className="text-sm text-foreground/70">
              What this model needs at runtime beyond its own files: other Hub repositories (for example kernels), files fetched from URLs (tokenizer encodings) and Python packages. Fetching caches them on this server so clients can be pointed here instead of the internet.
            </p>
          </div>
          <div className="flex gap-2">
            {canEdit && (
              <button onClick={() => setAdding({ kind: 'hub', repoType: 'model' })} className="flex items-center gap-2 px-3 py-2 border border-border rounded-md text-sm hover:bg-secondary">
                <Plus size={16} aria-hidden="true" /> Add
              </button>
            )}
            {canEdit && deps.length > 0 && (
              <button onClick={fetchAll} disabled={!!job && job.status === 'running'} className="flex items-center gap-2 px-3 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90 disabled:opacity-60">
                <Download size={16} aria-hidden="true" /> Fetch all
              </button>
            )}
          </div>
        </div>

        {job && job.status === 'running' && (
          <div className="text-sm space-y-1" role="status">
            <p className="flex items-center gap-2">
              <RefreshCw size={14} className="animate-spin" aria-hidden="true" /> {job.phase} {job.total > 0 && `(${job.done}/${job.total})`} · {formatBytes(job.bytes)}
              {canEdit && (
                <button onClick={() => jobAPI.cancel(job.id)} className="ml-auto text-xs text-red-700 dark:text-red-300 hover:underline">
                  Stop
                </button>
              )}
            </p>
            <div className="h-2 rounded-full bg-secondary overflow-hidden">
              <div className="h-full bg-primary transition-all" style={{ width: `${job.total ? Math.round((job.done / job.total) * 100) : 5}%` }} />
            </div>
          </div>
        )}

        {suggestions.length > 0 && canEdit && (
          <div className="rounded-md border border-primary/40 bg-primary/5 p-3 text-sm space-y-2">
            {suggestions.map((p) => {
              const have = new Set(deps.map(keyOf))
              const missing = p.dependencies.filter((d) => !have.has(keyOf(d)))
              return (
                <div key={p.id} className="flex flex-wrap items-start gap-3">
                  <Sparkles size={16} className="text-primary mt-0.5 shrink-0" aria-hidden="true" />
                  <div className="flex-1 min-w-0">
                    <p className="font-medium">
                      This looks like {p.name}. {missing.length === 0 ? 'All known dependencies are listed.' : `${missing.length} known ${missing.length === 1 ? 'dependency is' : 'dependencies are'} not listed yet.`}
                    </p>
                    <p className="text-foreground/70">{p.description}</p>
                  </div>
                  {missing.length > 0 && (
                    <button onClick={() => applyPreset(p.id)} disabled={busy} className="px-3 py-1.5 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90 disabled:opacity-60">
                      Add {p.name} preset
                    </button>
                  )}
                </div>
              )
            })}
          </div>
        )}

        {deps.length === 0 ? (
          <p className="text-sm text-foreground/70">No dependencies declared.</p>
        ) : (
          <ul className="divide-y divide-border border border-border rounded-lg">
            {deps.map((d) => {
              const k = keyOf(d)
              const s = status[k]
              const Icon = KIND_ICON[d.kind]
              return (
                <li key={k} className="px-4 py-3 text-sm flex items-start gap-3">
                  <Icon size={16} className="mt-0.5 text-foreground/70 shrink-0" aria-hidden="true" />
                  <div className="flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs break-all">{describe(d)}</span>
                      <span className="text-xs text-foreground/60">{KIND_LABEL[d.kind]}</span>
                      {stateBadge(s)}
                    </div>
                    {d.note && <p className="text-xs text-foreground/70 mt-0.5">{d.note}</p>}
                    {s && (
                      <p className="text-xs text-foreground/60 mt-0.5">
                        {s.kind === 'hub' && (s.files > 0 ? `${s.cached}/${s.files} files cached` : 'not cached yet')}
                        {s.kind === 'pip' && (s.cached > 0 ? `${s.cached} ${s.cached === 1 ? 'file' : 'files'} cached` : 'not cached yet')}
                        {s.kind === 'url' && (s.cached > 0 ? `cached (${formatBytes(s.bytes)})` : 'not cached yet')}
                        {s.bytes > 0 && s.kind !== 'url' && ` · ${formatBytes(s.bytes)}`}
                        {s.detail?.remote && ` · via ${s.detail.remote}`}
                        {s.detail?.servedAt && (
                          <>
                            {' · '}
                            <a className="font-mono hover:underline" href={`${endpoint}${s.detail.servedAt}`}>
                              {s.detail.servedAt}
                            </a>
                          </>
                        )}
                      </p>
                    )}
                    {s?.error && (
                      <p className="text-xs text-red-700 dark:text-red-300 mt-0.5 flex items-start gap-1">
                        <AlertTriangle size={12} className="mt-0.5 shrink-0" aria-hidden="true" /> {s.error}
                      </p>
                    )}
                  </div>
                  {canEdit && (
                    <button onClick={() => save(deps.filter((x) => keyOf(x) !== k))} disabled={busy} className="p-1.5 rounded-md text-foreground/60 hover:text-red-600 hover:bg-secondary" aria-label={`Remove ${describe(d)}`} title="Remove">
                      <Trash2 size={14} />
                    </button>
                  )}
                </li>
              )
            })}
          </ul>
        )}
        {fetchedAt && <p className="text-xs text-foreground/60">Last fetch {formatRelative(fetchedAt)}.</p>}
      </div>

      {snippetLines.length > 0 && (
        <div className="bg-card rounded-lg border border-border p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-medium">Use the cached dependencies</h3>
            <button onClick={() => copy(snippetLines.join('\n'), 'env')} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label="Copy environment snippet">
              {copied === 'env' ? <Check size={16} /> : <Copy size={16} />}
            </button>
          </div>
          <pre className="text-xs bg-secondary rounded-md p-3 overflow-x-auto whitespace-pre">{snippetLines.join('\n')}</pre>
          <p className="text-xs text-foreground/70">
            The kernels package and huggingface_hub follow HF_ENDPOINT; pip follows PIP_INDEX_URL; openai-harmony follows TIKTOKEN_ENCODINGS_BASE; the Python tiktoken package only reads its cache directory, hence the pre-seeding lines.
          </p>
        </div>
      )}

      {adding && (
        <div className="bg-card rounded-lg border border-border p-6 space-y-4" role="form" aria-label="Add dependency">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {(['hub', 'url', 'pip'] as DependencyKind[]).map((k) => (
              <button
                key={k}
                type="button"
                disabled={k === 'url' && !isAdmin}
                onClick={() => setAdding({ kind: k, repoType: 'model', collection: k === 'url' ? 'external' : undefined })}
                className={`text-left rounded-lg border px-3 py-2 text-sm disabled:opacity-50 ${adding.kind === k ? 'border-primary ring-1 ring-primary bg-primary/5' : 'border-border hover:bg-secondary/50'}`}
              >
                <span className="font-medium block">{KIND_LABEL[k]}</span>
                <span className="text-xs text-foreground/70">{k === 'hub' ? 'cached through a HuggingFace remote' : k === 'url' ? 'mirrored under /files (admins only)' : 'cached through a PyPI remote'}</span>
              </button>
            ))}
          </div>
          {adding.kind === 'hub' && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="text-sm sm:col-span-2">
                Repository
                <input value={adding.repo || ''} onChange={(e) => setAdding({ ...adding, repo: e.target.value.trim() })} className={`${inputClass} mt-1 font-mono`} placeholder="kernels-community/vllm-flash-attn3" />
              </label>
              <label className="text-sm">
                Remote
                <select value={adding.remote || ''} onChange={(e) => setAdding({ ...adding, remote: e.target.value })} className={`${inputClass} mt-1`}>
                  <option value="">first enabled</option>
                  {hubRemotes.map((r) => (
                    <option key={r.name} value={r.name}>
                      {r.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          )}
          {adding.kind === 'url' && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="text-sm sm:col-span-3">
                URL
                <input value={adding.url || ''} onChange={(e) => setAdding({ ...adding, url: e.target.value.trim() })} className={`${inputClass} mt-1 font-mono`} placeholder="https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken" />
              </label>
              <label className="text-sm">
                Collection
                <input value={adding.collection || ''} onChange={(e) => setAdding({ ...adding, collection: e.target.value.trim() })} className={`${inputClass} mt-1 font-mono`} placeholder="tiktoken" />
              </label>
              <label className="text-sm sm:col-span-2">
                File name <span className="text-foreground/70">(default: last part of the URL)</span>
                <input value={adding.path || ''} onChange={(e) => setAdding({ ...adding, path: e.target.value.trim() })} className={`${inputClass} mt-1 font-mono`} />
              </label>
            </div>
          )}
          {adding.kind === 'pip' && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="text-sm">
                Package
                <input value={adding.package || ''} onChange={(e) => setAdding({ ...adding, package: e.target.value.trim() })} className={`${inputClass} mt-1 font-mono`} placeholder="kernels" />
              </label>
              <label className="text-sm">
                Version <span className="text-foreground/70">(empty = latest)</span>
                <input value={adding.version || ''} onChange={(e) => setAdding({ ...adding, version: e.target.value.trim() })} className={`${inputClass} mt-1 font-mono`} placeholder="0.9.0" />
              </label>
              <label className="text-sm">
                Index
                <select value={adding.index || ''} onChange={(e) => setAdding({ ...adding, index: e.target.value })} className={`${inputClass} mt-1`}>
                  <option value="">first pypi remote</option>
                  {pypiRemotes.map((r) => (
                    <option key={r.name} value={r.name}>
                      {r.name}
                    </option>
                  ))}
                </select>
                {pypiRemotes.length === 0 && <span className="block text-xs text-amber-700 dark:text-amber-300 mt-1">No pypi remote configured yet (Settings → Remotes).</span>}
              </label>
            </div>
          )}
          <label className="text-sm block">
            Note <span className="text-foreground/70">(optional)</span>
            <input value={adding.note || ''} onChange={(e) => setAdding({ ...adding, note: e.target.value })} className={`${inputClass} mt-1`} placeholder="why it is needed" />
          </label>
          <div className="flex justify-end gap-2">
            <button onClick={() => setAdding(null)} className="px-4 py-2 border border-border rounded-md text-sm hover:bg-secondary">
              Cancel
            </button>
            <button
              onClick={async () => {
                if (await save([...deps, adding])) setAdding(null)
              }}
              disabled={busy}
              className="px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90 disabled:opacity-60"
            >
              Add dependency
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
