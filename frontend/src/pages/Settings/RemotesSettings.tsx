import { useEffect, useState } from 'react'
import { Globe, Plus, Trash2, Pencil, Eraser, Power, RefreshCw } from 'lucide-react'
import { remoteAPI, Remote, RemoteInput, RemoteType, RemoteSyncReport, APTMirror, BACKEND_BASE_URL } from '../../services/api'
import { useErrorHandler } from '../../components/ErrorBoundary'
import { useToast } from '../../contexts/ToastContext'
import { Modal } from '../../components/ui/Modal'
import { ConfirmDialog } from '../../components/ui/ConfirmDialog'
import { formatBytes, formatRelative, formatDateTime } from '../../lib/utils'

const emptyForm: RemoteInput = { name: '', type: 'huggingface', url: 'https://huggingface.co', token: '', enabled: true, description: '', metadataTTL: 600, priority: 0, syncInterval: 0, syncPrefetch: false }
const LTS = ['focal', 'jammy', 'noble', 'resolute']

/** Ready-made mirror settings for repositories people commonly mirror. */
const MIRROR_PRESETS: { id: string; label: string; name: string; url: string; description: string; mirror: APTMirror; syncInterval: number; usage: string }[] = [
  {
    id: 'ubuntu',
    label: 'Ubuntu LTS archive (20.04 to 26.04)',
    name: 'ubuntu',
    url: 'http://archive.ubuntu.com/ubuntu',
    description: 'Ubuntu archive mirror: focal, jammy, noble, resolute with -updates and -backports',
    mirror: { suites: LTS.flatMap((d) => [d, `${d}-updates`, `${d}-backports`]), components: ['main', 'restricted', 'universe', 'multiverse'], architectures: ['amd64'], keepKernels: 2, concurrency: 8 },
    syncInterval: 6 * 3600,
    usage: 'Replace http://archive.ubuntu.com/ubuntu with this remote in the sources.',
  },
  {
    id: 'ubuntu-security',
    label: 'Ubuntu security (20.04 to 26.04)',
    name: 'ubuntu-security',
    url: 'http://security.ubuntu.com/ubuntu',
    description: 'Ubuntu security pocket mirror for every LTS release',
    mirror: { suites: LTS.map((d) => `${d}-security`), components: ['main', 'restricted', 'universe', 'multiverse'], architectures: ['amd64'], keepKernels: 2, concurrency: 8 },
    syncInterval: 3600,
    usage: 'Replace http://security.ubuntu.com/ubuntu with this remote in the sources.',
  },
  {
    id: 'cuda',
    label: 'NVIDIA CUDA (Ubuntu 20.04 to 26.04)',
    name: 'nvidia-cuda',
    url: 'https://developer.download.nvidia.com/compute/cuda/repos',
    description: 'NVIDIA CUDA repositories for Ubuntu LTS, x86_64',
    mirror: { suites: ['ubuntu2004/x86_64', 'ubuntu2204/x86_64', 'ubuntu2404/x86_64', 'ubuntu2604/x86_64'], flat: true, architectures: ['amd64'], keepVersions: 2, concurrency: 8 },
    syncInterval: 24 * 3600,
    usage: 'deb [signed-by=/usr/share/keyrings/cuda-archive-keyring.gpg] <remote>/ubuntu2404/x86_64/ /',
  },
  ...(['focal', 'jammy', 'noble'] as const).map((d) => ({
    id: `dgx-${d}`,
    label: `NVIDIA DGX BaseOS (${d})`,
    name: `nvidia-dgx-${d}`,
    url: `https://repo.download.nvidia.com/baseos/ubuntu/${d}/x86_64`,
    description: `NVIDIA DGX BaseOS repository for ${d}`,
    mirror: { suites: [d], architectures: ['amd64'], keepVersions: 2 } as APTMirror,
    syncInterval: 24 * 3600,
    usage: `deb [signed-by=…] <remote> ${d} common dgx`,
  })),
  {
    id: 'container-toolkit',
    label: 'NVIDIA container toolkit',
    name: 'nvidia-container-toolkit',
    url: 'https://nvidia.github.io/libnvidia-container/stable/deb',
    description: 'NVIDIA container toolkit (stable), amd64',
    mirror: { suites: ['amd64'], flat: true, architectures: ['amd64'], keepVersions: 3 },
    syncInterval: 24 * 3600,
    usage: 'deb [signed-by=…] <remote>/amd64 /',
  },
]

const listText = (l?: string[]) => (l || []).join(' ')
const textList = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)

const SCHEDULES = [
  { value: 0, label: 'Off (refresh on access only)' },
  { value: 900, label: 'Every 15 minutes' },
  { value: 3600, label: 'Every hour' },
  { value: 6 * 3600, label: 'Every 6 hours' },
  { value: 24 * 3600, label: 'Daily' },
  { value: 7 * 24 * 3600, label: 'Weekly' },
]

function describeSync(r: Remote) {
  const s = r.sync
  if (!s) return null
  if (s.running) {
    return (
      <span className="inline-flex items-center gap-1" role="status">
        <RefreshCw size={12} className="animate-spin" aria-hidden="true" />
        Syncing{s.phase ? `: ${s.phase}` : '…'} {s.total > 0 && `(${s.done}/${s.total})`}
      </span>
    )
  }
  if (!s.finishedAt) return r.syncInterval > 0 ? 'Never synced' : null
  const parts = [`${s.checked} checked`, `${s.updated} updated`]
  if (s.removed) parts.push(`${s.removed} removed`)
  if (s.failed) parts.push(`${s.failed} failed`)
  if (s.prefetched) parts.push(`${s.prefetched} files re-downloaded (${formatBytes(s.bytes)})`)
  if (s.mirror) {
    parts.length = 0
    parts.push(`${s.mirror.packages} packages mirrored (${formatBytes(s.mirror.totalBytes)})`, `${s.mirror.downloaded} new (${formatBytes(s.mirror.bytes)})`)
    if (s.mirror.excluded) parts.push(`${s.mirror.excluded} left out by retention`)
    if (s.mirror.blocked) parts.push(`${s.mirror.blocked} refused by the vulnerability gate`)
    if (s.mirror.pruned) parts.push(`${s.mirror.pruned} pruned`)
    if (s.mirror.failed) parts.push(`${s.mirror.failed} failed`)
  }
  return (
    <>
      {s.trigger === 'scheduled' ? 'Scheduled sync' : 'Synced'}{' '}
      <time dateTime={s.finishedAt} title={formatDateTime(s.finishedAt)}>
        {formatRelative(s.finishedAt)}
      </time>
      : {parts.join(', ')}
      {s.error && <span className="text-red-700 dark:text-red-300"> · {s.error}</span>}
    </>
  )
}
const defaultUrl: Record<RemoteType, string> = { huggingface: 'https://huggingface.co', apt: 'http://archive.ubuntu.com/ubuntu', pypi: 'https://pypi.org/simple' }
const typeLabel: Record<RemoteType, string> = { huggingface: 'HuggingFace', apt: 'APT', pypi: 'PyPI' }

export default function RemotesSettings() {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [remotes, setRemotes] = useState<Remote[]>([])
  const [loading, setLoading] = useState(true)
  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<Remote | null>(null)
  const [form, setForm] = useState<RemoteInput>(emptyForm)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [pending, setPending] = useState<{ kind: 'delete' | 'purge'; remote: Remote } | null>(null)

  const load = async () => {
    setLoading(true)
    const res = await remoteAPI.list()
    if (res.error) handleError(res.error)
    else setRemotes(res.data || [])
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const openCreate = () => {
    setEditing(null)
    setForm(emptyForm)
    setError(null)
    setFormOpen(true)
  }
  const openEdit = (r: Remote) => {
    setEditing(r)
    setForm({ name: r.name, type: r.type, url: r.url, token: '', enabled: r.enabled, description: r.description || '', metadataTTL: r.metadataTTL, priority: r.priority, syncInterval: r.syncInterval || 0, syncPrefetch: !!r.syncPrefetch, mirror: r.mirror || null })
    setError(null)
    setFormOpen(true)
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    const res = editing ? await remoteAPI.update(editing.name, form) : await remoteAPI.create(form)
    setBusy(false)
    if (res.error) {
      setError(res.error)
      return
    }
    showToast(editing ? `Updated ${form.name}` : `Added remote ${form.name}`, 'success')
    setFormOpen(false)
    load()
  }

  // Poll while any remote is syncing.
  const anyRunning = remotes.some((r) => r.sync?.running)
  useEffect(() => {
    if (!anyRunning) return
    const id = setInterval(async () => {
      const updates = await Promise.all(remotes.filter((r) => r.sync?.running).map(async (r) => [r.name, (await remoteAPI.syncStatus(r.name)).data] as [string, RemoteSyncReport | undefined]))
      let finished = false
      setRemotes((prev) =>
        prev.map((r) => {
          const u = updates.find(([n]) => n === r.name)?.[1]
          if (!u) return r
          if (!u.running) finished = true
          return { ...r, sync: u }
        }),
      )
      if (finished) {
        showToast('Sync finished', 'success')
        load()
      }
    }, 1500)
    return () => clearInterval(id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [anyRunning])

  const syncNow = async (r: Remote) => {
    const res = await remoteAPI.sync(r.name)
    if (res.error) {
      handleError(res.error)
      return
    }
    setRemotes((prev) => prev.map((x) => (x.name === r.name ? { ...x, sync: res.data } : x)))
  }

  const toggle = async (r: Remote) => {
    const res = await remoteAPI.update(r.name, { enabled: !r.enabled })
    if (res.error) handleError(res.error)
    else load()
  }

  const confirmPending = async () => {
    if (!pending) return
    setBusy(true)
    const res = pending.kind === 'delete' ? await remoteAPI.remove(pending.remote.name) : await remoteAPI.purge(pending.remote.name)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(pending.kind === 'delete' ? `Removed ${pending.remote.name}` : `Purged cache of ${pending.remote.name}`, 'success')
    setPending(null)
    load()
  }

  const endpoint = BACKEND_BASE_URL || window.location.origin
  const inputClass = 'w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring'

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold">Remote repositories</h2>
          <p className="text-sm text-foreground/70">
            Pull-through caches. HuggingFace remotes answer requests for repositories that do not exist here; APT remotes mirror a Debian or Ubuntu archive under /apt/&lt;name&gt;; PyPI remotes serve a pip index under /pypi/&lt;name&gt;/simple/. Files are fetched once and served from this server afterwards.
          </p>
        </div>
        <button onClick={openCreate} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 whitespace-nowrap">
          <Plus size={16} aria-hidden="true" />
          Add remote
        </button>
      </div>

      {loading ? (
        <p className="text-sm text-foreground/70">Loading…</p>
      ) : remotes.length === 0 ? (
        <div className="p-8 text-center text-foreground/70 border border-dashed border-border rounded-lg">
          <Globe size={36} className="mx-auto mb-3 text-foreground/30" aria-hidden="true" />
          <p>No remotes yet. Add huggingface.co to let clients pull any public model through this server.</p>
        </div>
      ) : (
        <ul className="space-y-3">
          {remotes.map((r) => (
            <li key={r.name} className={`border border-border rounded-lg p-4 ${r.enabled ? '' : 'opacity-70'}`}>
              <div className="flex items-start gap-3">
                <Globe size={20} className="text-primary mt-0.5 shrink-0" aria-hidden="true" />
                <div className="flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-semibold">{r.name}</h3>
                    <span className="px-2 py-0.5 rounded text-xs bg-secondary">{typeLabel[r.type] || r.type}</span>
                    <span className={`px-2 py-0.5 rounded text-xs ${r.enabled ? 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300' : 'bg-secondary text-foreground/80'}`}>
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                    {r.offline && <span className="px-2 py-0.5 rounded text-xs bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300" title="Serves only what is cached; never contacts the upstream">offline</span>}
                    <span className="text-xs text-foreground/70">priority {r.priority}</span>
                    {r.tokenSet && <span className="text-xs text-foreground/70">· upstream token set</span>}
                  </div>
                  <p className="text-sm font-mono text-foreground/80 truncate">{r.url}</p>
                  {r.description && <p className="text-sm text-foreground/70">{r.description}</p>}
                  <p className="text-xs text-foreground/70 mt-2">
                    Cache: {r.cache?.repositories ?? 0} {r.type === 'pypi' ? (r.cache?.repositories === 1 ? 'project' : 'projects') : r.cache?.repositories === 1 ? 'repository' : 'repositories'}, {r.cache?.files ?? 0} files, {formatBytes(r.cache?.bytes)} · metadata refreshed every{' '}
                    {Math.round(r.metadataTTL / 60)} min
                    {r.syncInterval > 0 && (
                      <>
                        {' '}
                        · scheduled sync {SCHEDULES.find((o) => o.value === r.syncInterval)?.label.toLowerCase() || `every ${Math.round(r.syncInterval / 60)} min`}
                        {r.sync?.nextAt && !r.sync.running && <> (next {formatRelative(r.sync.nextAt)})</>}
                      </>
                    )}
                  </p>
                  {describeSync(r) && <p className="text-xs text-foreground/70 mt-1">{describeSync(r)}</p>}
                  {r.sync?.errors && r.sync.errors.length > 0 && !r.sync.running && (
                    <details className="text-xs text-foreground/70 mt-1">
                      <summary className="cursor-pointer">{r.sync.errors.length} sync {r.sync.errors.length === 1 ? 'error' : 'errors'}</summary>
                      <ul className="font-mono mt-1 space-y-0.5 break-all">
                        {r.sync.errors.map((e) => (
                          <li key={e}>{e}</li>
                        ))}
                      </ul>
                    </details>
                  )}
                  <p className="text-xs text-foreground/70 mt-1">
                    {r.type === 'apt' ? (
                      <>
                        Use it with <code className="font-mono">deb {endpoint}/apt/{r.name} jammy main</code>
                      </>
                    ) : r.type === 'pypi' ? (
                      <>
                        Use it with <code className="font-mono">pip install --index-url {endpoint}/pypi/{r.name}/simple/ …</code> (or PIP_EXTRA_INDEX_URL for additional indexes)
                      </>
                    ) : (
                      <>
                        Pin a client to this remote with <code className="font-mono">HF_ENDPOINT={endpoint}/remotes/{r.name}</code>
                      </>
                    )}
                  </p>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    onClick={() => syncNow(r)}
                    disabled={!!r.sync?.running || !r.enabled || !!r.offline}
                    className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary disabled:opacity-40 disabled:cursor-not-allowed"
                    aria-label={`Sync ${r.name} now`}
                    title={r.offline ? 'Offline remotes never contact the upstream' : 'Sync now'}
                  >
                    <RefreshCw size={16} className={r.sync?.running ? 'animate-spin' : ''} />
                  </button>
                  <button onClick={() => toggle(r)} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label={r.enabled ? `Disable ${r.name}` : `Enable ${r.name}`} title={r.enabled ? 'Disable' : 'Enable'}>
                    <Power size={16} />
                  </button>
                  <button onClick={() => openEdit(r)} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label={`Edit ${r.name}`} title="Edit">
                    <Pencil size={16} />
                  </button>
                  <button onClick={() => setPending({ kind: 'purge', remote: r })} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label={`Purge cache of ${r.name}`} title="Purge cache">
                    <Eraser size={16} />
                  </button>
                  <button onClick={() => setPending({ kind: 'delete', remote: r })} className="p-2 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary" aria-label={`Remove ${r.name}`} title="Remove remote">
                    <Trash2 size={16} />
                  </button>
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}

      <Modal open={formOpen} onClose={() => setFormOpen(false)} title={editing ? `Edit ${editing.name}` : 'Add remote'} description={(form.type || 'huggingface') === 'apt' ? 'Any Debian or Ubuntu archive reachable over HTTP works as an upstream.' : (form.type || 'huggingface') === 'pypi' ? 'Any PEP 503 simple index works as an upstream: pypi.org, a devpi, or an extra index.' : 'Any server that speaks the HuggingFace Hub API works as an upstream.'}>
        <form onSubmit={submit} className="space-y-4" noValidate>
          {error && (
            <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-3 dark:bg-red-900/20 dark:text-red-300 dark:border-red-800">
              {error}
            </p>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="remote-name" className="block text-sm font-medium mb-1">
                Name
              </label>
              <input id="remote-name" value={form.name} disabled={!!editing} onChange={(e) => setForm({ ...form, name: e.target.value.trim().toLowerCase() })} className={`${inputClass} disabled:opacity-60`} placeholder="huggingface" required />
              <p className="text-xs text-foreground/70 mt-1">Lowercase letters, numbers, dots, dashes.</p>
            </div>
            <div>
              <label htmlFor="remote-priority" className="block text-sm font-medium mb-1">
                Priority
              </label>
              <input id="remote-priority" type="number" min={0} value={form.priority ?? 0} onChange={(e) => setForm({ ...form, priority: Number(e.target.value) })} className={inputClass} />
              <p className="text-xs text-foreground/70 mt-1">Lower is tried first.</p>
            </div>
          </div>
          <div>
            <span className="block text-sm font-medium mb-2">Type</span>
            <div className="flex gap-2" role="radiogroup" aria-label="Remote type">
              {(['huggingface', 'apt', 'pypi'] as RemoteType[]).map((t) => (
                <button
                  key={t}
                  type="button"
                  role="radio"
                  aria-checked={(form.type || 'huggingface') === t}
                  disabled={!!editing}
                  onClick={() => setForm({ ...form, type: t, url: form.url === defaultUrl[form.type || 'huggingface'] ? defaultUrl[t] : form.url })}
                  className={`flex-1 px-3 py-2 rounded-md border text-sm disabled:opacity-60 ${
                    (form.type || 'huggingface') === t ? 'bg-primary text-primary-foreground border-primary' : 'bg-background border-border hover:bg-secondary'
                  }`}
                >
                  {t === 'apt' ? 'APT (Debian/Ubuntu)' : t === 'pypi' ? 'PyPI (pip index)' : 'HuggingFace Hub'}
                </button>
              ))}
            </div>
            <p className="text-xs text-foreground/70 mt-1">
              {(form.type || 'huggingface') === 'apt'
                ? 'Caches an archive like archive.ubuntu.com; index files are revalidated on the TTL, packages are kept forever.'
                : (form.type || 'huggingface') === 'pypi'
                  ? 'Caches a PEP 503 package index such as pypi.org/simple or an extra index like wheels.vllm.ai/gpt-oss; project pages are revalidated on the TTL, distribution files are kept forever.'
                  : 'Caches models, datasets and spaces fetched through this server.'}
            </p>
          </div>
          <div>
            <label htmlFor="remote-url" className="block text-sm font-medium mb-1">
              Upstream URL
            </label>
            <input id="remote-url" type="url" value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value.trim() })} className={inputClass} placeholder="https://huggingface.co" required />
          </div>
          <div>
            <label htmlFor="remote-token" className="block text-sm font-medium mb-1">
              Upstream token <span className="font-normal text-foreground/70">(optional{editing?.tokenSet ? ', leave blank to keep the current one' : ''})</span>
            </label>
            <input id="remote-token" type="password" autoComplete="off" value={form.token || ''} onChange={(e) => setForm({ ...form, token: e.target.value })} className={inputClass} placeholder={(form.type || 'huggingface') === 'huggingface' ? 'hf_…' : 'usually empty'} />
            <p className="text-xs text-foreground/70 mt-1">Sent as a bearer token to the upstream. Everything fetched with it becomes readable here.</p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="remote-ttl" className="block text-sm font-medium mb-1">
                Metadata refresh (seconds)
              </label>
              <input id="remote-ttl" type="number" min={1} value={form.metadataTTL ?? 600} onChange={(e) => setForm({ ...form, metadataTTL: Number(e.target.value) })} className={inputClass} />
            </div>
            <div>
              <label htmlFor="remote-description" className="block text-sm font-medium mb-1">
                Description
              </label>
              <input id="remote-description" value={form.description || ''} onChange={(e) => setForm({ ...form, description: e.target.value })} className={inputClass} />
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="remote-sync" className="block text-sm font-medium mb-1">
                Scheduled sync
              </label>
              <select id="remote-sync" value={form.syncInterval ?? 0} onChange={(e) => setForm({ ...form, syncInterval: Number(e.target.value) })} className={inputClass}>
                {SCHEDULES.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
              <p className="text-xs text-foreground/70 mt-1">
                {(form.type || 'huggingface') === 'apt'
                ? form.mirror
                  ? 'Downloads every new package of the selected suites, then switches clients to the new indexes.'
                  : 'Revalidates every cached index (Release, Packages, …) with the upstream so clients see new package versions without waiting for the TTL.'
                : (form.type || 'huggingface') === 'pypi'
                  ? 'Revalidates every cached project page so new releases show up without waiting for the TTL.'
                  : 'Re-reads upstream metadata for every cached repository so new commits are picked up before anyone asks.'}
              </p>
            </div>
            {(form.type || 'huggingface') === 'apt' && (
              <div className="sm:col-span-2 rounded-lg border border-border p-4 space-y-3">
                <label className="flex items-start gap-3 text-sm cursor-pointer">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={!!form.mirror}
                    onChange={(e) => setForm({ ...form, mirror: e.target.checked ? { suites: [], architectures: ['amd64'], keepKernels: 2 } : null })}
                  />
                  <span>
                    <span className="font-medium">Full mirror</span>
                    <span className="block text-xs text-foreground/70">Each sync downloads every package of the selected suites and then switches clients to the new indexes, so machines can install anything without reaching the internet. Signed indexes are served unchanged; clients keep the vendor's keys.</span>
                  </span>
                </label>
                {form.mirror && (
                  <>
                    <label className="text-sm block">
                      Start from a preset
                      <select
                        className={`${inputClass} mt-1`}
                        value=""
                        onChange={(e) => {
                          const p = MIRROR_PRESETS.find((x) => x.id === e.target.value)
                          if (p) setForm({ ...form, name: editing ? form.name : p.name, url: p.url, description: p.description, mirror: { ...p.mirror }, syncInterval: p.syncInterval })
                        }}
                      >
                        <option value="">Choose…</option>
                        {MIRROR_PRESETS.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.label}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="text-sm block">
                      {form.mirror.flat ? 'Directories with a flat Release file' : 'Suites (under dists/)'}
                      <textarea rows={2} className={`${inputClass} mt-1 font-mono`} value={listText(form.mirror.suites)} onChange={(e) => setForm({ ...form, mirror: { ...form.mirror!, suites: textList(e.target.value) } })} placeholder={form.mirror.flat ? 'ubuntu2404/x86_64' : 'noble noble-updates noble-security'} />
                    </label>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={!!form.mirror.flat} onChange={(e) => setForm({ ...form, mirror: { ...form.mirror!, flat: e.target.checked } })} />
                        Flat repository (Release next to Packages, as NVIDIA's are)
                      </label>
                      {!form.mirror.flat && (
                        <label className="text-sm">
                          Components <span className="text-foreground/70">(empty = all)</span>
                          <input className={`${inputClass} mt-1 font-mono`} value={listText(form.mirror.components)} onChange={(e) => setForm({ ...form, mirror: { ...form.mirror!, components: textList(e.target.value) } })} placeholder="main restricted universe multiverse" />
                        </label>
                      )}
                      <label className="text-sm">
                        Architectures
                        <input className={`${inputClass} mt-1 font-mono`} value={listText(form.mirror.architectures)} onChange={(e) => setForm({ ...form, mirror: { ...form.mirror!, architectures: textList(e.target.value) } })} placeholder="amd64" />
                      </label>
                      <label className="text-sm">
                        Keep newest kernels per kernel line <span className="text-foreground/70">(0 = all)</span>
                        <input type="number" min={0} className={`${inputClass} mt-1`} value={form.mirror.keepKernels ?? 0} onChange={(e) => setForm({ ...form, mirror: { ...form.mirror!, keepKernels: Number(e.target.value) } })} />
                      </label>
                      <label className="text-sm">
                        Keep newest versions per package <span className="text-foreground/70">(0 = all)</span>
                        <input type="number" min={0} className={`${inputClass} mt-1`} value={form.mirror.keepVersions ?? 0} onChange={(e) => setForm({ ...form, mirror: { ...form.mirror!, keepVersions: Number(e.target.value) } })} />
                      </label>
                    </div>
                    <p className="text-xs text-foreground/70">
                      Retention only limits what is downloaded ahead of time. Older versions stay listed in the vendor's signed indexes and are fetched on demand while the server is online. A sync that would not fit on disk is refused before it downloads anything.
                    </p>
                  </>
                )}
              </div>
            )}
            {(form.type || 'huggingface') === 'huggingface' && (
              <label className="flex items-start gap-3 text-sm cursor-pointer sm:pt-7">
                <input type="checkbox" className="mt-0.5" checked={!!form.syncPrefetch} onChange={(e) => setForm({ ...form, syncPrefetch: e.target.checked })} />
                <span>
                  Re-download cached files when the upstream changes
                  <span className="block text-xs text-foreground/70">Keeps the cache warm after a new commit instead of waiting for the next request.</span>
                </span>
              </label>
            )}
          </div>
          <label className="flex items-center gap-3 text-sm cursor-pointer">
            <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
            Enabled for transparent lookups
          </label>
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={() => setFormOpen(false)} className="px-4 py-2 border border-border rounded-md hover:bg-secondary">
              Cancel
            </button>
            <button type="submit" disabled={busy} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
              {editing ? 'Save' : 'Add remote'}
            </button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={pending !== null}
        title={pending?.kind === 'delete' ? 'Remove remote?' : 'Purge cache?'}
        message={
          pending?.kind === 'delete'
            ? `${pending.remote.name} will be removed together with everything cached from it. Clients pinned to /remotes/${pending.remote.name} will stop working.`
            : `All repositories and files cached from ${pending?.remote.name} will be deleted and fetched again on next use.`
        }
        confirmLabel={pending?.kind === 'delete' ? 'Remove remote' : 'Purge cache'}
        destructive
        busy={busy}
        onConfirm={confirmPending}
        onCancel={() => setPending(null)}
      />
    </div>
  )
}
