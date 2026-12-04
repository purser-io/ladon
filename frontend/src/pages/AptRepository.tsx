import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Package, Upload, Trash2, Lock, Globe, AlertCircle, Copy, Check } from 'lucide-react'
import { aptAPI, AptRepo, AptPackage, BACKEND_BASE_URL } from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useErrorHandler } from '../components/ErrorBoundary'
import { useToast } from '../contexts/ToastContext'
import { ConfirmDialog } from '../components/ui/ConfirmDialog'
import { formatBytes, formatRelative, formatDateTime } from '../lib/utils'

export default function AptRepository() {
  const { name = '' } = useParams<{ name: string }>()
  const navigate = useNavigate()
  const { user } = useAuth()
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [repo, setRepo] = useState<AptRepo | null>(null)
  const [loading, setLoading] = useState(true)
  const [notFound, setNotFound] = useState(false)
  const [distribution, setDistribution] = useState('jammy')
  const [component, setComponent] = useState('main')
  const [uploading, setUploading] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<AptPackage | null>(null)
  const [confirmRepoDelete, setConfirmRepoDelete] = useState(false)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)

  const isAdmin = !!user?.isAdmin
  const canWrite = !!user && (isAdmin || user.scopes.includes('write'))
  const canDelete = !!user && (isAdmin || user.scopes.includes('delete'))
  const endpoint = BACKEND_BASE_URL || window.location.origin

  const load = async () => {
    setLoading(true)
    const res = await aptAPI.get(name)
    if (res.status === 404) setNotFound(true)
    else if (res.error) handleError(res.error)
    else setRepo(res.data || null)
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [name])

  const onFiles = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || [])
    e.target.value = ''
    if (files.length === 0) return
    if (!distribution.trim()) {
      handleError('Enter a distribution (for example jammy) before uploading')
      return
    }
    let ok = 0
    for (const f of files) {
      setUploading(f.name)
      const res = await aptAPI.upload(name, f, distribution.trim(), component.trim() || 'main')
      if (res.error) handleError(`${f.name}: ${res.error}`)
      else ok++
    }
    setUploading(null)
    if (ok > 0) {
      showToast(`Published ${ok} ${ok === 1 ? 'package' : 'packages'} to ${distribution}/${component}`, 'success')
      load()
    }
  }

  const removePackage = async () => {
    if (!pendingDelete) return
    setBusy(true)
    const res = await aptAPI.removePackage(name, pendingDelete)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(`Removed ${pendingDelete.name} ${pendingDelete.version}`, 'success')
    setPendingDelete(null)
    load()
  }

  const removeRepo = async () => {
    setBusy(true)
    const res = await aptAPI.remove(name)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(`Deleted ${name}`, 'success')
    navigate('/apt')
  }

  const toggleVisibility = async () => {
    if (!repo) return
    const res = await aptAPI.update(name, { private: !repo.private })
    if (res.error) handleError(res.error)
    else load()
  }

  if (loading) return <div className="p-12 text-center text-foreground/70">Loading…</div>
  if (notFound || !repo) {
    return (
      <div className="p-12 text-center">
        <AlertCircle size={48} className="mx-auto mb-4 text-red-500" aria-hidden="true" />
        <h1 className="text-xl font-bold mb-2">Repository not found</h1>
        <Link to="/apt" className="text-primary hover:underline">
          Back to APT repositories
        </Link>
      </div>
    )
  }

  const dists = Array.from(new Set(repo.packages.map((p) => p.distribution))).sort()
  const setupDist = dists[0] || distribution || 'jammy'
  const comps = Array.from(new Set(repo.packages.filter((p) => p.distribution === setupDist).map((p) => p.component))).sort()
  const setup = [
    `curl -fsSL ${endpoint}/apt/public.key | sudo gpg --dearmor -o /etc/apt/keyrings/ladon.gpg`,
    `echo "deb [signed-by=/etc/apt/keyrings/ladon.gpg] ${endpoint}/apt/${name} ${setupDist} ${comps.join(' ') || 'main'}" | sudo tee /etc/apt/sources.list.d/${name}.list`,
    repo.private ? `# private repository: add credentials\nprintf 'machine ${endpoint.replace(/^https?:\/\//, '')}/apt/${name} login token password <API_TOKEN>\\n' | sudo tee /etc/apt/auth.conf.d/${name}.conf` : null,
    `sudo apt update`,
  ]
    .filter(Boolean)
    .join('\n')
  const uploadCmd = `curl -u token:$HF_TOKEN -T ./package.deb "${endpoint}/apt/${name}/upload/package.deb?distribution=${distribution || 'jammy'}&component=${component || 'main'}"`
  const sorted = [...repo.packages].sort((a, b) => a.distribution.localeCompare(b.distribution) || a.component.localeCompare(b.component) || a.name.localeCompare(b.name) || a.version.localeCompare(b.version))

  return (
    <div className="space-y-6">
      <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm text-foreground/70">
        <Link to="/apt" className="hover:text-primary hover:underline">
          APT
        </Link>
        <span aria-hidden="true">/</span>
        <span className="text-foreground font-medium">{name}</span>
      </nav>

      <div className="bg-card rounded-lg border border-border p-6 shadow-sm">
        <div className="flex items-start gap-4">
          <div className="p-3 bg-primary/10 rounded-lg shrink-0" aria-hidden="true">
            <Package size={28} className="text-primary" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <h1 className="text-2xl font-bold font-mono">{name}</h1>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-secondary rounded text-xs">
                {repo.private ? <Lock size={12} aria-hidden="true" /> : <Globe size={12} aria-hidden="true" />}
                {repo.private ? 'Private' : 'Public'}
              </span>
            </div>
            {repo.description && <p className="text-foreground/80 mb-2">{repo.description}</p>}
            <p className="text-sm text-foreground/70">
              {repo.packages.length} {repo.packages.length === 1 ? 'package' : 'packages'} · {formatBytes(repo.packages.reduce((n, p) => n + p.size, 0))}
              {dists.length > 0 && <> · {dists.join(', ')}</>} · updated {formatRelative(repo.updatedAt)}
            </p>
          </div>
        </div>
        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2 mt-5 pt-4 border-t border-border">
            <button onClick={toggleVisibility} className="flex items-center gap-2 px-3 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80">
              {repo.private ? <Globe size={16} aria-hidden="true" /> : <Lock size={16} aria-hidden="true" />}
              {repo.private ? 'Make public' : 'Make private'}
            </button>
            <button onClick={() => setConfirmRepoDelete(true)} className="ml-auto flex items-center gap-2 px-3 py-2 rounded-md text-sm text-red-700 hover:bg-red-50 dark:text-red-300 dark:hover:bg-red-900/20">
              <Trash2 size={16} aria-hidden="true" />
              Delete repository
            </button>
          </div>
        )}
      </div>

      <section className="bg-card rounded-lg border border-border p-5 space-y-2" aria-labelledby="setup-heading">
        <div className="flex items-center justify-between">
          <h2 id="setup-heading" className="font-semibold">
            Use on a machine
          </h2>
          <button
            onClick={() => {
              navigator.clipboard.writeText(setup)
              setCopied(true)
              setTimeout(() => setCopied(false), 1500)
            }}
            className="text-xs text-foreground/70 hover:text-foreground flex items-center gap-1"
            aria-label="Copy setup commands"
          >
            {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
        <pre className="bg-secondary/50 rounded-md p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap">{setup}</pre>
      </section>

      {canWrite && (
        <section className="bg-card rounded-lg border border-border p-5 space-y-4" aria-labelledby="upload-heading">
          <h2 id="upload-heading" className="font-semibold">
            Publish packages
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
            <div>
              <label htmlFor="apt-dist" className="block text-sm font-medium mb-1">
                Distribution
              </label>
              <input id="apt-dist" list="apt-dists" value={distribution} onChange={(e) => setDistribution(e.target.value)} className="w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" placeholder="jammy" />
              <datalist id="apt-dists">
                {['noble', 'jammy', 'focal', 'bookworm', 'bullseye', 'stable', ...dists].map((d) => (
                  <option key={d} value={d} />
                ))}
              </datalist>
            </div>
            <div>
              <label htmlFor="apt-comp" className="block text-sm font-medium mb-1">
                Component
              </label>
              <input id="apt-comp" value={component} onChange={(e) => setComponent(e.target.value)} className="w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" placeholder="main" />
            </div>
            <div>
              <button type="button" onClick={() => fileInput.current?.click()} disabled={!!uploading} className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
                <Upload size={16} aria-hidden="true" />
                {uploading ? `Uploading ${uploading}…` : 'Upload .deb files'}
              </button>
              <input ref={fileInput} type="file" accept=".deb,application/vnd.debian.binary-package" multiple className="sr-only" onChange={onFiles} aria-label="Choose .deb files" />
            </div>
          </div>
          <p className="text-xs text-foreground/70">Or from a shell:</p>
          <pre className="bg-secondary/50 rounded-md p-3 text-xs font-mono overflow-x-auto">{uploadCmd}</pre>
        </section>
      )}

      <section className="bg-card rounded-lg border border-border" aria-labelledby="packages-heading">
        <h2 id="packages-heading" className="sr-only">
          Packages
        </h2>
        {sorted.length === 0 ? (
          <p className="p-8 text-center text-foreground/70">No packages yet. Upload a .deb to publish the first index.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm min-w-[640px]">
              <thead className="bg-secondary/50 border-b border-border">
                <tr>
                  <th scope="col" className="px-4 py-3 font-semibold">Package</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Version</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Arch</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Dist / component</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Size</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Uploaded</th>
                  <th scope="col" className="px-4 py-3">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {sorted.map((p) => (
                  <tr key={`${p.distribution}/${p.component}/${p.architecture}/${p.name}/${p.version}`} className="hover:bg-secondary/30">
                    <td className="px-4 py-3 font-mono">
                      <a href={`${endpoint}/apt/${name}/${p.filename}`} className="hover:text-primary hover:underline" title={p.filename}>
                        {p.name}
                      </a>
                    </td>
                    <td className="px-4 py-3 font-mono">{p.version}</td>
                    <td className="px-4 py-3">{p.architecture}</td>
                    <td className="px-4 py-3">
                      {p.distribution} / {p.component}
                    </td>
                    <td className="px-4 py-3">{formatBytes(p.size)}</td>
                    <td className="px-4 py-3 text-foreground/80">
                      <time dateTime={p.uploadedAt} title={formatDateTime(p.uploadedAt)}>
                        {formatRelative(p.uploadedAt)}
                      </time>
                      {p.uploadedBy && <span className="text-foreground/70"> by {p.uploadedBy}</span>}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {canDelete && (
                        <button onClick={() => setPendingDelete(p)} className="p-1.5 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary" aria-label={`Remove ${p.name} ${p.version}`} title="Remove package">
                          <Trash2 size={16} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Remove package?"
        message={pendingDelete ? `${pendingDelete.name} ${pendingDelete.version} (${pendingDelete.architecture}) will be removed from ${pendingDelete.distribution}/${pendingDelete.component} and the index republished.` : ''}
        confirmLabel="Remove"
        destructive
        busy={busy}
        onConfirm={removePackage}
        onCancel={() => setPendingDelete(null)}
      />
      <ConfirmDialog
        open={confirmRepoDelete}
        title="Delete repository?"
        message={`${name} and all of its packages will be removed. Machines using it will fail on the next apt update.`}
        confirmLabel="Delete repository"
        destructive
        busy={busy}
        onConfirm={removeRepo}
        onCancel={() => setConfirmRepoDelete(false)}
      />
    </div>
  )
}
