import { useState, useEffect, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Database, Plus, Search, Download, Trash2, Lock, FolderOpen, Box, Layers, Shield, Globe } from 'lucide-react'
import { importAPI, jobAPI, repoAPI, Repository, RepoType, currentUsername } from '../services/api'
import { useToast } from '../contexts/ToastContext'
import { useErrorHandler } from '../components/ErrorBoundary'
import { useAuth } from '../contexts/AuthContext'
import RepositoryForm from '../components/RepositoryForm'
import { Modal } from '../components/ui/Modal'
import { ConfirmDialog } from '../components/ui/ConfirmDialog'
import { formatRelative, formatDateTime, formatBytes } from '../lib/utils'

const typeIcon: Record<RepoType, typeof Database> = { model: Box, dataset: Layers, space: FolderOpen }
const filters: { value: RepoType | 'all'; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'model', label: 'Models' },
  { value: 'dataset', label: 'Datasets' },
  { value: 'space', label: 'Spaces' },
]

export default function Repositories() {
  const { showToast } = useToast()
  const { handleError } = useErrorHandler()
  const { user } = useAuth()

  const [repositories, setRepositories] = useState<Repository[]>([])
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState<RepoType | 'all'>('all')
  const [searchTerm, setSearchTerm] = useState('')
  const [page, setPage] = useState(1)
  const itemsPerPage = 20
  const [isCreateOpen, setIsCreateOpen] = useState(false)
  const [isImportOpen, setIsImportOpen] = useState(false)
  const [pendingDelete, setPendingDelete] = useState<Repository | null>(null)
  const [busy, setBusy] = useState(false)
  const [importNamespace, setImportNamespace] = useState('')
  const [importName, setImportName] = useState('')
  const [importProgress, setImportProgress] = useState<string | null>(null)
  const [importType, setImportType] = useState<RepoType>('model')
  const [importExclude, setImportExclude] = useState('')
  const [importOverwrite, setImportOverwrite] = useState(false)
  const [importJobId, setImportJobId] = useState<string | null>(null)

  const canWrite = !!user && (user.isAdmin || user.scopes.includes('write'))
  const canDelete = !!user && (user.isAdmin || user.scopes.includes('delete'))

  const fetchRepositories = async () => {
    setLoading(true)
    const res = await repoAPI.list()
    if (res.error) handleError(res.error)
    else setRepositories(res.data || [])
    setLoading(false)
  }

  useEffect(() => {
    fetchRepositories()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const filtered = useMemo(() => {
    const q = searchTerm.toLowerCase()
    return repositories.filter((r) => (filter === 'all' || r.type === filter) && (!q || r.id.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q)))
  }, [repositories, filter, searchTerm])

  const totalPages = Math.max(1, Math.ceil(filtered.length / itemsPerPage))
  const pageItems = filtered.slice((page - 1) * itemsPerPage, page * itemsPerPage)

  const confirmDelete = async () => {
    if (!pendingDelete) return
    setBusy(true)
    const res = pendingDelete.source
      ? await repoAPI.evict(pendingDelete.type, pendingDelete.namespace, pendingDelete.name)
      : await repoAPI.remove(pendingDelete.type, pendingDelete.namespace, pendingDelete.name)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(`Deleted ${pendingDelete.id}`, 'success')
    setPendingDelete(null)
    fetchRepositories()
  }

  /** Mirrors a repository from the Hub through the server (background job). */
  const handleImport = async () => {
    const ns = importNamespace.trim()
    const name = importName.trim()
    if (!ns || !name) {
      showToast('Enter the HuggingFace namespace and repository name', 'warning')
      return
    }
    setImportProgress('Starting…')
    const exclude = importExclude
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const res = await importAPI.start({ source: `${ns}/${name}`, repoType: importType, targetName: name, overwrite: importOverwrite, exclude: exclude.length ? exclude : undefined })
    if (res.error) {
      handleError(res.error)
      setImportProgress(null)
      return
    }
    let job = res.data!
    setImportJobId(job.id)
    while (job.status === 'running') {
      setImportProgress(`${job.phase || 'working'}${job.total ? ` (${job.done}/${job.total}` : ''}${job.total ? `, ${formatBytes(job.bytes)})` : ''}`)
      const next = await jobAPI.get(job.id, true)
      if (next.error) {
        handleError(next.error)
        setImportProgress(null)
        return
      }
      job = next.data!
    }
    setImportProgress(null)
    setImportJobId(null)
    if (job.status === 'failed') {
      handleError(job.error || 'Import failed')
      return
    }
    const result = (job.result || {}) as { repository?: string; files?: number; bytes?: number; skipped?: number }
    showToast(`Imported ${result.files ?? ''} files (${formatBytes(result.bytes || 0)}) into ${result.repository || name}${result.skipped ? `, ${result.skipped} skipped` : ''}`, 'success')
    setIsImportOpen(false)
    setImportName('')
    fetchRepositories()
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground">Repositories</h1>
          <p className="text-foreground/70">Models, datasets and spaces served by this instance</p>
        </div>
        {canWrite && (
          <div className="flex flex-wrap gap-2">
            <button onClick={() => setIsImportOpen(true)} className="flex items-center gap-2 px-4 py-2 bg-secondary text-foreground rounded-md hover:bg-secondary/80 transition-colors">
              <Download size={16} aria-hidden="true" />
              Import from huggingface.co
            </button>
            <button onClick={() => setIsCreateOpen(true)} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 transition-colors">
              <Plus size={16} aria-hidden="true" />
              New repository
            </button>
          </div>
        )}
      </div>

      <div className="flex flex-col lg:flex-row gap-4">
        <div className="relative max-w-md flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-foreground/60" size={16} aria-hidden="true" />
          <input
            type="search"
            aria-label="Search repositories"
            placeholder="Search by name or description…"
            value={searchTerm}
            onChange={(e) => {
              setSearchTerm(e.target.value)
              setPage(1)
            }}
            className="w-full pl-10 pr-4 py-2 bg-secondary border border-border rounded-md focus:outline-none focus:ring-2 focus:ring-ring"
          />
        </div>
        <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by type">
          {filters.map((f) => (
            <button
              key={f.value}
              onClick={() => {
                setFilter(f.value)
                setPage(1)
              }}
              aria-pressed={filter === f.value}
              className={`px-3 py-1.5 rounded-full text-sm font-medium transition-colors ${
                filter === f.value ? 'bg-primary text-primary-foreground' : 'bg-secondary text-foreground hover:bg-secondary/80'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div className="p-12 text-center text-foreground/70">Loading repositories…</div>
      ) : filtered.length === 0 ? (
        <div className="p-12 text-center text-foreground/70 bg-card rounded-lg border border-border">
          <Database size={48} className="mx-auto mb-4 text-foreground/30" aria-hidden="true" />
          {repositories.length === 0 ? (
            <>
              <h2 className="text-lg font-medium text-foreground mb-2">No model, dataset or space repositories yet</h2>
              <p className="mb-1">
                Debian and Ubuntu packages, including mirrors, are on the{' '}
                <Link to="/apt" className="text-primary hover:underline">
                  APT page
                </Link>
                .
              </p>
              <p className="mb-4">Create a repository here or push from the CLI:</p>
              <pre className="inline-block text-left text-xs bg-secondary rounded-md p-3 font-mono">
                {`export HF_ENDPOINT=${window.location.origin.replace(':3000', ':8080')}\nhf upload ${currentUsername() || 'me'}/my-model ./model`}
              </pre>
            </>
          ) : (
            <>
              <h2 className="text-lg font-medium text-foreground mb-2">Nothing matches</h2>
              <button
                onClick={() => {
                  setSearchTerm('')
                  setFilter('all')
                }}
                className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90"
              >
                Clear filters
              </button>
            </>
          )}
        </div>
      ) : (
        <>
          <div className="bg-card rounded-lg border border-border overflow-x-auto shadow-sm">
            <table className="w-full text-left min-w-[560px]">
              <thead className="bg-secondary/50 border-b border-border">
                <tr>
                  <th scope="col" className="px-4 py-3 font-semibold text-sm">Repository</th>
                  <th scope="col" className="px-4 py-3 font-semibold text-sm hidden md:table-cell">Type</th>
                  <th scope="col" className="px-4 py-3 font-semibold text-sm hidden sm:table-cell">Visibility</th>
                  <th scope="col" className="px-4 py-3 font-semibold text-sm">Updated</th>
                  <th scope="col" className="px-4 py-3 font-semibold text-sm text-right">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {pageItems.map((repo) => {
                  const Icon = typeIcon[repo.type] || Database
                  const href = `/repositories/${repo.type}/${repo.namespace}/${repo.name}`
                  return (
                    <tr key={`${repo.type}/${repo.id}`} className="hover:bg-secondary/30 transition-colors">
                      <td className="px-4 py-3">
                        <Link to={href} className="flex items-center gap-2 hover:text-primary hover:underline">
                          <Icon size={16} className="text-foreground/70 shrink-0" aria-hidden="true" />
                          <span className="font-medium font-mono text-sm">{repo.id}</span>
                          {repo.groups && repo.groups.length > 0 && (
                            <Shield size={14} className="text-foreground/70 shrink-0" aria-label={`Restricted to ${repo.groups.join(', ')}`} />
                          )}
                          {repo.source && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-secondary text-[11px] text-foreground/80 shrink-0" title={`Cached from remote ${repo.source}`}>
                              <Globe size={11} aria-hidden="true" />
                              {repo.source}
                            </span>
                          )}
                        </Link>
                        {repo.description && <p className="text-xs text-foreground/70 mt-1 ml-6 truncate max-w-md">{repo.description}</p>}
                      </td>
                      <td className="px-4 py-3 hidden md:table-cell">
                        <span className="px-2 py-1 bg-secondary rounded text-xs capitalize">{repo.type}</span>
                      </td>
                      <td className="px-4 py-3 hidden sm:table-cell text-sm text-foreground/80">
                        {repo.private ? (
                          <span className="inline-flex items-center gap-1">
                            <Lock size={12} aria-hidden="true" /> Private
                          </span>
                        ) : (
                          'Public'
                        )}
                      </td>
                      <td className="px-4 py-3 text-sm text-foreground/80">
                        <time dateTime={repo.lastModified} title={formatDateTime(repo.lastModified)}>
                          {formatRelative(repo.lastModified)}
                        </time>
                      </td>
                      <td className="px-4 py-3 text-right">
                        {(repo.source ? !!user?.isAdmin : canDelete) && (
                          <button
                            onClick={() => setPendingDelete(repo)}
                            className="p-1.5 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary"
                            aria-label={`Delete ${repo.id}`}
                            title="Delete repository"
                          >
                            <Trash2 size={16} />
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-between px-1">
              <span className="text-sm text-foreground/70">
                {(page - 1) * itemsPerPage + 1}–{Math.min(page * itemsPerPage, filtered.length)} of {filtered.length}
              </span>
              <div className="flex items-center gap-2">
                <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1} className="px-3 py-1.5 rounded border border-border bg-secondary text-sm hover:bg-secondary/80 disabled:opacity-50">
                  Previous
                </button>
                <span className="text-sm text-foreground/80">
                  Page {page} of {totalPages}
                </span>
                <button onClick={() => setPage((p) => Math.min(totalPages, p + 1))} disabled={page === totalPages} className="px-3 py-1.5 rounded border border-border bg-secondary text-sm hover:bg-secondary/80 disabled:opacity-50">
                  Next
                </button>
              </div>
            </div>
          )}
        </>
      )}

      <RepositoryForm isOpen={isCreateOpen} onClose={() => setIsCreateOpen(false)} onCreated={fetchRepositories} />

      <Modal open={isImportOpen} onClose={() => !importProgress && setIsImportOpen(false)} title="Import from the Hub" description="The server mirrors every file of the upstream repository through the configured HuggingFace remote, in the background. Multi-gigabyte models are fine.">
        <div className="space-y-4">
          <div>
            <label htmlFor="import-ns" className="block text-sm font-medium mb-1">
              HuggingFace namespace
            </label>
            <input id="import-ns" value={importNamespace} onChange={(e) => setImportNamespace(e.target.value)} placeholder="e.g. sentence-transformers" className="w-full px-3 py-2 bg-background border border-border rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" />
          </div>
          <div>
            <label htmlFor="import-name" className="block text-sm font-medium mb-1">
              Repository name
            </label>
            <input id="import-name" value={importName} onChange={(e) => setImportName(e.target.value)} placeholder="e.g. all-MiniLM-L6-v2" className="w-full px-3 py-2 bg-background border border-border rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" />
          </div>
          <div className="flex gap-2" role="radiogroup" aria-label="Repository type">
            {(['model', 'dataset', 'space'] as RepoType[]).map((t) => (
              <button key={t} type="button" role="radio" aria-checked={importType === t} onClick={() => setImportType(t)} className={`px-3 py-1.5 rounded-md border text-sm capitalize ${importType === t ? 'bg-primary text-primary-foreground border-primary' : 'bg-background border-border hover:bg-secondary'}`}>
                {t}
              </button>
            ))}
          </div>
          <div>
            <label htmlFor="import-exclude" className="block text-sm font-medium mb-1">
              Exclude <span className="font-normal text-foreground/70">(optional glob patterns, comma separated)</span>
            </label>
            <input id="import-exclude" value={importExclude} onChange={(e) => setImportExclude(e.target.value)} placeholder="original/*, metal/*" className="w-full px-3 py-2 bg-background border border-border rounded-md text-sm font-mono focus:outline-none focus:ring-2 focus:ring-ring" />
            <p className="text-xs text-foreground/70 mt-1">Skip folders you do not need, such as alternative checkpoint formats. The import refuses to start if the remaining files do not fit on the storage volume.</p>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={importOverwrite} onChange={(e) => setImportOverwrite(e.target.checked)} />
            Replace an existing repository of the same name (completes partial copies; cached files are reused)
          </label>
          <p className="text-xs text-foreground/70">
            Saved as <span className="font-mono">{currentUsername() || importNamespace || '…'}/{importName || '…'}</span>. Files already in the pull-through cache are reused. Add the model's external dependencies afterwards from its Dependencies tab.
          </p>
          {importProgress && (
            <p className="text-sm text-foreground/80" role="status">
              {importProgress}
            </p>
          )}
          <div className="flex justify-end gap-2">
            {importJobId && (
              <button onClick={() => jobAPI.cancel(importJobId)} className="px-4 py-2 rounded-md border border-red-300 text-red-700 hover:bg-red-50 dark:text-red-300 dark:hover:bg-red-900/20">
                Stop import
              </button>
            )}
            <button onClick={() => setIsImportOpen(false)} disabled={!!importProgress} className="px-4 py-2 rounded-md border border-border hover:bg-secondary disabled:opacity-50">
              Cancel
            </button>
            <button onClick={handleImport} disabled={!!importProgress} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60 flex items-center gap-2">
              <Download size={16} aria-hidden="true" />
              Import
            </button>
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete repository?"
        message={
          pendingDelete?.source
            ? `${pendingDelete.id} will be evicted from the ${pendingDelete.source} cache. It is fetched again on next use.`
            : pendingDelete
              ? `${pendingDelete.id} and all of its files will be removed. This cannot be undone.`
              : ''
        }
        confirmLabel={pendingDelete?.source ? 'Evict from cache' : 'Delete repository'}
        destructive
        busy={busy}
        onConfirm={confirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  )
}
