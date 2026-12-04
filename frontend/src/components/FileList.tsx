import { useEffect, useMemo, useState } from 'react'
import { Download, File, FileJson, FileCode, FileText, Search, Trash2 } from 'lucide-react'
import { repoAPI, RepoType, TreeEntry } from '../services/api'
import { useErrorHandler } from './ErrorBoundary'
import { useToast } from '../contexts/ToastContext'
import { ConfirmDialog } from './ui/ConfirmDialog'
import { formatBytes } from '../lib/utils'

interface FileListProps {
  type: RepoType
  namespace: string
  name: string
  canDelete: boolean
  /** Remote repository: show cache state per file. */
  cachedRepo?: boolean
  onChanged?: () => void
}

function iconFor(path: string) {
  const ext = path.split('.').pop()?.toLowerCase()
  if (ext === 'json') return <FileJson size={18} className="text-amber-600" aria-hidden="true" />
  if (ext === 'md' || ext === 'txt') return <FileText size={18} className="text-foreground/70" aria-hidden="true" />
  if (ext === 'py' || ext === 'yaml' || ext === 'yml') return <FileCode size={18} className="text-blue-600" aria-hidden="true" />
  return <File size={18} className="text-foreground/70" aria-hidden="true" />
}

export default function FileList({ type, namespace, name, canDelete, cachedRepo = false, onChanged }: FileListProps) {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [files, setFiles] = useState<TreeEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [query, setQuery] = useState('')
  const [pendingDelete, setPendingDelete] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = async () => {
    setLoading(true)
    const res = await repoAPI.tree(type, namespace, name)
    if (res.error) handleError(res.error)
    else setFiles((res.data || []).filter((e) => e.type === 'file'))
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [type, namespace, name])

  const visible = useMemo(() => {
    const q = query.toLowerCase()
    return files.filter((f) => f.path.toLowerCase().includes(q)).sort((a, b) => a.path.localeCompare(b.path))
  }, [files, query])

  const total = useMemo(() => files.reduce((n, f) => n + f.size, 0), [files])

  const confirmDelete = async () => {
    if (!pendingDelete) return
    setBusy(true)
    const res = await repoAPI.deleteFile(type, namespace, name, pendingDelete)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(`Deleted ${pendingDelete}`, 'success')
    setPendingDelete(null)
    await load()
    onChanged?.()
  }

  return (
    <div className="bg-card rounded-lg border border-border">
      <div className="p-4 border-b border-border flex flex-col sm:flex-row sm:items-center gap-3 justify-between">
        <div className="relative sm:max-w-xs flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-foreground/60" size={16} aria-hidden="true" />
          <input
            type="search"
            aria-label="Filter files"
            placeholder="Filter files…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-2 bg-secondary border border-border rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring"
          />
        </div>
        <p className="text-sm text-foreground/70">
          {files.length} {files.length === 1 ? 'file' : 'files'} · {formatBytes(total)}
          {cachedRepo && <> · {files.filter((f) => f.cached).length} cached</>}
        </p>
      </div>

      {loading ? (
        <div className="p-8 text-center text-foreground/70">Loading files…</div>
      ) : visible.length === 0 ? (
        <div className="p-10 text-center text-foreground/70">
          <File size={40} className="mx-auto mb-3 text-foreground/30" aria-hidden="true" />
          {files.length === 0 ? (
            <>
              <p className="font-medium text-foreground">No files yet</p>
              <p className="text-sm mt-1">
                Upload with <code className="font-mono">hf upload {namespace}/{name} ./path</code>
              </p>
            </>
          ) : (
            <p>No files match “{query}”</p>
          )}
        </div>
      ) : (
        <ul className="divide-y divide-border">
          {visible.map((f) => (
            <li key={f.path} className="flex items-center gap-3 px-4 py-3">
              {iconFor(f.path)}
              <div className="flex-1 min-w-0">
                <p className="font-mono text-sm truncate" title={f.path}>
                  {f.path}
                </p>
                <p className="text-xs text-foreground/70 mt-0.5">
                  {formatBytes(f.size)}
                  {f.lfs && <span className="ml-2 px-1.5 py-0.5 rounded bg-secondary text-foreground/80">LFS</span>}
                  {cachedRepo && (
                    <span className={`ml-2 px-1.5 py-0.5 rounded ${f.cached ? 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300' : 'bg-secondary text-foreground/80'}`}>
                      {f.cached ? 'cached' : 'not cached yet'}
                    </span>
                  )}
                </p>
              </div>
              <a
                href={repoAPI.fileUrl(type, namespace, name, f.path)}
                className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary"
                aria-label={`Download ${f.path}`}
                title="Download"
              >
                <Download size={16} />
              </a>
              {canDelete && (
                <button
                  onClick={() => setPendingDelete(f.path)}
                  className="p-2 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary"
                  aria-label={`Delete ${f.path}`}
                  title="Delete"
                >
                  <Trash2 size={16} />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete file?"
        message={`“${pendingDelete}” will be removed from ${namespace}/${name}. Clients that already downloaded it keep their copy.`}
        confirmLabel="Delete file"
        destructive
        busy={busy}
        onConfirm={confirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  )
}
