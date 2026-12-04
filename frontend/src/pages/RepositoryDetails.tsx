import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Box, Layers, FolderOpen, Copy, Check, Lock, Globe, Trash2, AlertCircle, GitCommit, Shield, CloudDownload } from 'lucide-react'
import FileList from '../components/FileList'
import { repoAPI, RepoType, RepositoryInfo, BACKEND_BASE_URL } from '../services/api'
import { useToast } from '../contexts/ToastContext'
import { useErrorHandler } from '../components/ErrorBoundary'
import { useAuth } from '../contexts/AuthContext'
import { ConfirmDialog } from '../components/ui/ConfirmDialog'
import { formatBytes, formatRelative, formatDateTime } from '../lib/utils'
import AccessPanel from '../components/AccessPanel'
import DependenciesPanel from '../components/DependenciesPanel'

const typeIcon: Record<RepoType, typeof Box> = { model: Box, dataset: Layers, space: FolderOpen }
type Tab = 'files' | 'usage' | 'config' | 'dependencies' | 'access'

interface Props {
  /** Fixed type for routes like /models/:namespace/:repoName. */
  fixedType?: RepoType
}

export default function RepositoryDetails({ fixedType }: Props) {
  const params = useParams<{ type?: string; namespace: string; repoName: string }>()
  const type = (fixedType || params.type || 'model') as RepoType
  const namespace = params.namespace || ''
  const name = params.repoName || ''
  const navigate = useNavigate()
  const { showToast } = useToast()
  const { handleError } = useErrorHandler()
  const { user } = useAuth()

  const [repo, setRepo] = useState<RepositoryInfo | null>(null)
  const [loading, setLoading] = useState(true)
  const [notFound, setNotFound] = useState(false)
  const [tab, setTab] = useState<Tab>('files')
  const [copied, setCopied] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [busy, setBusy] = useState(false)
  const [config, setConfig] = useState<string | null>(null)

  const isAdmin = !!user?.isAdmin
  const cached = !!repo?.source
  const canWrite = !cached && !!user && (user.isAdmin || user.scopes.includes('write'))
  const canDelete = cached ? isAdmin : !!user && (user.isAdmin || user.scopes.includes('delete'))
  const listPath = type === 'model' ? '/models' : '/repositories'

  const load = async () => {
    setLoading(true)
    const res = await repoAPI.get(type, namespace, name)
    if (res.status === 404) setNotFound(true)
    else if (res.error) handleError(res.error)
    else setRepo(res.data || null)
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [type, namespace, name])

  useEffect(() => {
    if (tab !== 'config' || !repo || config !== null) return
    const hasConfig = repo.siblings.some((s) => s.rfilename === 'config.json')
    if (!hasConfig) {
      setConfig('')
      return
    }
    fetch(repoAPI.fileUrl(type, namespace, name, 'config.json', false))
      .then((r) => (r.ok ? r.text() : ''))
      .then((text) => {
        try {
          setConfig(JSON.stringify(JSON.parse(text), null, 2))
        } catch {
          setConfig(text)
        }
      })
      .catch(() => setConfig(''))
  }, [tab, repo, config, type, namespace, name])

  const copy = (text: string) => {
    navigator.clipboard.writeText(text)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  const toggleVisibility = async () => {
    if (!repo) return
    const res = await repoAPI.setVisibility(type, namespace, name, !repo.private)
    if (res.error) {
      handleError(res.error)
      return
    }
    setRepo({ ...repo, private: !repo.private })
    showToast(`${repo.id} is now ${!repo.private ? 'private' : 'public'}`, 'success')
  }

  const doDelete = async () => {
    setBusy(true)
    const res = cached ? await repoAPI.evict(type, namespace, name) : await repoAPI.remove(type, namespace, name)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(`Deleted ${namespace}/${name}`, 'success')
    navigate(listPath)
  }

  if (loading) {
    return <div className="p-12 text-center text-foreground/70">Loading repository…</div>
  }
  if (notFound || !repo) {
    return (
      <div className="p-12 text-center">
        <AlertCircle size={48} className="mx-auto mb-4 text-red-500" aria-hidden="true" />
        <h1 className="text-xl font-bold mb-2">Repository not found</h1>
        <p className="text-foreground/70 mb-6">
          {namespace}/{name} does not exist or you do not have access to it.
        </p>
        <Link to={listPath} className="text-primary hover:underline">
          Back to {type === 'model' ? 'models' : 'repositories'}
        </Link>
      </div>
    )
  }

  const Icon = typeIcon[type]
  const endpoint = BACKEND_BASE_URL || window.location.origin
  const repoFlag = type === 'model' ? '' : ` --repo-type ${type}`
  const pyType = type === 'model' ? '' : `, repo_type="${type}"`

  return (
    <div className="space-y-6">
      <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm text-foreground/70">
        <Link to={listPath} className="hover:text-primary hover:underline">
          {type === 'model' ? 'Models' : 'Repositories'}
        </Link>
        <span aria-hidden="true">/</span>
        <span className="text-foreground font-medium truncate">{repo.id}</span>
      </nav>

      <div className="bg-card rounded-lg border border-border p-6 shadow-sm">
        <div className="flex items-start gap-4">
          <div className="p-3 bg-primary/10 rounded-lg shrink-0" aria-hidden="true">
            <Icon size={28} className="text-primary" />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <h1 className="text-2xl font-bold font-mono break-all">{repo.id}</h1>
              <span className="px-2 py-0.5 bg-secondary rounded text-xs capitalize">{type}</span>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-secondary rounded text-xs">
                {repo.private ? <Lock size={12} aria-hidden="true" /> : <Globe size={12} aria-hidden="true" />}
                {repo.private ? 'Private' : 'Public'}
              </span>
              {repo.source && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-secondary rounded text-xs" title={`Pull-through cache of ${repo.source}; metadata synced ${formatRelative(repo.syncedAt)}`}>
                  <CloudDownload size={12} aria-hidden="true" />
                  via {repo.source}
                </span>
              )}
              {repo.groups && repo.groups.length > 0 && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-secondary rounded text-xs" title={`Restricted to: ${repo.groups.join(', ')}`}>
                  <Shield size={12} aria-hidden="true" />
                  {repo.groups.length === 1 ? repo.groups[0] : `${repo.groups.length} groups`}
                </span>
              )}
            </div>
            {repo.description && <p className="text-foreground/80 mb-2">{repo.description}</p>}
            <dl className="flex flex-wrap gap-x-5 gap-y-1 text-sm text-foreground/70">
              <div>
                <dt className="sr-only">Files</dt>
                <dd>
                  {repo.fileCount} {repo.fileCount === 1 ? 'file' : 'files'} · {formatBytes(repo.usedStorage)}
                </dd>
              </div>
              <div>
                <dt className="sr-only">Last updated</dt>
                <dd>
                  Updated{' '}
                  <time dateTime={repo.lastModified} title={formatDateTime(repo.lastModified)}>
                    {formatRelative(repo.lastModified)}
                  </time>
                </dd>
              </div>
              <div className="inline-flex items-center gap-1">
                <GitCommit size={14} aria-hidden="true" />
                <dt className="sr-only">Commit</dt>
                <dd className="font-mono" title={repo.sha}>
                  {repo.sha.slice(0, 8)}
                </dd>
              </div>
            </dl>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 mt-5 pt-4 border-t border-border">
          <button onClick={() => copy(repo.id)} className="flex items-center gap-2 px-3 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90">
            {copied ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
            {copied ? 'Copied' : 'Copy repo id'}
          </button>
          {canWrite && (
            <button onClick={toggleVisibility} className="flex items-center gap-2 px-3 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80">
              {repo.private ? <Globe size={16} aria-hidden="true" /> : <Lock size={16} aria-hidden="true" />}
              {repo.private ? 'Make public' : 'Make private'}
            </button>
          )}
          {canDelete && (
            <button onClick={() => setConfirmDelete(true)} className="ml-auto flex items-center gap-2 px-3 py-2 rounded-md text-sm text-red-700 hover:bg-red-50 dark:text-red-300 dark:hover:bg-red-900/20">
              <Trash2 size={16} aria-hidden="true" />
              {cached ? 'Evict from cache' : 'Delete'}
            </button>
          )}
        </div>
      </div>

      <div className="border-b border-border">
        <div className="flex gap-6" role="tablist" aria-label="Repository sections">
          {(['files', 'usage', 'config', ...(!cached ? (['dependencies'] as Tab[]) : []), ...(isAdmin && !cached ? (['access'] as Tab[]) : [])] as Tab[]).map((t) => (
            <button
              key={t}
              role="tab"
              aria-selected={tab === t}
              onClick={() => setTab(t)}
              className={`pb-3 px-1 text-sm font-medium relative ${tab === t ? 'text-primary' : 'text-foreground/70 hover:text-foreground'}`}
            >
              {t === 'files' ? 'Files' : t === 'usage' ? 'Use with clients' : t === 'config' ? 'config.json' : t === 'dependencies' ? 'Dependencies' : 'Access'}
              {tab === t && <span className="absolute bottom-0 left-0 right-0 h-0.5 bg-primary rounded-t" aria-hidden="true" />}
            </button>
          ))}
        </div>
      </div>

      {tab === 'files' && <FileList type={type} namespace={namespace} name={name} canDelete={canDelete && !cached} cachedRepo={cached} onChanged={load} />}

      {tab === 'usage' && (
        <div className="bg-card rounded-lg border border-border p-6 space-y-5">
          <p className="text-sm text-foreground/80">
            Point any HuggingFace client at this server, then use the repository id as usual.
            {cached && <> Files not yet cached are fetched from {repo.source} on first download.</>}
          </p>
          <Snippet title="Shell (hf CLI)" code={`export HF_ENDPOINT=${endpoint}\nhf download ${repo.id}${repoFlag}\nhf upload ${repo.id} ./local-dir${repoFlag}`} />
          <Snippet
            title="Python (huggingface_hub)"
            code={`import os\nos.environ["HF_ENDPOINT"] = "${endpoint}"\n\nfrom huggingface_hub import snapshot_download\npath = snapshot_download("${repo.id}"${pyType})`}
          />
          {type === 'model' && <Snippet title="Transformers" code={`import os\nos.environ["HF_ENDPOINT"] = "${endpoint}"\n\nfrom transformers import AutoModel\nmodel = AutoModel.from_pretrained("${repo.id}")`} />}
          {repo.private && <p className="text-xs text-foreground/70">This repository is private: set HF_TOKEN to an API token from Settings → API tokens.</p>}
        </div>
      )}

      {tab === 'config' && (
        <div className="bg-card rounded-lg border border-border p-6">
          {config === null ? (
            <p className="text-sm text-foreground/70">Loading…</p>
          ) : config === '' ? (
            <p className="text-sm text-foreground/70">This repository has no config.json.</p>
          ) : (
            <pre className="bg-secondary/50 p-4 rounded-lg overflow-x-auto text-sm font-mono">{config}</pre>
          )}
        </div>
      )}

      {tab === 'dependencies' && !cached && <DependenciesPanel type={type} namespace={namespace} name={name} canEdit={canWrite} />}

      {tab === 'access' && isAdmin && (
        <AccessPanel type={type} namespace={namespace} name={name} groups={repo.groups || []} onSaved={(groups) => setRepo({ ...repo, groups })} />
      )}

      <ConfirmDialog
        open={confirmDelete}
        title={cached ? 'Evict from cache?' : 'Delete repository?'}
        message={cached ? `${repo.id} will be removed from the ${repo.source} cache and fetched again on next use.` : `${repo.id} and all of its files will be removed. This cannot be undone.`}
        confirmLabel={cached ? 'Evict' : 'Delete repository'}
        destructive
        busy={busy}
        onConfirm={doDelete}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  )
}

function Snippet({ title, code }: { title: string; code: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <h3 className="text-sm font-medium">{title}</h3>
        <button
          onClick={() => {
            navigator.clipboard.writeText(code)
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          }}
          className="text-xs text-foreground/70 hover:text-foreground flex items-center gap-1"
          aria-label={`Copy ${title} snippet`}
        >
          {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="bg-secondary/50 p-3 rounded-lg overflow-x-auto text-xs font-mono">{code}</pre>
    </div>
  )
}
