import { useState, useEffect, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Box, Search, Lock } from 'lucide-react'
import { repoAPI, Repository } from '../services/api'
import { useErrorHandler } from '../components/ErrorBoundary'
import { formatRelative, formatDateTime } from '../lib/utils'

export default function Models() {
  const { handleError } = useErrorHandler()
  const [models, setModels] = useState<Repository[]>([])
  const [loading, setLoading] = useState(true)
  const [searchTerm, setSearchTerm] = useState('')
  const [sortBy, setSortBy] = useState<'updated' | 'name'>('updated')

  useEffect(() => {
    ;(async () => {
      const res = await repoAPI.list('model')
      if (res.error) handleError(res.error)
      else setModels(res.data || [])
      setLoading(false)
    })()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const visible = useMemo(() => {
    const q = searchTerm.toLowerCase()
    const list = models.filter((m) => !q || m.id.toLowerCase().includes(q) || (m.description || '').toLowerCase().includes(q))
    return list.sort((a, b) => (sortBy === 'name' ? a.id.localeCompare(b.id) : new Date(b.lastModified).getTime() - new Date(a.lastModified).getTime()))
  }, [models, searchTerm, sortBy])

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground">Models</h1>
        <p className="text-foreground/70">Model repositories on this instance</p>
      </div>

      <div className="flex flex-col sm:flex-row gap-3 sm:items-center">
        <div className="relative max-w-md flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-foreground/60" size={16} aria-hidden="true" />
          <input
            type="search"
            aria-label="Search models"
            placeholder="Search models…"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-10 pr-4 py-2 bg-secondary border border-border rounded-md focus:outline-none focus:ring-2 focus:ring-ring"
          />
        </div>
        <label className="flex items-center gap-2 text-sm text-foreground/80">
          Sort by
          <select value={sortBy} onChange={(e) => setSortBy(e.target.value as 'updated' | 'name')} className="px-3 py-1.5 bg-secondary border border-border rounded-md text-sm">
            <option value="updated">Recently updated</option>
            <option value="name">Name</option>
          </select>
        </label>
      </div>

      {loading ? (
        <div className="p-12 text-center text-foreground/70">Loading models…</div>
      ) : visible.length === 0 ? (
        <div className="p-12 text-center text-foreground/70 bg-card rounded-lg border border-border">
          <Box size={48} className="mx-auto mb-4 text-foreground/30" aria-hidden="true" />
          <h2 className="text-lg font-medium text-foreground mb-2">{models.length === 0 ? 'No models yet' : 'Nothing matches'}</h2>
          <p>
            {models.length === 0 ? (
              <>
                Push one with <code className="font-mono">hf upload namespace/name ./model</code> or create a repository first.
              </>
            ) : (
              'Try a different search.'
            )}
          </p>
        </div>
      ) : (
        <>
          <p className="text-sm text-foreground/70">
            {visible.length} {visible.length === 1 ? 'model' : 'models'}
          </p>
          <ul className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {visible.map((model) => (
              <li key={model.id} className="bg-card rounded-lg border border-border p-5 hover:border-primary/50 hover:shadow-md transition-all">
                <Link to={`/models/${model.namespace}/${model.name}`} className="block group">
                  <div className="flex items-start gap-2 mb-2">
                    <Box size={20} className="text-primary shrink-0 mt-0.5" aria-hidden="true" />
                    <h3 className="font-semibold font-mono text-sm break-all group-hover:text-primary group-hover:underline">{model.id}</h3>
                    {model.private && <Lock size={14} className="ml-auto shrink-0 text-foreground/70" aria-label="Private" />}
                  </div>
                  {model.description && <p className="text-sm text-foreground/70 mb-3 line-clamp-2">{model.description}</p>}
                  <p className="text-xs text-foreground/70">
                    Updated{' '}
                    <time dateTime={model.lastModified} title={formatDateTime(model.lastModified)}>
                      {formatRelative(model.lastModified)}
                    </time>
                  </p>
                </Link>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}
