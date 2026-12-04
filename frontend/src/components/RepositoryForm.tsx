import { useState } from 'react'
import { Loader2 } from 'lucide-react'
import { repoAPI, RepoType, REPO_TYPES, currentUsername, Repository } from '../services/api'
import { useToast } from '../contexts/ToastContext'
import { Modal } from './ui/Modal'

interface RepositoryFormProps {
  isOpen: boolean
  onClose: () => void
  onCreated?: (repo: Repository) => void
}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/

export default function RepositoryForm({ isOpen, onClose, onCreated }: RepositoryFormProps) {
  const { showToast } = useToast()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [form, setForm] = useState({
    namespace: currentUsername(),
    name: '',
    type: 'model' as RepoType,
    private: false,
    description: '',
  })

  const set = <K extends keyof typeof form>(key: K, value: (typeof form)[K]) => setForm((f) => ({ ...f, [key]: value }))

  const validate = () => {
    if (!NAME_RE.test(form.namespace)) return 'Namespace may contain letters, numbers, dots, dashes and underscores.'
    if (!NAME_RE.test(form.name)) return 'Name may contain letters, numbers, dots, dashes and underscores.'
    return null
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const problem = validate()
    if (problem) {
      setError(problem)
      return
    }
    setError(null)
    setLoading(true)
    const res = await repoAPI.create({ ...form })
    setLoading(false)
    if (res.error) {
      setError(res.status === 409 ? `${form.namespace}/${form.name} already exists.` : res.error)
      return
    }
    showToast(`Created ${form.namespace}/${form.name}`, 'success')
    onCreated?.(res.data as Repository)
    setForm({ namespace: currentUsername(), name: '', type: 'model', private: false, description: '' })
    onClose()
  }

  const inputClass =
    'w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring'

  return (
    <Modal open={isOpen} onClose={onClose} title="New repository" description="Clients reach it at namespace/name once created.">
      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        {error && (
          <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-3 dark:bg-red-900/20 dark:text-red-300 dark:border-red-800">
            {error}
          </p>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="repo-namespace" className="block text-sm font-medium mb-1">
              Namespace
            </label>
            <input id="repo-namespace" value={form.namespace} onChange={(e) => set('namespace', e.target.value.trim())} className={inputClass} required />
          </div>
          <div>
            <label htmlFor="repo-name" className="block text-sm font-medium mb-1">
              Name
            </label>
            <input id="repo-name" value={form.name} onChange={(e) => set('name', e.target.value.trim())} className={inputClass} placeholder="bert-finetuned" required autoFocus />
          </div>
        </div>
        <div>
          <span className="block text-sm font-medium mb-2">Type</span>
          <div className="flex gap-2" role="radiogroup" aria-label="Repository type">
            {REPO_TYPES.map((t) => (
              <button
                key={t}
                type="button"
                role="radio"
                aria-checked={form.type === t}
                onClick={() => set('type', t)}
                className={`flex-1 px-3 py-2 rounded-md border text-sm capitalize ${
                  form.type === t ? 'bg-primary text-primary-foreground border-primary' : 'bg-background border-border hover:bg-secondary'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
        <div>
          <label htmlFor="repo-description" className="block text-sm font-medium mb-1">
            Description <span className="text-foreground/60 font-normal">(optional)</span>
          </label>
          <textarea id="repo-description" value={form.description} onChange={(e) => set('description', e.target.value)} rows={2} className={inputClass} />
        </div>
        <label className="flex items-start gap-3 text-sm cursor-pointer">
          <input type="checkbox" checked={form.private} onChange={(e) => set('private', e.target.checked)} className="mt-0.5" />
          <span>
            <span className="font-medium">Private</span>
            <span className="block text-foreground/70">Only signed-in users with read access can see or download it.</span>
          </span>
        </label>
        <div className="flex justify-end gap-3 pt-2">
          <button type="button" onClick={onClose} className="px-4 py-2 border border-border rounded-md hover:bg-secondary">
            Cancel
          </button>
          <button type="submit" disabled={loading} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60 flex items-center gap-2">
            {loading && <Loader2 size={16} className="animate-spin" aria-hidden="true" />}
            Create repository
          </button>
        </div>
      </form>
    </Modal>
  )
}
