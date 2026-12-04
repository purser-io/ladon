import { useEffect, useState } from 'react'
import { KeyRound, Plus, Trash2, Copy, Check } from 'lucide-react'
import { tokenAPI, ApiToken } from '../../services/api'
import { useErrorHandler } from '../../components/ErrorBoundary'
import { useToast } from '../../contexts/ToastContext'
import { Modal } from '../../components/ui/Modal'
import { ConfirmDialog } from '../../components/ui/ConfirmDialog'
import { formatRelative, formatDateTime } from '../../lib/utils'

const SCOPES = [
  { id: 'read', label: 'Read', help: 'Download files and list repositories' },
  { id: 'write', label: 'Write', help: 'Create repositories and upload files' },
  { id: 'delete', label: 'Delete', help: 'Delete files and repositories' },
]

export default function TokensSettings() {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [tokens, setTokens] = useState<ApiToken[]>([])
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['read', 'write'])
  const [secret, setSecret] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const [pendingRevoke, setPendingRevoke] = useState<ApiToken | null>(null)
  const [busy, setBusy] = useState(false)

  const load = async () => {
    setLoading(true)
    const res = await tokenAPI.list()
    if (res.error) handleError(res.error)
    else setTokens(res.data || [])
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    const res = await tokenAPI.create(name.trim() || 'token', scopes)
    setBusy(false)
    if (res.error || !res.data) {
      handleError(res.error || 'Could not create token')
      return
    }
    setCreateOpen(false)
    setSecret(res.data.token)
    setName('')
    load()
  }

  const revoke = async () => {
    if (!pendingRevoke) return
    setBusy(true)
    const res = await tokenAPI.revoke(pendingRevoke.id)
    setBusy(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    showToast(`Revoked “${pendingRevoke.name}”`, 'success')
    setPendingRevoke(null)
    load()
  }

  const copySecret = () => {
    if (!secret) return
    navigator.clipboard.writeText(secret)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold">API tokens</h2>
          <p className="text-sm text-foreground/70">
            Use a token as <code className="font-mono">HF_TOKEN</code> or with <code className="font-mono">hf auth login</code>. A token never grants more than your own permissions.
          </p>
        </div>
        <button onClick={() => setCreateOpen(true)} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 whitespace-nowrap">
          <Plus size={16} aria-hidden="true" />
          New token
        </button>
      </div>

      {loading ? (
        <p className="text-sm text-foreground/70">Loading…</p>
      ) : tokens.length === 0 ? (
        <div className="p-8 text-center text-foreground/70 border border-dashed border-border rounded-lg">
          <KeyRound size={36} className="mx-auto mb-3 text-foreground/30" aria-hidden="true" />
          <p>No tokens yet. Create one to use the CLI or Python client against this server.</p>
        </div>
      ) : (
        <ul className="divide-y divide-border border border-border rounded-lg">
          {tokens.map((t) => (
            <li key={t.id} className="flex items-center gap-4 px-4 py-3">
              <KeyRound size={18} className="text-foreground/70 shrink-0" aria-hidden="true" />
              <div className="flex-1 min-w-0">
                <p className="font-medium truncate">{t.name}</p>
                <p className="text-xs text-foreground/70">
                  {t.scopes.join(', ')} · created{' '}
                  <time dateTime={t.createdAt} title={formatDateTime(t.createdAt)}>
                    {formatRelative(t.createdAt)}
                  </time>
                  {t.lastUsedAt && <> · last used {formatRelative(t.lastUsedAt)}</>}
                </p>
              </div>
              <button onClick={() => setPendingRevoke(t)} className="p-2 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary" aria-label={`Revoke token ${t.name}`} title="Revoke">
                <Trash2 size={16} />
              </button>
            </li>
          ))}
        </ul>
      )}

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="New API token">
        <form onSubmit={create} className="space-y-4">
          <div>
            <label htmlFor="token-name" className="block text-sm font-medium mb-1">
              Name
            </label>
            <input id="token-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="laptop, CI, training-cluster…" className="w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring" />
          </div>
          <fieldset>
            <legend className="text-sm font-medium mb-2">Scopes</legend>
            <div className="space-y-2">
              {SCOPES.map((s) => (
                <label key={s.id} className="flex items-start gap-3 text-sm cursor-pointer">
                  <input type="checkbox" className="mt-0.5" checked={scopes.includes(s.id)} onChange={(e) => setScopes((prev) => (e.target.checked ? [...prev, s.id] : prev.filter((x) => x !== s.id)))} />
                  <span>
                    <span className="font-medium">{s.label}</span>
                    <span className="block text-foreground/70">{s.help}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={() => setCreateOpen(false)} className="px-4 py-2 border border-border rounded-md hover:bg-secondary">
              Cancel
            </button>
            <button type="submit" disabled={busy || scopes.length === 0} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
              Create token
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={secret !== null} onClose={() => setSecret(null)} title="Copy your token now" description="It is shown only once. Anyone with it can act as you within its scopes.">
        <div className="flex items-center gap-2 bg-secondary rounded-md p-3 font-mono text-sm break-all">
          <code className="flex-1">{secret}</code>
          <button onClick={copySecret} className="p-2 rounded-md hover:bg-background" aria-label="Copy token">
            {copied ? <Check size={16} /> : <Copy size={16} />}
          </button>
        </div>
        <pre className="mt-4 bg-secondary/50 rounded-md p-3 text-xs font-mono overflow-x-auto">{`export HF_ENDPOINT=${window.location.origin.replace(':3000', ':8080')}\nexport HF_TOKEN=${secret}`}</pre>
        <div className="flex justify-end mt-4">
          <button onClick={() => setSecret(null)} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90">
            Done
          </button>
        </div>
      </Modal>

      <ConfirmDialog
        open={pendingRevoke !== null}
        title="Revoke token?"
        message={pendingRevoke ? `“${pendingRevoke.name}” will stop working immediately.` : ''}
        confirmLabel="Revoke"
        destructive
        busy={busy}
        onConfirm={revoke}
        onCancel={() => setPendingRevoke(null)}
      />
    </div>
  )
}
