import { useEffect, useState } from 'react'
import { Shield, Users } from 'lucide-react'
import { repoAPI, RepoType } from '../services/api'
import { userAPI, Group } from '../services/userAPI'
import { useErrorHandler } from './ErrorBoundary'
import { useToast } from '../contexts/ToastContext'

interface AccessPanelProps {
  type: RepoType
  namespace: string
  name: string
  groups: string[]
  onSaved: (groups: string[]) => void
}

/**
 * Admin-only control for restricting a repository to groups. An empty
 * selection means every user with the relevant scope can act on it.
 */
export default function AccessPanel({ type, namespace, name, groups, onSaved }: AccessPanelProps) {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [available, setAvailable] = useState<Group[]>([])
  const [selected, setSelected] = useState<string[]>(groups)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setSelected(groups)
  }, [groups])

  useEffect(() => {
    ;(async () => {
      const res = await userAPI.listGroups()
      if (res.error) handleError(res.error)
      else setAvailable(res.data || [])
      setLoading(false)
    })()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const toggle = (g: string) => setSelected((prev) => (prev.includes(g) ? prev.filter((x) => x !== g) : [...prev, g]))
  const dirty = JSON.stringify([...selected].sort()) !== JSON.stringify([...groups].sort())

  const save = async () => {
    setSaving(true)
    const res = await repoAPI.setGroups(type, namespace, name, selected)
    setSaving(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    const saved = res.data?.groups || []
    onSaved(saved)
    showToast(saved.length === 0 ? 'Access restriction removed' : `Restricted to ${saved.join(', ')}`, 'success')
  }

  return (
    <div className="bg-card rounded-lg border border-border p-6 space-y-5">
      <div className="flex items-start gap-3">
        <Shield size={20} className="text-primary mt-0.5" aria-hidden="true" />
        <div>
          <h2 className="font-semibold">Group access</h2>
          <p className="text-sm text-foreground/70">
            Limit who can read, upload to, or delete this repository. Members of any selected group qualify; administrators always have access. With nothing selected,
            every user with the matching permission can act on it{type === 'model' ? ' (and anyone can read it while it is public)' : ''}.
          </p>
        </div>
      </div>

      {loading ? (
        <p className="text-sm text-foreground/70">Loading groups…</p>
      ) : available.length === 0 ? (
        <p className="text-sm text-foreground/70">
          No groups exist yet. Create one under Settings → Groups, then come back here.
        </p>
      ) : (
        <fieldset>
          <legend className="sr-only">Allowed groups</legend>
          <ul className="divide-y divide-border border border-border rounded-lg">
            {available.map((g) => (
              <li key={g.name}>
                <label className="flex items-start gap-3 px-4 py-3 cursor-pointer hover:bg-secondary/40">
                  <input type="checkbox" className="mt-1" checked={selected.includes(g.name)} onChange={() => toggle(g.name)} />
                  <span className="flex-1 min-w-0">
                    <span className="font-medium">{g.name}</span>
                    {g.description && <span className="block text-sm text-foreground/70">{g.description}</span>}
                    <span className="flex items-center gap-1 text-xs text-foreground/70 mt-1">
                      <Users size={12} aria-hidden="true" />
                      {g.members.length} {g.members.length === 1 ? 'member' : 'members'}
                      {g.members.length > 0 && <span className="truncate"> · {g.members.join(', ')}</span>}
                    </span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
        </fieldset>
      )}

      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-foreground/70">
          {selected.length === 0 ? 'Not restricted' : `Restricted to ${selected.length} ${selected.length === 1 ? 'group' : 'groups'}`}
        </p>
        <div className="flex gap-2">
          <button onClick={() => setSelected(groups)} disabled={!dirty || saving} className="px-4 py-2 border border-border rounded-md hover:bg-secondary disabled:opacity-50">
            Reset
          </button>
          <button onClick={save} disabled={!dirty || saving} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
            {saving ? 'Saving…' : 'Save access'}
          </button>
        </div>
      </div>
    </div>
  )
}
