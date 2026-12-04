import { TransferSelection, TransferSources, TransferSource } from '../../services/api'

type Kind = 'repositories' | 'remotes' | 'aptRepos' 

const KINDS: { kind: Kind; title: string; hint: string; empty: string }[] = [
  { kind: 'remotes', title: 'Remotes and mirrors', hint: 'APT mirrors, APT pull-through caches, model and PyPI caches', empty: 'No remotes configured.' },
  { kind: 'repositories', title: 'Repositories', hint: 'Hosted models, datasets and spaces', empty: 'No repositories yet.' },
  { kind: 'aptRepos', title: 'Hosted APT repositories', hint: 'Packages uploaded to this server', empty: 'No hosted APT repositories.' },
]

// Scanner databases travel by default: without them an air-gapped
// instance cannot keep checking what it holds.
export const emptySelection = (): TransferSelection => ({ repositories: [], remotes: [], aptRepos: [], databases: true })
export const everything = (): TransferSelection => ({ repositories: ['*'], remotes: ['*'], aptRepos: ['*'], databases: true })

/** Number of package sources picked (the databases alone do not count). */
export function selectionCount(sel: TransferSelection): number {
  return sel.repositories.length + sel.remotes.length + sel.aptRepos.length
}

/** One-line summary such as "ubuntu, ubuntu-security · all repositories". */
export function describeSelection(sel?: TransferSelection | null): string {
  if (!sel) return 'everything'
  const parts: string[] = []
  const label: Record<Kind, string> = { remotes: 'remotes', repositories: 'repositories', aptRepos: 'hosted APT repositories' }
  for (const { kind } of KINDS) {
    const list = sel[kind] || []
    if (list.length === 0) continue
    parts.push(list[0] === '*' ? `all ${label[kind]}` : list.join(', '))
  }
  if (sel.databases) parts.push('scanner databases')
  return parts.length ? parts.join(' · ') : 'nothing'
}

function sourceBadge(s: TransferSource, kind: Kind) {
  if (kind !== 'remotes') return s.type
  if (s.mirror) return s.offline ? 'apt mirror · offline' : 'apt mirror'
  return s.offline ? `${s.type} · offline` : `${s.type} cache`
}

/**
 * Picks whole sources for an export. Each kind can be "all", including
 * sources added later, or an explicit list.
 */
export function SourcePicker({ sources, value, onChange, idPrefix }: { sources: TransferSources | null; value: TransferSelection; onChange: (v: TransferSelection) => void; idPrefix: string }) {
  if (!sources) return <p className="text-sm text-foreground/70">Loading sources…</p>
  return (
    <div className="space-y-4">
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" className="mt-1" checked={!!value.databases} onChange={(e) => onChange({ ...value, databases: e.target.checked })} />
        <span>
          Vulnerability scanner databases
          <span className="block text-xs text-foreground/70">
            About 5 GB, sent again only when they changed. The importing instance uses them to keep refusing and purging vulnerable packages without internet access.
          </span>
        </span>
      </label>
      {KINDS.map(({ kind, title, hint, empty }) => {
        const list = value[kind] || []
        const all = list[0] === '*'
        const items = sources[kind] || []
        const set = (next: string[]) => onChange({ ...value, [kind]: next })
        return (
          <fieldset key={kind} className="border border-border rounded-md p-3">
            <legend className="px-1 text-sm font-medium">{title}</legend>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <p className="text-xs text-foreground/70">{hint}</p>
              <label className="flex items-center gap-2 text-xs">
                <input type="checkbox" checked={all} onChange={(e) => set(e.target.checked ? ['*'] : [])} />
                All, including ones added later
              </label>
            </div>
            {items.length === 0 ? (
              <p className="text-xs text-foreground/60">{empty}</p>
            ) : (
              <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 max-h-56 overflow-y-auto">
                {items.map((s) => {
                  const id = `${idPrefix}-${kind}-${s.name}`
                  const checked = all || list.includes(s.name)
                  return (
                    <li key={s.name} className="flex items-start gap-2 text-sm">
                      <input
                        id={id}
                        type="checkbox"
                        className="mt-1"
                        checked={checked}
                        disabled={all}
                        onChange={(e) => set(e.target.checked ? [...list, s.name] : list.filter((n) => n !== s.name))}
                      />
                      <label htmlFor={id} className="min-w-0">
                        <span className="font-mono break-all">{s.name}</span> <span className="text-xs px-1.5 py-0.5 rounded bg-secondary whitespace-nowrap">{sourceBadge(s, kind)}</span>
                        {s.description && <span className="block text-xs text-foreground/60 truncate">{s.description}</span>}
                      </label>
                    </li>
                  )
                })}
              </ul>
            )}
          </fieldset>
        )
      })}
    </div>
  )
}
