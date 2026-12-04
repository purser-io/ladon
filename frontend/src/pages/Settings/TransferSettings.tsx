import { useEffect, useState } from 'react'
import { ArrowDownToLine, ArrowUpFromLine, Plus, Trash2, Pencil, Plug, RotateCcw, Package, ListChecks } from 'lucide-react'
import { transferAPI, TransferDestination, TransferBundle, TransferAvailable, TransferJob, TransferImportRecord, TransferProfile, TransferSources } from '../../services/api'
import { SourcePicker, describeSelection, emptySelection, everything, selectionCount } from './SourcePicker'
import { useErrorHandler } from '../../components/ErrorBoundary'
import { useToast } from '../../contexts/ToastContext'
import { Modal } from '../../components/ui/Modal'
import { ConfirmDialog } from '../../components/ui/ConfirmDialog'
import { formatBytes, formatRelative, formatDateTime } from '../../lib/utils'

const GiB = 1024 * 1024 * 1024
const SPLITS = [
  { value: 0, label: 'Instance default' },
  { value: 500 * 1024 * 1024, label: '500 MB' },
  { value: 700 * 1024 * 1024, label: '700 MB (CD)' },
  { value: 4 * GiB, label: '4 GB (FAT32 limit)' },
  { value: 8 * GiB, label: '8 GB' },
  { value: 25 * GiB, label: '25 GB (Blu-ray)' },
  { value: 100 * GiB, label: '100 GB' },
]

type DestForm = Partial<TransferDestination> & { secretKey?: string }
const emptyDest: DestForm = { name: '', type: 'local', path: '', splitBytes: 0, endpoint: '', region: 'us-east-1', bucket: '', prefix: '', accessKey: '', secretKey: '', useSSL: true, pathStyle: false, description: '' }

function JobCard({ job }: { job: TransferJob }) {
  const pct = job.total > 0 ? Math.round((job.done / job.total) * 100) : job.status === 'running' ? 0 : 100
  return (
    <div className="border border-border rounded-lg p-4 text-sm space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {job.kind === 'export' ? <ArrowUpFromLine size={16} className="text-primary" aria-hidden="true" /> : <ArrowDownToLine size={16} className="text-primary" aria-hidden="true" />}
        <span className="font-medium capitalize">{job.kind}</span>
        <span
          className={`px-2 py-0.5 rounded text-xs ${
            job.status === 'done' ? 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300' : job.status === 'failed' ? 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300' : 'bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300'
          }`}
        >
          {job.status}
        </span>
        <span className="text-foreground/70">
          {job.phase} · started <time dateTime={job.startedAt} title={formatDateTime(job.startedAt)}>{formatRelative(job.startedAt)}</time>
        </span>
      </div>
      {job.status === 'running' && (
        <div className="h-2 rounded-full bg-secondary overflow-hidden" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <div className="h-full bg-primary transition-all" style={{ width: `${pct}%` }} />
        </div>
      )}
      <p className="text-foreground/70">
        {job.total > 0 && <>{job.done}/{job.total} blobs · </>}
        {formatBytes(job.bytes)}
        {job.parts > 0 && <> · part {job.parts}</>}
      </p>
      {job.error && <p className="text-red-700 dark:text-red-300">{job.error}</p>}
      {job.bundle && (
        <p>
          {job.bundle.profile && <>Profile <strong>{job.bundle.profile}</strong> · </>}
          Bundle <code className="font-mono">{job.bundle.id}</code>: {job.bundle.mode}, {job.bundle.blobs} blobs ({formatBytes(job.bundle.blobBytes)}) in {job.bundle.parts.length} {job.bundle.parts.length === 1 ? 'part' : 'parts'}
        </p>
      )}
      {job.import && (
        <div>
          <p>
            Imported <code className="font-mono">{job.import.bundleId}</code>: {job.import.blobs} blobs, {job.import.repositories} repositories, {job.import.remoteCaches} cached, {job.import.aptRepos} APT
            {job.import.missing > 0 && <span className="text-red-700 dark:text-red-300"> · {job.import.missing} blobs missing</span>}
          </p>
          {(job.import.createdRemotes?.length || 0) > 0 && <p>Added offline remotes: {job.import.createdRemotes!.join(', ')}</p>}
          {(job.import.pruned || 0) > 0 && <p>Dropped {job.import.pruned} package files that the new mirror snapshot no longer lists.</p>}
          {job.import.warnings?.map((w) => (
            <p key={w} className="text-amber-700 dark:text-amber-300">
              {w}
            </p>
          ))}
        </div>
      )}
    </div>
  )
}

export default function TransferSettings() {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [destinations, setDestinations] = useState<TransferDestination[]>([])
  const [exports, setExports] = useState<TransferBundle[]>([])
  const [imports, setImports] = useState<TransferImportRecord[]>([])
  const [jobs, setJobs] = useState<TransferJob[]>([])
  const [defaultSplit, setDefaultSplit] = useState(0)
  const [instanceId, setInstanceId] = useState('')
  const [destForm, setDestForm] = useState<DestForm | null>(null)
  const [editingDest, setEditingDest] = useState<string | null>(null)
  const [destError, setDestError] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<string | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)
  const [exportForm, setExportForm] = useState({ destination: 'local', mode: 'incremental', splitBytes: 0, label: '', scope: 'everything' as 'everything' | 'choose', selection: emptySelection() })
  const [sources, setSources] = useState<TransferSources | null>(null)
  const [profiles, setProfiles] = useState<TransferProfile[]>([])
  const [profileForm, setProfileForm] = useState<TransferProfile | null>(null)
  const [editingProfile, setEditingProfile] = useState<string | null>(null)
  const [profileError, setProfileError] = useState<string | null>(null)
  const [pendingProfileDelete, setPendingProfileDelete] = useState<string | null>(null)
  const [pendingProfileReset, setPendingProfileReset] = useState<string | null>(null)
  const [profileMode, setProfileMode] = useState<Record<string, string>>({})
  const [importSource, setImportSource] = useState<{ kind: 'destination' | 'path'; destination: string; path: string }>({ kind: 'destination', destination: 'local', path: '' })
  const [available, setAvailable] = useState<TransferAvailable[] | null>(null)
  const [selectedBundle, setSelectedBundle] = useState('')
  const [force, setForce] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)

  const load = async () => {
    const [o, d, e, i, j, src, prof] = await Promise.all([
      transferAPI.overview(),
      transferAPI.destinations(),
      transferAPI.exports(),
      transferAPI.imports(),
      transferAPI.jobs(),
      transferAPI.sources(),
      transferAPI.profiles(),
    ])
    if (src.data) setSources(src.data)
    setProfiles(prof.data || [])
    if (o.data) {
      setDefaultSplit(o.data.defaultSplitBytes)
      setInstanceId(o.data.instanceId)
    }
    if (d.error) handleError(d.error)
    setDestinations(d.data || [])
    setExports(e.data || [])
    setImports(i.data || [])
    setJobs(j.data || [])
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Poll while a job runs.
  const running = jobs.find((j) => j.status === 'running')
  useEffect(() => {
    if (!running) return
    let cancelled = false
    const tick = async () => {
      const res = await transferAPI.job(running.id, true)
      if (cancelled) return
      if (res.data) {
        setJobs((prev) => prev.map((j) => (j.id === res.data!.id ? res.data! : j)))
        if (res.data.status !== 'running') {
          showToast(res.data.status === 'done' ? `${res.data.kind} finished` : `${res.data.kind} failed: ${res.data.error}`, res.data.status === 'done' ? 'success' : 'error')
          load()
          return
        }
      }
      setTimeout(tick, 1000)
    }
    tick()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running?.id])

  const saveDest = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!destForm) return
    setBusy('dest')
    const res = editingDest ? await transferAPI.updateDestination(editingDest, destForm) : await transferAPI.createDestination(destForm)
    setBusy(null)
    if (res.error) {
      setDestError(res.error)
      return
    }
    showToast(editingDest ? 'Destination saved' : 'Destination added', 'success')
    setDestForm(null)
    setEditingDest(null)
    load()
  }

  const testDest = async (name: string) => {
    const res = await transferAPI.testDestination(name)
    if (res.error) handleError(res.error)
    else showToast(`${res.data?.location}: ${res.data?.bundles} bundles, ${res.data?.files} files`, 'success')
  }

  const startExport = async () => {
    setBusy('export')
    const { scope, selection, ...rest } = exportForm
    const res = await transferAPI.startExport({ ...rest, splitBytes: rest.splitBytes || undefined, label: rest.label || undefined, selection: scope === 'choose' ? selection : undefined })
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setJobs((prev) => [res.data!, ...prev])
  }

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!profileForm) return
    if (selectionCount(profileForm.selection) === 0) {
      setProfileError('Pick at least one source.')
      return
    }
    setBusy('profile')
    const res = editingProfile ? await transferAPI.updateProfile(editingProfile, profileForm) : await transferAPI.createProfile(profileForm)
    setBusy(null)
    if (res.error) {
      setProfileError(res.error)
      return
    }
    showToast(editingProfile ? 'Profile saved' : 'Profile added', 'success')
    setProfileForm(null)
    setEditingProfile(null)
    load()
  }

  const exportProfile = async (name: string) => {
    setBusy('export')
    const res = await transferAPI.exportProfile(name, { mode: profileMode[name] || 'incremental' })
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setJobs((prev) => [res.data!, ...prev])
  }

  const scan = async () => {
    setBusy('scan')
    const res = await transferAPI.bundles(importSource.kind === 'path' ? { path: importSource.path } : { destination: importSource.destination })
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setAvailable(res.data || [])
    const next = (res.data || []).find((b) => !b.imported)
    setSelectedBundle(next ? next.id : '')
  }

  const startImport = async () => {
    setBusy('import')
    const res = await transferAPI.startImport({ ...(importSource.kind === 'path' ? { path: importSource.path } : { destination: importSource.destination }), bundleId: selectedBundle || undefined, force })
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setJobs((prev) => [res.data!, ...prev])
  }

  const inputClass = 'w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring'
  const lastExport = exports[0]

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-semibold">Air-gapped transfer</h2>
        <p className="text-sm text-foreground/70">
          Export whole sources, such as APT mirrors, cached models, repositories and hosted APT repositories, as bundles. Carry them across or share an S3 bucket, and import them on an
          isolated instance. After the first full bundle, each export only contains blobs added since the previous export of the same selection. This instance is <code className="font-mono text-xs">{instanceId}</code>.
        </p>
      </div>

      {running && <JobCard job={running} />}

      <section className="space-y-3" aria-labelledby="dest-heading">
        <div className="flex items-center justify-between">
          <h3 id="dest-heading" className="font-medium">
            Destinations
          </h3>
          <button
            onClick={() => {
              setDestForm(emptyDest)
              setEditingDest(null)
              setDestError(null)
            }}
            className="flex items-center gap-2 px-3 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80"
          >
            <Plus size={16} aria-hidden="true" />
            Add destination
          </button>
        </div>
        <ul className="divide-y divide-border border border-border rounded-lg">
          {destinations.map((d) => (
            <li key={d.name} className="flex items-start gap-3 px-4 py-3 text-sm">
              <div className="flex-1 min-w-0">
                <p className="font-medium">
                  {d.name} <span className="text-xs px-1.5 py-0.5 rounded bg-secondary">{d.type}</span>
                  {d.builtin && <span className="text-xs text-foreground/70"> · built-in</span>}
                </p>
                <p className="font-mono text-xs text-foreground/80 truncate">{d.type === 'local' ? d.path : `${d.endpoint || 'aws'}/${d.bucket}/${d.prefix || ''}`}</p>
                <p className="text-xs text-foreground/70">Part size: {d.splitBytes ? formatBytes(d.splitBytes) : `instance default (${formatBytes(defaultSplit)})`}</p>
              </div>
              <button onClick={() => testDest(d.name)} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label={`Test ${d.name}`} title="Test connection">
                <Plug size={16} />
              </button>
              <button
                onClick={() => {
                  setDestForm({ ...emptyDest, ...d, secretKey: '' })
                  setEditingDest(d.name)
                  setDestError(null)
                }}
                className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary"
                aria-label={`Edit ${d.name}`}
                title="Edit"
              >
                <Pencil size={16} />
              </button>
              {!d.builtin && (
                <button onClick={() => setPendingDelete(d.name)} className="p-2 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary" aria-label={`Remove ${d.name}`} title="Remove">
                  <Trash2 size={16} />
                </button>
              )}
            </li>
          ))}
        </ul>
      </section>

      <section className="space-y-3" aria-labelledby="profiles-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 id="profiles-heading" className="font-medium flex items-center gap-2">
              <ListChecks size={16} aria-hidden="true" /> Export profiles
            </h3>
            <p className="text-sm text-foreground/70">
              A profile names the sources to carry, for example just the Ubuntu mirrors, and where to write them. Each profile keeps its own delta, so its exports only contain what changed since its
              previous export.
            </p>
          </div>
          <button
            onClick={() => {
              setProfileForm({ name: '', description: '', destination: destinations.find((d) => d.type === 's3')?.name || destinations[0]?.name || 'local', selection: emptySelection(), splitBytes: 0 })
              setEditingProfile(null)
              setProfileError(null)
            }}
            className="flex items-center gap-2 px-3 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80"
          >
            <Plus size={16} aria-hidden="true" />
            Add profile
          </button>
        </div>
        {profiles.length === 0 ? (
          <p className="text-sm text-foreground/70 border border-dashed border-border rounded-lg p-4">No profiles yet. Add one to export selected mirrors, caches or repositories on demand.</p>
        ) : (
          <ul className="divide-y divide-border border border-border rounded-lg">
            {profiles.map((p) => (
              <li key={p.name} className="px-4 py-3 text-sm space-y-2">
                <div className="flex flex-wrap items-start gap-3">
                  <div className="flex-1 min-w-0">
                    <p className="font-medium">
                      {p.name} <span className="text-xs text-foreground/70">→ {p.destination}</span>
                    </p>
                    {p.description && <p className="text-xs text-foreground/70">{p.description}</p>}
                    <p className="text-xs font-mono text-foreground/80 break-words">{describeSelection(p.selection)}</p>
                    <p className="text-xs text-foreground/70">
                      {p.lastExport ? (
                        <>
                          Last export {formatRelative(p.lastExport.createdAt)}: {p.lastExport.mode}, {p.lastExport.blobs} blobs ({formatBytes(p.lastExport.blobBytes)}) · {p.exports} total
                        </>
                      ) : (
                        'Never exported; the first export is full.'
                      )}
                    </p>
                  </div>
                  <select
                    aria-label={`Export mode for ${p.name}`}
                    value={profileMode[p.name] || 'incremental'}
                    onChange={(e) => setProfileMode({ ...profileMode, [p.name]: e.target.value })}
                    className="px-2 py-1.5 bg-background border border-input rounded-md text-sm"
                  >
                    <option value="incremental">Changes only</option>
                    <option value="full">Full</option>
                  </select>
                  <button
                    onClick={() => exportProfile(p.name)}
                    disabled={busy !== null || !!running}
                    className="flex items-center gap-2 px-3 py-1.5 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90 disabled:opacity-60"
                  >
                    <ArrowUpFromLine size={14} aria-hidden="true" />
                    Export
                  </button>
                  <button
                    onClick={() => {
                      setProfileForm({ ...p })
                      setEditingProfile(p.name)
                      setProfileError(null)
                    }}
                    className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary"
                    aria-label={`Edit ${p.name}`}
                    title="Edit"
                  >
                    <Pencil size={16} />
                  </button>
                  <button onClick={() => setPendingProfileReset(p.name)} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label={`Reset delta of ${p.name}`} title="Reset delta">
                    <RotateCcw size={16} />
                  </button>
                  <button onClick={() => setPendingProfileDelete(p.name)} className="p-2 rounded-md text-foreground/70 hover:text-red-600 hover:bg-secondary" aria-label={`Remove ${p.name}`} title="Remove">
                    <Trash2 size={16} />
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="space-y-3" aria-labelledby="export-heading">
        <h3 id="export-heading" className="font-medium flex items-center gap-2">
          <ArrowUpFromLine size={16} aria-hidden="true" /> One-off export
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="text-sm">
            Destination
            <select value={exportForm.destination} onChange={(e) => setExportForm({ ...exportForm, destination: e.target.value })} className={`${inputClass} mt-1`}>
              {destinations.map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            Mode
            <select value={exportForm.mode} onChange={(e) => setExportForm({ ...exportForm, mode: e.target.value })} className={`${inputClass} mt-1`}>
              <option value="incremental">Incremental (changes since last export{lastExport ? `, ${formatRelative(lastExport.createdAt)}` : ''})</option>
              <option value="full">Full (everything)</option>
            </select>
          </label>
          <label className="text-sm">
            Part size
            <select value={exportForm.splitBytes} onChange={(e) => setExportForm({ ...exportForm, splitBytes: Number(e.target.value) })} className={`${inputClass} mt-1`}>
              {SPLITS.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            Label <span className="text-foreground/70">(optional)</span>
            <input value={exportForm.label} onChange={(e) => setExportForm({ ...exportForm, label: e.target.value })} className={`${inputClass} mt-1`} placeholder="Q4 model drop" />
          </label>
        </div>
        <fieldset className="flex flex-wrap gap-4 text-sm">
          <legend className="sr-only">Sources</legend>
          <label className="flex items-center gap-2">
            <input type="radio" name="export-scope" checked={exportForm.scope === 'everything'} onChange={() => setExportForm({ ...exportForm, scope: 'everything' })} />
            Everything on this server
          </label>
          <label className="flex items-center gap-2">
            <input type="radio" name="export-scope" checked={exportForm.scope === 'choose'} onChange={() => setExportForm({ ...exportForm, scope: 'choose' })} />
            Choose sources
          </label>
        </fieldset>
        {exportForm.scope === 'choose' && (
          <>
            <SourcePicker sources={sources} value={exportForm.selection} onChange={(selection) => setExportForm({ ...exportForm, selection })} idPrefix="oneoff" />
            <p className="text-xs text-foreground/70">Exporting the same choice again continues its own delta. Save it as a profile to reuse it by name.</p>
          </>
        )}
        <div className="flex flex-wrap gap-2">
          <button onClick={startExport} disabled={busy !== null || !!running || (exportForm.scope === 'choose' && selectionCount(exportForm.selection) === 0)} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
            <ArrowUpFromLine size={16} aria-hidden="true" />
            Start export
          </button>
          <button onClick={() => setConfirmReset(true)} disabled={busy !== null || !!running} className="flex items-center gap-2 px-3 py-2 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-60">
            <RotateCcw size={16} aria-hidden="true" />
            Reset delta tracking
          </button>
        </div>
        {exports.length > 0 && (
          <div className="overflow-x-auto border border-border rounded-lg">
            <table className="w-full text-sm text-left min-w-[640px]">
              <thead className="bg-secondary/50 border-b border-border">
                <tr>
                  <th className="px-3 py-2 font-semibold">#</th>
                  <th className="px-3 py-2 font-semibold">Bundle</th>
                  <th className="px-3 py-2 font-semibold">Mode</th>
                  <th className="px-3 py-2 font-semibold">Contents</th>
                  <th className="px-3 py-2 font-semibold">Blobs</th>
                  <th className="px-3 py-2 font-semibold">Parts</th>
                  <th className="px-3 py-2 font-semibold">Destination</th>
                  <th className="px-3 py-2 font-semibold">When</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {exports.map((b) => (
                  <tr key={b.id}>
                    <td className="px-3 py-2">{b.sequence}</td>
                    <td className="px-3 py-2 font-mono text-xs">
                      {b.id}
                      {b.label && <span className="block text-foreground/70 font-sans">{b.label}</span>}
                    </td>
                    <td className="px-3 py-2">{b.mode}</td>
                    <td className="px-3 py-2">
                      <span className="block">{b.profile ? <strong>{b.profile}</strong> : describeSelection(b.selection)}</span>
                      <span className="text-xs text-foreground/70">
                        {b.repositories} repos, {b.remoteCaches} cached, {b.aptRepos} APT
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      {b.blobs} · {formatBytes(b.blobBytes)}
                    </td>
                    <td className="px-3 py-2">{b.parts.length}</td>
                    <td className="px-3 py-2">{b.destination}</td>
                    <td className="px-3 py-2">
                      <time dateTime={b.createdAt} title={formatDateTime(b.createdAt)}>
                        {formatRelative(b.createdAt)}
                      </time>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-3" aria-labelledby="import-heading">
        <h3 id="import-heading" className="font-medium flex items-center gap-2">
          <ArrowDownToLine size={16} aria-hidden="true" /> Import
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-[auto,1fr,auto] gap-3 items-end">
          <label className="text-sm">
            Source
            <select value={importSource.kind} onChange={(e) => setImportSource({ ...importSource, kind: e.target.value as 'destination' | 'path' })} className={`${inputClass} mt-1`}>
              <option value="destination">Destination</option>
              <option value="path">Directory on this server</option>
            </select>
          </label>
          {importSource.kind === 'destination' ? (
            <label className="text-sm">
              Destination
              <select value={importSource.destination} onChange={(e) => setImportSource({ ...importSource, destination: e.target.value })} className={`${inputClass} mt-1`}>
                {destinations.map((d) => (
                  <option key={d.name} value={d.name}>
                    {d.name}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <label className="text-sm">
              Path
              <input value={importSource.path} onChange={(e) => setImportSource({ ...importSource, path: e.target.value })} className={`${inputClass} mt-1 font-mono`} placeholder="/media/usb/bundles" />
            </label>
          )}
          <button onClick={scan} disabled={busy !== null} className="px-4 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80 disabled:opacity-60">
            {busy === 'scan' ? 'Scanning…' : 'Scan for bundles'}
          </button>
        </div>
        {available && (
          <div className="space-y-3">
            {available.length === 0 ? (
              <p className="text-sm text-foreground/70">No bundles found there.</p>
            ) : (
              <ul className="divide-y divide-border border border-border rounded-lg">
                {available.map((b) => (
                  <li key={b.id} className="flex items-start gap-3 px-4 py-3 text-sm">
                    <input type="radio" name="bundle" className="mt-1" checked={selectedBundle === b.id} onChange={() => setSelectedBundle(b.id)} />
                    <div className="flex-1 min-w-0">
                      <p className="font-mono text-xs">
                        {b.id} <span className="font-sans text-foreground/70">· #{b.sequence} · {b.mode}{b.baselineId ? ` on ${b.baselineId}` : ''}</span>
                      </p>
                      <p className="text-xs">
                        {b.profile && <>Profile <strong>{b.profile}</strong> · </>}
                        <span className="font-mono">{describeSelection(b.sources || b.selection)}</span>
                      </p>
                      <p className="text-xs text-foreground/70">
                        {b.label && <>{b.label} · </>}
                        {b.referenced} blobs referenced ({formatBytes(b.referencedBytes)}) · from {b.sourceInstance} · {formatRelative(b.createdAt)}
                        {b.imported && <span className="ml-2 px-1.5 py-0.5 rounded bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300">imported</span>}
                      </p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex flex-wrap items-center gap-4">
              <button onClick={startImport} disabled={busy !== null || !!running || available.length === 0} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
                <ArrowDownToLine size={16} aria-hidden="true" />
                Import {selectedBundle ? 'selected bundle' : 'next bundle'}
              </button>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
                Force even if the baseline bundle was not imported
              </label>
            </div>
          </div>
        )}
        {imports.length > 0 && (
          <ul className="text-sm divide-y divide-border border border-border rounded-lg">
            {imports.slice(0, 10).map((r) => (
              <li key={r.bundleId + r.importedAt} className="px-4 py-2 flex flex-wrap gap-x-3">
                <Package size={16} className="text-foreground/70" aria-hidden="true" />
                <code className="font-mono text-xs">{r.bundleId}</code>
                <span className="text-foreground/70">
                  #{r.sequence} · {r.blobs} blobs · {r.repositories} repositories{r.missing > 0 && <span className="text-red-700"> · {r.missing} missing</span>} · {formatRelative(r.importedAt)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {jobs.filter((j) => j.status !== 'running').length > 0 && (
        <section className="space-y-3" aria-labelledby="jobs-heading">
          <h3 id="jobs-heading" className="font-medium">
            Recent jobs
          </h3>
          {jobs
            .filter((j) => j.status !== 'running')
            .slice(0, 5)
            .map((j) => (
              <JobCard key={j.id} job={j} />
            ))}
        </section>
      )}

      <Modal open={destForm !== null} onClose={() => setDestForm(null)} title={editingDest ? `Edit ${editingDest}` : 'Add destination'} description="Where bundles are written to and read from. The built-in 'local' destination can be edited to change its path or part size.">
        {destForm && (
          <form onSubmit={saveDest} className="space-y-4" noValidate>
            {destError && (
              <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-3 dark:bg-red-900/20 dark:text-red-300 dark:border-red-800">
                {destError}
              </p>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="text-sm">
                Name
                <input value={destForm.name || ''} disabled={!!editingDest} onChange={(e) => setDestForm({ ...destForm, name: e.target.value.trim().toLowerCase() })} className={`${inputClass} mt-1 disabled:opacity-60`} placeholder="usb" required />
              </label>
              <label className="text-sm">
                Type
                <select value={destForm.type} disabled={!!editingDest} onChange={(e) => setDestForm({ ...destForm, type: e.target.value as 'local' | 's3' })} className={`${inputClass} mt-1 disabled:opacity-60`}>
                  <option value="local">Directory on this server</option>
                  <option value="s3">S3 bucket</option>
                </select>
              </label>
            </div>
            {destForm.type === 'local' ? (
              <label className="text-sm">
                Path
                <input value={destForm.path || ''} onChange={(e) => setDestForm({ ...destForm, path: e.target.value })} className={`${inputClass} mt-1 font-mono`} placeholder="/media/usb/bundles" required />
                <span className="block text-xs text-foreground/70 mt-1">A mounted USB disk, an NFS share, or any directory the server can write.</span>
              </label>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label className="text-sm">
                  Bucket
                  <input value={destForm.bucket || ''} onChange={(e) => setDestForm({ ...destForm, bucket: e.target.value })} className={`${inputClass} mt-1`} required />
                </label>
                <label className="text-sm">
                  Prefix
                  <input value={destForm.prefix || ''} onChange={(e) => setDestForm({ ...destForm, prefix: e.target.value })} className={`${inputClass} mt-1`} placeholder="bundles/" />
                </label>
                <label className="text-sm">
                  Endpoint <span className="text-foreground/70">(empty for AWS)</span>
                  <input value={destForm.endpoint || ''} onChange={(e) => setDestForm({ ...destForm, endpoint: e.target.value, pathStyle: !!e.target.value })} className={`${inputClass} mt-1`} placeholder="minio.internal:9000" />
                </label>
                <label className="text-sm">
                  Region
                  <input value={destForm.region || ''} onChange={(e) => setDestForm({ ...destForm, region: e.target.value })} className={`${inputClass} mt-1`} />
                </label>
                <label className="text-sm">
                  Access key <span className="text-foreground/70">(empty: AWS credential chain)</span>
                  <input value={destForm.accessKey || ''} onChange={(e) => setDestForm({ ...destForm, accessKey: e.target.value })} className={`${inputClass} mt-1`} />
                </label>
                <label className="text-sm">
                  Secret key{editingDest && destForm.secretSet ? ' (blank keeps current)' : ''}
                  <input type="password" autoComplete="off" value={destForm.secretKey || ''} onChange={(e) => setDestForm({ ...destForm, secretKey: e.target.value })} className={`${inputClass} mt-1`} />
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={!!destForm.useSSL} onChange={(e) => setDestForm({ ...destForm, useSSL: e.target.checked })} /> Use TLS
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={!!destForm.pathStyle} onChange={(e) => setDestForm({ ...destForm, pathStyle: e.target.checked })} /> Path-style addressing
                </label>
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="text-sm">
                Part size
                <select value={destForm.splitBytes || 0} onChange={(e) => setDestForm({ ...destForm, splitBytes: Number(e.target.value) })} className={`${inputClass} mt-1`}>
                  {SPLITS.map((s) => (
                    <option key={s.value} value={s.value}>
                      {s.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-sm">
                Description
                <input value={destForm.description || ''} onChange={(e) => setDestForm({ ...destForm, description: e.target.value })} className={`${inputClass} mt-1`} />
              </label>
            </div>
            <div className="flex justify-end gap-3 pt-2">
              <button type="button" onClick={() => setDestForm(null)} className="px-4 py-2 border border-border rounded-md hover:bg-secondary">
                Cancel
              </button>
              <button type="submit" disabled={busy === 'dest'} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
                {editingDest ? 'Save' : 'Add destination'}
              </button>
            </div>
          </form>
        )}
      </Modal>

      <Modal
        open={profileForm !== null}
        onClose={() => setProfileForm(null)}
        title={editingProfile ? `Edit ${editingProfile}` : 'Add export profile'}
        description="Pick whole sources. To carry only some Ubuntu releases, create a mirror remote with just those suites and select it here."
      >
        {profileForm && (
          <form onSubmit={saveProfile} className="space-y-4" noValidate>
            {profileError && (
              <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-3 dark:bg-red-900/20 dark:text-red-300 dark:border-red-800">
                {profileError}
              </p>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="text-sm">
                Name
                <input
                  value={profileForm.name}
                  disabled={!!editingProfile}
                  onChange={(e) => setProfileForm({ ...profileForm, name: e.target.value.trim().toLowerCase() })}
                  className={`${inputClass} mt-1 disabled:opacity-60`}
                  placeholder="ubuntu-airgap"
                  required
                />
              </label>
              <label className="text-sm">
                Destination
                <select value={profileForm.destination} onChange={(e) => setProfileForm({ ...profileForm, destination: e.target.value })} className={`${inputClass} mt-1`}>
                  {destinations.map((d) => (
                    <option key={d.name} value={d.name}>
                      {d.name} ({d.type})
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-sm">
                Part size
                <select value={profileForm.splitBytes || 0} onChange={(e) => setProfileForm({ ...profileForm, splitBytes: Number(e.target.value) })} className={`${inputClass} mt-1`}>
                  {SPLITS.map((sp) => (
                    <option key={sp.value} value={sp.value}>
                      {sp.value === 0 ? 'Destination default' : sp.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-sm">
                Description
                <input value={profileForm.description || ''} onChange={(e) => setProfileForm({ ...profileForm, description: e.target.value })} className={`${inputClass} mt-1`} placeholder="Ubuntu LTS for the lab network" />
              </label>
            </div>
            <div className="flex justify-end">
              <button type="button" onClick={() => setProfileForm({ ...profileForm, selection: everything() })} className="text-xs underline text-foreground/70 hover:text-foreground">
                Select everything
              </button>
            </div>
            <SourcePicker sources={sources} value={profileForm.selection} onChange={(selection) => setProfileForm({ ...profileForm, selection })} idPrefix="profile" />
            <div className="flex justify-end gap-3 pt-2">
              <button type="button" onClick={() => setProfileForm(null)} className="px-4 py-2 border border-border rounded-md hover:bg-secondary">
                Cancel
              </button>
              <button type="submit" disabled={busy === 'profile'} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
                {editingProfile ? 'Save' : 'Add profile'}
              </button>
            </div>
          </form>
        )}
      </Modal>

      <ConfirmDialog
        open={pendingProfileDelete !== null}
        title="Remove export profile?"
        message={`${pendingProfileDelete} and its delta tracking will be removed. Bundles already written are not touched.`}
        confirmLabel="Remove"
        destructive
        onConfirm={async () => {
          const res = await transferAPI.deleteProfile(pendingProfileDelete!)
          if (res.error) handleError(res.error)
          setPendingProfileDelete(null)
          load()
        }}
        onCancel={() => setPendingProfileDelete(null)}
      />
      <ConfirmDialog
        open={pendingProfileReset !== null}
        title="Reset this profile's delta?"
        message={`The next export of ${pendingProfileReset} will contain every blob of its sources again. Use this when the air-gapped side was rebuilt or lost earlier bundles.`}
        confirmLabel="Reset"
        destructive
        onConfirm={async () => {
          const res = await transferAPI.resetProfile(pendingProfileReset!)
          if (res.error) handleError(res.error)
          else showToast('Profile delta reset', 'success')
          setPendingProfileReset(null)
        }}
        onCancel={() => setPendingProfileReset(null)}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        title="Remove destination?"
        message={`${pendingDelete} will be removed from the list. Bundles already written there are not touched.`}
        confirmLabel="Remove"
        destructive
        onConfirm={async () => {
          const res = await transferAPI.deleteDestination(pendingDelete!)
          if (res.error) handleError(res.error)
          setPendingDelete(null)
          load()
        }}
        onCancel={() => setPendingDelete(null)}
      />
      <ConfirmDialog
        open={confirmReset}
        title="Reset delta tracking?"
        message="Every profile and one-off selection forgets what it exported, so each next export contains every blob again. Use this when the air-gapped side was rebuilt or lost earlier bundles."
        confirmLabel="Reset"
        destructive
        onConfirm={async () => {
          const res = await transferAPI.resetDelta()
          if (res.error) handleError(res.error)
          else showToast('Delta tracking reset', 'success')
          setConfirmReset(false)
        }}
        onCancel={() => setConfirmReset(false)}
      />
    </div>
  )
}
