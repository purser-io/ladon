import { useEffect, useState } from 'react'
import { HardDrive, Trash2, Search, RefreshCw, ShieldCheck, AlertTriangle } from 'lucide-react'
import { storageAPI, StorageInfo, GCReport, certificatesAPI, TrustStore } from '../../services/api'
import { useErrorHandler } from '../../components/ErrorBoundary'
import { useToast } from '../../contexts/ToastContext'
import { ConfirmDialog } from '../../components/ui/ConfirmDialog'
import { formatBytes, formatRelative, formatDateTime } from '../../lib/utils'

const GRACES = [
  { value: '', label: 'Server default' },
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
  { value: '168h', label: '7 days' },
]

function describeInterval(seconds: number) {
  if (!seconds) return 'manual only'
  if (seconds % 86400 === 0) return `every ${seconds / 86400} day${seconds / 86400 === 1 ? '' : 's'}`
  if (seconds % 3600 === 0) return `every ${seconds / 3600} hour${seconds / 3600 === 1 ? '' : 's'}`
  return `every ${Math.round(seconds / 60)} min`
}

function TrustStorePanel() {
  const [trust, setTrust] = useState<TrustStore | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = async () => {
    const res = await certificatesAPI.get()
    if (res.error) setError(res.error)
    else setTrust(res.data || null)
  }
  useEffect(() => {
    load()
  }, [])
  const expiringSoon = (iso: string) => new Date(iso).getTime() - Date.now() < 30 * 24 * 3600 * 1000
  return (
    <section className="space-y-3" aria-labelledby="trust-heading">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 id="trust-heading" className="font-medium flex items-center gap-2">
            <ShieldCheck size={16} aria-hidden="true" /> Outbound TLS trust
          </h3>
          <p className="text-sm text-foreground/70">
            Custom certificate authorities trusted for remotes, S3, single sign-on and webhooks, on top of the system roots. Set with HF_CA_CERTS; on Kubernetes fill the <code className="font-mono text-xs">ladon-ca</code> Secret. Changes are picked up live.
          </p>
        </div>
        <button onClick={load} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label="Reload trust store" title="Reload">
          <RefreshCw size={16} />
        </button>
      </div>
      {error && <p className="text-sm text-red-700 dark:text-red-300">{error}</p>}
      {trust && (
        <div className="text-sm space-y-2">
          <p className="text-foreground/70">
            Sources: {trust.sources.length === 0 ? <span>none configured (system roots only)</span> : trust.sources.map((s) => <code key={s} className="font-mono text-xs mr-2">{s}</code>)}
          </p>
          {trust.warnings?.map((w) => (
            <p key={w} className="flex items-start gap-1 text-amber-700 dark:text-amber-300">
              <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" /> {w}
            </p>
          ))}
          {trust.certificates.length > 0 && (
            <div className="overflow-x-auto border border-border rounded-lg">
              <table className="w-full text-sm text-left min-w-[560px]">
                <thead className="bg-secondary/50 border-b border-border">
                  <tr>
                    <th className="px-3 py-2 font-semibold">Subject</th>
                    <th className="px-3 py-2 font-semibold">Issuer</th>
                    <th className="px-3 py-2 font-semibold">Expires</th>
                    <th className="px-3 py-2 font-semibold">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {trust.certificates.map((c) => (
                    <tr key={c.source + c.subject}>
                      <td className="px-3 py-2 font-mono text-xs break-all">
                        {c.subject}
                        {!c.isCA && <span className="ml-2 px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300 font-sans">not a CA</span>}
                      </td>
                      <td className="px-3 py-2 font-mono text-xs break-all">{c.issuer}</td>
                      <td className={`px-3 py-2 whitespace-nowrap ${expiringSoon(c.notAfter) ? 'text-amber-700 dark:text-amber-300' : ''}`}>
                        <time dateTime={c.notAfter} title={formatDateTime(c.notAfter)}>
                          {formatRelative(c.notAfter)}
                        </time>
                      </td>
                      <td className="px-3 py-2 font-mono text-xs break-all">{c.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  )
}

export default function StorageSettings() {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [info, setInfo] = useState<StorageInfo | null>(null)
  const [loading, setLoading] = useState(true)
  const [grace, setGrace] = useState('')
  const [preview, setPreview] = useState<GCReport | null>(null)
  const [busy, setBusy] = useState<'preview' | 'run' | null>(null)
  const [confirm, setConfirm] = useState(false)

  const load = async () => {
    setLoading(true)
    const res = await storageAPI.info()
    if (res.error) handleError(res.error)
    else setInfo(res.data || null)
    setLoading(false)
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const runPreview = async () => {
    setBusy('preview')
    const res = await storageAPI.gc(true, grace || undefined)
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setPreview(res.data || null)
  }

  const runCollect = async () => {
    setBusy('run')
    const res = await storageAPI.gc(false, grace || undefined)
    setBusy(null)
    setConfirm(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    const rep = res.data
    showToast(rep ? `Removed ${rep.removed} blobs, freed ${formatBytes(rep.bytesFreed)}` : 'Collection finished', 'success')
    setPreview(null)
    load()
  }

  const Report = ({ rep, title }: { rep: GCReport; title: string }) => (
    <div className="border border-border rounded-lg p-4 text-sm space-y-1">
      <p className="font-medium">
        {title} · <time dateTime={rep.startedAt} title={formatDateTime(rep.startedAt)}>{formatRelative(rep.startedAt)}</time> · {rep.durationMs} ms
      </p>
      <dl className="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-1 text-foreground/80">
        <div>
          <dt className="text-foreground/70">Blobs scanned</dt>
          <dd>
            {rep.scannedBlobs} · {formatBytes(rep.scannedBytes)}
          </dd>
        </div>
        <div>
          <dt className="text-foreground/70">Referenced</dt>
          <dd>{rep.referenced}</dd>
        </div>
        <div>
          <dt className="text-foreground/70">Too recent to touch</dt>
          <dd>{rep.skippedRecent}</dd>
        </div>
        <div>
          <dt className="text-foreground/70">{rep.dryRun ? 'Would remove' : 'Removed'}</dt>
          <dd>
            {rep.dryRun ? rep.candidates : rep.removed} · {formatBytes(rep.dryRun ? rep.candidateBytes : rep.bytesFreed)}
          </dd>
        </div>
        <div>
          <dt className="text-foreground/70">Grace</dt>
          <dd>{Math.round(rep.graceSeconds / 3600)} h</dd>
        </div>
      </dl>
      {rep.errors && rep.errors.length > 0 && (
        <p className="text-red-700 dark:text-red-300">
          {rep.errors.length} errors, first: {rep.errors[0]}
        </p>
      )}
    </div>
  )

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold">Storage</h2>
          <p className="text-sm text-foreground/70">Where file contents live, how much they use, and reclaiming space from blobs nothing references any more.</p>
        </div>
        <button onClick={load} disabled={loading} className="flex items-center gap-2 px-3 py-2 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-50">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {info && (
        <div className="bg-secondary/40 rounded-lg p-4 flex items-start gap-3">
          <HardDrive size={20} className="text-primary mt-0.5" aria-hidden="true" />
          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm flex-1">
            <div>
              <dt className="text-foreground/70">Backend</dt>
              <dd className="font-mono">{info.backend}</dd>
            </div>
            <div>
              <dt className="text-foreground/70">Blobs</dt>
              <dd>
                {info.blobs.count} · {formatBytes(info.blobs.bytes)}
                {info.usageError && <span className="block text-xs text-red-700">{info.usageError}</span>}
              </dd>
            </div>
            <div>
              <dt className="text-foreground/70">Scheduled collection</dt>
              <dd>
                {describeInterval(info.gc.intervalSeconds)}, grace {Math.round(info.gc.graceSeconds / 3600)} h
              </dd>
            </div>
          </dl>
        </div>
      )}

      <section className="space-y-3" aria-labelledby="gc-heading">
        <h3 id="gc-heading" className="font-medium">
          Garbage collection
        </h3>
        <p className="text-sm text-foreground/70">
          Deleting files, evicting caches and abandoned uploads leave blobs behind. A preview lists what a pass would remove; blobs younger than the grace period are always kept so uploads in
          progress are safe.
        </p>
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-sm flex items-center gap-2">
            Grace
            <select value={grace} onChange={(e) => setGrace(e.target.value)} className="px-3 py-1.5 bg-background border border-input rounded-md text-sm">
              {GRACES.map((g) => (
                <option key={g.value} value={g.value}>
                  {g.label}
                </option>
              ))}
            </select>
          </label>
          <button onClick={runPreview} disabled={busy !== null} className="flex items-center gap-2 px-3 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80 disabled:opacity-60">
            <Search size={16} aria-hidden="true" />
            {busy === 'preview' ? 'Scanning…' : 'Preview'}
          </button>
          <button onClick={() => setConfirm(true)} disabled={busy !== null} className="flex items-center gap-2 px-3 py-2 bg-primary text-primary-foreground rounded-md text-sm hover:bg-primary/90 disabled:opacity-60">
            <Trash2 size={16} aria-hidden="true" />
            {busy === 'run' ? 'Collecting…' : 'Run collection'}
          </button>
        </div>
        {preview && <Report rep={preview} title="Preview" />}
        {info?.gc.last && <Report rep={info.gc.last} title={info.gc.last.dryRun ? 'Last preview' : 'Last collection'} />}
      </section>

      <TrustStorePanel />

      <ConfirmDialog
        open={confirm}
        title="Run garbage collection?"
        message={`Blobs that no repository, package or cache references and that are older than the grace period will be deleted${preview ? ` (preview found ${preview.candidates}, ${formatBytes(preview.candidateBytes)})` : ''}.`}
        confirmLabel="Run collection"
        destructive
        busy={busy === 'run'}
        onConfirm={runCollect}
        onCancel={() => setConfirm(false)}
      />
    </div>
  )
}
