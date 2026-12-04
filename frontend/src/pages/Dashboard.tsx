import { Activity, RefreshCw, HardDrive } from 'lucide-react'
import { Link } from 'react-router-dom'
import StatisticsCard from '../components/StatisticsCard'
import UsageChart from '../components/UsageChart'
import { useMetricsData } from '../hooks/useMetrics'
import { formatBytes, formatNumber } from '../lib/utils'

interface StatisticData {
  label: string
  value: string | number
  trend?: number
  trendLabel?: string
  icon?: 'trendingUp' | 'target' | 'download' | 'upload' | 'users' | 'activity' | 'barChart' | 'file' | 'folder'
  color?: 'blue' | 'green' | 'purple' | 'orange' | 'red' | 'gray'
}

const actionLabels: Record<string, string> = {
  'repo.create': 'created repository',
  'repo.delete': 'deleted repository',
  'repo.update': 'updated repository',
  upload: 'uploaded',
  commit: 'committed to',
  'file.delete': 'deleted file',
  login: 'signed in',
  'user.create': 'created user',
  'user.update': 'updated user',
  'user.delete': 'deleted user',
  'group.create': 'created group',
  'group.update': 'updated group',
  'group.delete': 'deleted group',
  'token.create': 'created API token',
  'token.revoke': 'revoked API token',
  'settings.update': 'changed settings',
}

function ActivityFeed() {
  const { getActivityFeed, formatTime } = useMetricsData()
  const activity = getActivityFeed()

  return (
    <section className="bg-card rounded-lg border border-border overflow-hidden" aria-labelledby="activity-heading">
      <div className="p-5 border-b border-border flex items-center gap-2">
        <Activity size={20} className="text-primary" aria-hidden="true" />
        <h2 id="activity-heading" className="font-semibold">
          Recent activity
        </h2>
      </div>
      {activity.length === 0 ? (
        <p className="p-6 text-sm text-foreground/70">Nothing yet. Uploads, commits and account changes appear here.</p>
      ) : (
        <ul className="divide-y divide-border">
          {activity.map((item) => (
            <li key={item.id} className="px-5 py-3 flex items-start gap-3">
              <span className={`mt-2 w-2 h-2 rounded-full shrink-0 ${item.success === false ? 'bg-red-500' : 'bg-primary'}`} aria-hidden="true" />
              <div className="flex-1 min-w-0 text-sm">
                <p className="truncate">
                  <span className="font-medium">{item.user || 'anonymous'}</span> {actionLabels[item.type] || item.type}{' '}
                  <span className="font-mono text-foreground/80">{item.resource}</span>
                  {item.success === false && <span className="ml-2 text-red-600">failed</span>}
                </p>
                {item.details && <p className="text-xs text-foreground/70 truncate">{item.details}</p>}
              </div>
              <span className="text-xs text-foreground/70 whitespace-nowrap">{formatTime(item.timestamp)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export default function Dashboard() {
  const { metrics, loading, error, refreshMetrics } = useMetricsData()
  const repos = metrics.repositories as typeof metrics.repositories & { models?: number; datasets?: number; spaces?: number; files?: number }
  const storage = metrics.storage as typeof metrics.storage & { blobs?: number; breakdown: { models: number; datasets: number; spaces?: number } }

  const statisticsData: StatisticData[] = [
    { label: 'Repositories', value: repos.total, trendLabel: `${repos.files ?? 0} files`, icon: 'folder', color: 'purple' },
    { label: 'Storage on disk', value: formatBytes(storage.used), trendLabel: `${storage.blobs ?? 0} unique blobs`, icon: 'barChart', color: 'orange' },
    { label: 'Downloads today', value: metrics.downloads.today, trendLabel: `${metrics.downloads.yesterday} yesterday`, icon: 'download', color: 'blue' },
    { label: 'Users', value: metrics.users.total, trendLabel: `${metrics.users.active7Days} active this week`, icon: 'users', color: 'green' },
  ]

  const downloadWindows = [
    { label: 'Today', value: metrics.downloads.today },
    { label: 'Yesterday', value: metrics.downloads.yesterday },
    { label: 'Last 7 days', value: metrics.downloads.last7Days },
    { label: 'Last 30 days', value: metrics.downloads.last30Days },
  ]

  const byType = [
    { label: 'Models', value: repos.models ?? 0 },
    { label: 'Datasets', value: repos.datasets ?? 0 },
    { label: 'Spaces', value: repos.spaces ?? 0 },
  ]

  const logical = storage.total || 0
  const saved = Math.max(0, logical - storage.used)
  const breakdown = [
    { label: 'Models', bytes: storage.breakdown.models || 0, color: 'bg-primary' },
    { label: 'Datasets', bytes: storage.breakdown.datasets || 0, color: 'bg-emerald-500' },
    { label: 'Spaces', bytes: storage.breakdown.spaces || 0, color: 'bg-violet-500' },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground">Dashboard</h1>
          <p className="text-foreground/70">Live figures from this server</p>
        </div>
        <button onClick={() => refreshMetrics()} disabled={loading} className="flex items-center gap-2 px-3 py-2 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-50">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {error && (
        <p role="alert" className="p-4 rounded-md border border-red-300 bg-red-50 text-red-700 dark:bg-red-900/20 dark:text-red-300 text-sm">
          {error}
        </p>
      )}

      <StatisticsCard title="Overview" statistics={statisticsData} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-card rounded-lg border border-border p-5" aria-labelledby="storage-heading">
          <div className="flex items-center gap-2 mb-4">
            <HardDrive size={18} className="text-primary" aria-hidden="true" />
            <h2 id="storage-heading" className="font-semibold">
              Storage
            </h2>
          </div>
          <dl className="grid grid-cols-2 gap-4 mb-5 text-sm">
            <div>
              <dt className="text-foreground/70">On disk</dt>
              <dd className="text-xl font-bold">{formatBytes(storage.used)}</dd>
            </div>
            <div>
              <dt className="text-foreground/70">Saved by deduplication</dt>
              <dd className="text-xl font-bold">{formatBytes(saved)}</dd>
            </div>
          </dl>
          <p className="text-xs text-foreground/70 mb-2">Logical size by repository type ({formatBytes(logical)} total)</p>
          <ul className="space-y-2">
            {breakdown.map((b) => {
              const pct = logical > 0 ? Math.round((b.bytes / logical) * 100) : 0
              return (
                <li key={b.label} className="text-sm">
                  <div className="flex justify-between mb-1">
                    <span>{b.label}</span>
                    <span className="text-foreground/70">
                      {formatBytes(b.bytes)} · {pct}%
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-secondary overflow-hidden" role="presentation">
                    <div className={`h-full ${b.color}`} style={{ width: `${pct}%` }} />
                  </div>
                </li>
              )
            })}
          </ul>
        </section>

        <UsageChart title="Repositories by type" type="bar" data={byType} dataKey="value" categoryKey="label" height={240} showLegend={false} formatValue={formatNumber} />
      </div>

      <UsageChart title="Downloads" type="bar" data={downloadWindows} dataKey="value" categoryKey="label" height={220} showLegend={false} formatValue={formatNumber} />

      <ActivityFeed />

      <p className="text-xs text-foreground/70">
        Need the raw numbers? Prometheus metrics are at <code className="font-mono">/metrics</code>; the audit log is under <Link to="/settings" className="underline">Settings</Link>.
      </p>
    </div>
  )
}
