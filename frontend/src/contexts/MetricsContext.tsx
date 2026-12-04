import { createContext, useContext, useState, useCallback, useEffect } from 'react'
import { API_BASE_URL, authHeaders } from '../services/api'

interface MetricsData {
  downloads: {
    today: number
    yesterday: number
    last7Days: number
    last30Days: number
    total: number
    trend?: number
  }
  repositories: {
    total: number
    public: number
    private: number
    last7Days: number
  }
  storage: {
    total: number
    used: number
    limit?: number
    breakdown: {
      models: number
      packages: number
      datasets: number
      other: number
    }
  }
  users: {
    total: number
    active7Days: number
    active30Days: number
    new7Days: number
  }
  recentActivity: Array<{
    id: string
    type: 'upload' | 'download' | 'create' | 'update' | 'delete'
    user: string
    resource: string
    timestamp: string
    details?: string
    success?: boolean
  }>
}

interface MetricsContextType {
  metrics: MetricsData
  loading: boolean
  error: string | null
  refreshMetrics: () => Promise<void>
  updateMetrics: (newMetrics: Partial<MetricsData>) => void
}

const MetricsContext = createContext<MetricsContextType | undefined>(undefined)

const STORAGE_KEY = 'metrics_data'
const CACHE_DURATION = 60 * 1000 // 1 minute

export const useMetrics = () => {
  const context = useContext(MetricsContext)
  if (!context) {
    throw new Error('useMetrics must be used within a MetricsProvider')
  }
  return context
}

export function MetricsProvider({ children }: { children: React.ReactNode }) {
  const [metrics, setMetrics] = useState<MetricsData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadMetrics = useCallback(async () => {
    setLoading(true)
    setError(null)

    try {
      // Check if we have cached data
      const cached = localStorage.getItem(STORAGE_KEY)
      const cachedData = cached ? JSON.parse(cached) : null
      
      if (cachedData && (Date.now() - cachedData.timestamp < CACHE_DURATION)) {
        setMetrics(cachedData.data)
        setLoading(false)
        return
      }

      const response = await fetch(`${API_BASE_URL}/metrics`, { headers: authHeaders() })
      if (!response.ok) {
        throw new Error(`Metrics request failed with status ${response.status}`)
      }
      const data: MetricsData = await response.json()
      
      // Cache the data
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        data,
        timestamp: Date.now()
      }))
      
      setMetrics(data)
    } catch (err) {
      setError('Failed to load metrics')
      console.error('Metrics loading error:', err)
    } finally {
      setLoading(false)
    }
  }, [])

  const updateMetrics = useCallback((newMetrics: Partial<MetricsData>) => {
    setMetrics(prev => prev ? { ...prev, ...newMetrics } : null)
  }, [])

  useEffect(() => {
    loadMetrics()
  }, [loadMetrics])

  return (
    <MetricsContext.Provider value={{
      metrics: metrics || {
        downloads: { today: 0, yesterday: 0, last7Days: 0, last30Days: 0, total: 0 },
        repositories: { total: 0, public: 0, private: 0, last7Days: 0 },
        storage: { total: 0, used: 0, breakdown: { models: 0, packages: 0, datasets: 0, other: 0 } },
        users: { total: 0, active7Days: 0, active30Days: 0, new7Days: 0 },
        recentActivity: []
      },
      loading,
      error,
      refreshMetrics: loadMetrics,
      updateMetrics
    }}>
      {children}
    </MetricsContext.Provider>
  )
}
