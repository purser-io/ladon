import { useCallback } from 'react'
import { useMetrics } from '../contexts/MetricsContext'

export const useMetricsData = () => {
  const { metrics, loading, error, refreshMetrics, updateMetrics } = useMetrics()

  // Format storage for display
  const formatStorage = useCallback((bytes: number): string => {
    if (bytes >= 1024 * 1024 * 1024 * 1024) {
      return (bytes / (1024 * 1024 * 1024 * 1024)).toFixed(2) + ' TB'
    }
    if (bytes >= 1024 * 1024 * 1024) {
      return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GB'
    }
    if (bytes >= 1024 * 1024) {
      return (bytes / (1024 * 1024)).toFixed(2) + ' MB'
    }
    return bytes + ' B'
  }, [])

  // Format number with commas
  const formatNumber = useCallback((num: number): string => {
    return new Intl.NumberFormat('en-US').format(num)
  }, [])

  // Get download trend
  const getDownloadTrend = useCallback(() => {
    if (!metrics?.downloads) return null
    const { today, yesterday } = metrics.downloads
    if (yesterday === 0) return 0
    return Math.round(((today - yesterday) / yesterday) * 100)
  }, [metrics?.downloads])

  // Get storage breakdown
  const getStorageBreakdown = useCallback(() => {
    if (!metrics?.storage) return []
    
    const { breakdown } = metrics.storage
    
    return [
      { type: 'models', label: 'Models', value: breakdown.models || 0, color: '#3b82f6' },
      { type: 'packages', label: 'Packages', value: breakdown.packages || 0, color: '#8b5cf6' },
      { type: 'datasets', label: 'Datasets', value: breakdown.datasets || 0, color: '#10b981' },
      { type: 'other', label: 'Other', value: breakdown.other || 0, color: '#6b7280' }
    ]
  }, [metrics?.storage])

  // Get recent activity feed
  const getActivityFeed = useCallback(() => {
    if (!metrics?.recentActivity) return []
    return metrics.recentActivity.slice(0, 5)
  }, [metrics?.recentActivity])

  // Calculate repository statistics
  const getRepositoryStats = useCallback(() => {
    if (!metrics?.repositories) return { public: 0, private: 0, total: 0 }
    const { public: pub, private: priv, total } = metrics.repositories
    return { public: pub, private: priv, total }
  }, [metrics?.repositories])

  // Format timestamp
  const formatTime = useCallback((isoString: string): string => {
    const date = new Date(isoString)
    const now = new Date()
    const diff = now.getTime() - date.getTime()
    
    const minutes = Math.floor(diff / 60000)
    const hours = Math.floor(diff / 3600000)
    const days = Math.floor(diff / 86400000)
    
    if (minutes < 1) return 'just now'
    if (minutes < 60) return `${minutes}m ago`
    if (hours < 24) return `${hours}h ago`
    if (days < 7) return `${days}d ago`
    return date.toLocaleDateString()
  }, [])

  return {
    metrics,
    loading,
    error,
    refreshMetrics,
    updateMetrics,
    formatStorage,
    formatNumber,
    getDownloadTrend,
    getStorageBreakdown,
    getActivityFeed,
    getRepositoryStats,
    formatTime,
    
    // Convenience properties
    downloads: metrics?.downloads || null,
    repositories: metrics?.repositories || null,
    storage: metrics?.storage || null,
    users: metrics?.users || null
  }
}
