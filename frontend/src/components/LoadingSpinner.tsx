import { Loader2, RefreshCw } from 'lucide-react'
import { useState, useEffect } from 'react'

interface LoadingSpinnerProps {
  size?: 'sm' | 'md' | 'lg' | 'xl'
  color?: 'primary' | 'secondary' | 'accent' | 'default'
  message?: string
  fullscreen?: boolean
  className?: string
}

const sizeClasses = {
  sm: 'w-4 h-4 border-2',
  md: 'w-8 h-8 border-b-2',
  lg: 'w-12 h-12 border-b-3',
  xl: 'w-16 h-16 border-b-4',
}

const colorClasses = {
  primary: 'text-primary border-t-primary',
  secondary: 'text-secondary border-t-secondary',
  accent: 'text-accent border-t-accent',
  default: 'text-foreground border-t-foreground',
}

export function LoadingSpinner({ 
  size = 'md', 
  color = 'default', 
  message,
  fullscreen = false,
  className = ''
}: LoadingSpinnerProps) {
  const [showContent, setShowContent] = useState(true)

  useEffect(() => {
    // Fade out when loading starts
    setShowContent(true)
    const timer = setTimeout(() => setShowContent(false), 300)
    return () => clearTimeout(timer)
  }, [])

  const spinnerClasses = `${sizeClasses[size]} ${colorClasses[color]} rounded-full animate-spin`
  const containerClasses = fullscreen 
    ? 'fixed inset-0 z-50 flex items-center justify-center bg-background/80 backdrop-blur-sm'
    : 'flex items-center justify-center'

  return (
    <div className={`${containerClasses} ${className}`}>
      <div className="flex flex-col items-center gap-4">
        {showContent ? (
          <div className={spinnerClasses} role="status" aria-label="Loading">
            <span className="sr-only">Loading...</span>
          </div>
        ) : (
          <RefreshCw size={sizeClasses[size].split(' ')[0].replace('w-', '').replace('h-', '')} className={`${colorClasses[color]} animate-spin`} />
        )}
        
        {message && (
          <span className="text-sm text-foreground/70 font-medium animate-pulse">{message}</span>
        )}
      </div>
    </div>
  )
}

// Pre-configured loading components
export function LoadingOverlay({ message = 'Loading...' }: { message?: string }) {
  return (
    <LoadingSpinner 
      size="xl" 
      color="primary" 
      message={message} 
      fullscreen={true}
    />
  )
}

export function LoadingButton({ 
  isLoading, 
  children,
  className = '' 
}: { 
  isLoading: boolean 
  children: React.ReactNode
  className?: string 
}) {
  return (
    <button 
      disabled={isLoading}
      className={`
        relative inline-flex items-center justify-center
        disabled:opacity-70 disabled:cursor-not-allowed
        ${className}
      `}
    >
      {isLoading && (
        <div className="absolute inset-0 flex items-center justify-center">
          <Loader2 className="animate-spin" size={20} />
        </div>
      )}
      <span className={isLoading ? 'invisible' : ''}>{children}</span>
    </button>
  )
}

export function LoadingSkeleton({ 
  width = '100%', 
  height = '20px',
  className = '' 
}: { 
  width?: string | number 
  height?: string | number 
  className?: string 
}) {
  return (
    <div 
      className={`animate-pulse bg-secondary rounded ${className}`}
      style={{ width, height }}
    />
  )
}

export function LoadingCardSkeleton() {
  return (
    <div className="bg-card rounded-lg border border-border p-4 space-y-3 animate-pulse">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-lg bg-secondary" />
        <div className="flex-1 space-y-2">
          <LoadingSkeleton width="60%" height="12px" />
          <LoadingSkeleton width="80%" height="16px" />
        </div>
      </div>
    </div>
  )
}
