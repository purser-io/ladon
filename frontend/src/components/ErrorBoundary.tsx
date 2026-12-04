import { ReactNode, Component, ErrorInfo } from 'react'
import { AlertTriangle, RefreshCw, ArrowLeft } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useToast } from '../contexts/ToastContext'

interface ErrorBoundaryProps {
  children: ReactNode
  fallback?: ReactNode
}

interface ErrorBoundaryState {
  hasError: boolean
  error: Error | null
  errorInfo: ErrorInfo | null
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props)
    this.state = {
      hasError: false,
      error: null,
      errorInfo: null
    }
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      error,
      errorInfo: null
    }
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    this.setState({ error, errorInfo })
    
    // Log error to console
    console.error('ErrorBoundary caught an error:', error, errorInfo)
    
    // Log error to error reporting service (if available)
    this.logErrorToService(error, errorInfo)
  }

  logErrorToService(error: Error, errorInfo: ErrorInfo): void {
    // In production, send to error reporting service like Sentry
    // For now, just log to console
    console.error('Error Report:', {
      message: error.message,
      stack: error.stack,
      componentStack: errorInfo.componentStack,
      timestamp: new Date().toISOString()
    })
  }

  handleReset = (): void => {
    this.setState({
      hasError: false,
      error: null,
      errorInfo: null
    })
  }

  render() {
    if (this.state.hasError) {
      // You can render any custom fallback UI
      if (this.props.fallback) {
        return this.props.fallback
      }
      
      return (
        <div className="min-h-screen flex items-center justify-center bg-background p-4">
          <div className="max-w-2xl w-full bg-card rounded-xl border border-border shadow-xl overflow-hidden">
            <div className="p-6 border-b border-border bg-secondary/30">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-lg bg-red-100 dark:bg-red-900/20">
                  <AlertTriangle className="text-red-600 dark:text-red-400" size={28} />
                </div>
                <div>
                  <h1 className="text-2xl font-bold text-foreground">Something went wrong</h1>
                  <p className="text-sm text-foreground/60">We encountered an unexpected error</p>
                </div>
              </div>
            </div>
            
            <div className="p-6 space-y-6">
              {/* Error Details */}
              <div className="bg-red-50 dark:bg-red-900/10 rounded-lg p-4 border border-red-200 dark:border-red-900/30">
                <h3 className="text-sm font-semibold text-red-800 dark:text-red-300 mb-2 flex items-center gap-2">
                  <span className="text-red-900 dark:text-red-200">⚠</span>
                  Error Details
                </h3>
                <div className="text-sm text-red-700 dark:text-red-400 font-mono break-all">
                  <p className="mb-2">
                    <strong className="text-red-900 dark:text-red-200">Message:</strong> {this.state.error?.message || 'Unknown error'}
                  </p>
                  <p className="mb-2">
                    <strong className="text-red-900 dark:text-red-200">Component:</strong>
                    <pre className="mt-1 p-2 bg-red-100 dark:bg-red-900/20 rounded overflow-auto max-h-20 text-xs">
                      {this.state.errorInfo?.componentStack}
                    </pre>
                  </p>
                  {this.state.error?.stack && (
                    <div className="mt-2">
                      <strong className="text-red-900 dark:text-red-200">Stack:</strong>
                      <pre className="mt-1 p-2 bg-red-100 dark:bg-red-900/20 rounded overflow-auto max-h-32 text-xs">
                        {this.state.error.stack}
                      </pre>
                    </div>
                  )}
                </div>
              </div>

              {/* Suggested Actions */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-foreground">Try the following:</h3>
                <div className="space-y-2">
                  <button
                    onClick={this.handleReset}
                    className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-lg hover:bg-primary/90 transition-colors"
                  >
                    <RefreshCw size={16} />
                    Try Again
                  </button>
                  <Link
                    to="/"
                    className="flex items-center gap-2 px-4 py-2 bg-secondary text-foreground rounded-lg hover:bg-secondary/80 transition-colors"
                  >
                    <ArrowLeft size={16} />
                    Go to Homepage
                  </Link>
                </div>
              </div>
            </div>
            
            <div className="p-4 border-t border-border bg-secondary/30 text-center">
              <p className="text-xs text-foreground/60">
                If the problem persists, please contact support with the error ID: 
                <span className="font-mono ml-1 text-foreground/60">ERR-{Math.random().toString(36).substring(2, 10).toUpperCase()}</span>
              </p>
            </div>
          </div>
        </div>
      )
    }

    return this.props.children
  }
}

// Hook for error handling in functional components
export function useErrorHandler() {
  const { showToast } = useToast()

  const handleError = (error: Error | string, options: { toast?: boolean } = {}) => {
    const message = typeof error === 'string' ? error : error.message

    // Surface failures by default; callers opt out with { toast: false }.
    if (options.toast !== false) {
      showToast(message, 'error')
    }
    
    console.error('Handled error:', error)
    return message
  }

  const handleWarning = (message: string) => {
    showToast(message, 'warning')
    console.warn('Warning:', message)
  }

  return { handleError, handleWarning }
}
