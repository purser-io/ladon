import { createContext, useContext, useState, useCallback, useRef, ReactNode } from 'react'
import { CheckCircle2, AlertCircle, Info, AlertTriangle, X } from 'lucide-react'

type ToastType = 'success' | 'error' | 'info' | 'warning'

interface Toast {
  id: string
  message: string
  type: ToastType
}

interface ToastContextType {
  toasts: Toast[]
  showToast: (message: string, type?: ToastType) => void
  removeToast: (id: string) => void
}

const ToastContext = createContext<ToastContextType | undefined>(undefined)

// Solid backgrounds chosen for >= 4.5:1 contrast with white text.
const styles: Record<ToastType, { className: string; Icon: typeof Info }> = {
  success: { className: 'bg-green-700 text-white', Icon: CheckCircle2 },
  error: { className: 'bg-red-600 text-white', Icon: AlertCircle },
  info: { className: 'bg-blue-600 text-white', Icon: Info },
  warning: { className: 'bg-amber-700 text-white', Icon: AlertTriangle },
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const recent = useRef<Map<string, number>>(new Map())

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }, [])

  const showToast = useCallback(
    (message: string, type: ToastType = 'info') => {
      // Collapse identical messages fired within two seconds (double effects, retries).
      const key = `${type}:${message}`
      const last = recent.current.get(key) || 0
      if (Date.now() - last < 2000) return
      recent.current.set(key, Date.now())

      const id = Math.random().toString(36).slice(2, 9)
      setToasts((prev) => [...prev.slice(-3), { id, message, type }])
      setTimeout(() => removeToast(id), type === 'error' ? 8000 : 4000)
    },
    [removeToast]
  )

  return (
    <ToastContext.Provider value={{ toasts, showToast, removeToast }}>
      {children}
      <div
        className="fixed bottom-4 left-4 right-4 sm:left-auto sm:w-96 z-[60] flex flex-col gap-2 pointer-events-none"
        aria-live="polite"
        aria-atomic="false"
      >
        {toasts.map((toast) => {
          const { className, Icon } = styles[toast.type]
          return (
            <div
              key={toast.id}
              role={toast.type === 'error' ? 'alert' : 'status'}
              className={`pointer-events-auto px-4 py-3 rounded-lg shadow-lg flex items-start gap-3 ${className}`}
            >
              <Icon size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span className="flex-1 text-sm">{toast.message}</span>
              <button
                onClick={() => removeToast(toast.id)}
                className="opacity-80 hover:opacity-100 rounded"
                aria-label="Dismiss notification"
              >
                <X size={16} />
              </button>
            </div>
          )
        })}
      </div>
    </ToastContext.Provider>
  )
}

export function useToast() {
  const context = useContext(ToastContext)
  if (context === undefined) {
    throw new Error('useToast must be used within a ToastProvider')
  }
  return context
}
