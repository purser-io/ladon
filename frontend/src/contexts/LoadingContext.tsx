import { createContext, useContext, useState, useCallback, ReactNode } from 'react'

interface LoadingContextType {
  showLoading: (message?: string) => void
  hideLoading: () => void
  isLoading: boolean
  loadingMessage: string
}

const LoadingContext = createContext<LoadingContextType | undefined>(undefined)

/**
 * Tracks in-flight work and shows a slim, non-blocking progress bar under
 * the header. Pages render their own inline loading states; this only
 * signals that something is happening.
 */
export function LoadingProvider({ children }: { children: ReactNode }) {
  const [count, setCount] = useState(0)
  const [message, setMessage] = useState('Loading…')

  const showLoading = useCallback((msg: string = 'Loading…') => {
    setMessage(msg)
    setCount((c) => c + 1)
  }, [])

  const hideLoading = useCallback(() => {
    setCount((c) => Math.max(0, c - 1))
  }, [])

  const isLoading = count > 0

  return (
    <LoadingContext.Provider value={{ showLoading, hideLoading, isLoading, loadingMessage: message }}>
      {children}
      {isLoading && (
        <div
          className="fixed top-16 left-0 right-0 h-0.5 z-40 overflow-hidden bg-primary/20"
          role="progressbar"
          aria-label={message}
          aria-busy="true"
        >
          <div className="h-full w-1/3 bg-primary animate-[loading_1.2s_ease-in-out_infinite]" />
        </div>
      )}
    </LoadingContext.Provider>
  )
}

export function useLoading() {
  const context = useContext(LoadingContext)
  if (context === undefined) {
    throw new Error('useLoading must be used within a LoadingProvider')
  }
  return context
}
