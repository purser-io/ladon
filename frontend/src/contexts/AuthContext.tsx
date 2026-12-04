import { createContext, useContext, useState, useEffect, ReactNode } from 'react'

interface User {
  id: string
  username: string
  email: string
  avatarUrl?: string
  isPro?: boolean
  isAdmin: boolean
  scopes: string[]
}

interface AuthContextType {
  user: User | null
  isAuthenticated: boolean
  login: (username: string, password: string) => Promise<void>
  loginWithToken: (token: string) => Promise<void>
  logout: () => void
  refreshToken: () => Promise<boolean>
}

const BACKEND_URL: string = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:8080'

const AuthContext = createContext<AuthContextType | undefined>(undefined)

const TOKEN_KEY = 'auth_token'
const USER_KEY = 'auth_user'
const EXPIRY_KEY = 'auth_expiry'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  const [isLoading, setIsLoading] = useState(true)
  const [refreshTimeout, setRefreshTimeout] = useState<NodeJS.Timeout | null>(null)

  const parseToken = (token: string) => {
    try {
      const parts = token.split('.')
      if (parts.length !== 3) return null
      const payload = JSON.parse(atob(parts[1]))
      return payload
    } catch {
      return null
    }
  }

  const getTokenExpiry = (token: string): number | null => {
    const payload = parseToken(token)
    if (!payload || !payload.exp) return null
    return payload.exp * 1000
  }

  const saveAuthState = (token: string, userData: User) => {
    const expiry = getTokenExpiry(token)
    localStorage.setItem(TOKEN_KEY, token)
    localStorage.setItem(USER_KEY, JSON.stringify(userData))
    if (expiry) {
      localStorage.setItem(EXPIRY_KEY, expiry.toString())
    }
  }

  const loadAuthState = () => {
    const storedToken = localStorage.getItem(TOKEN_KEY)
    const storedUser = localStorage.getItem(USER_KEY)
    const storedExpiry = localStorage.getItem(EXPIRY_KEY)

    if (storedToken && storedUser) {
      const expiry = storedExpiry ? parseInt(storedExpiry, 10) : null
      const now = Date.now()

      if (expiry && expiry < now + 5 * 60 * 1000) {
        localStorage.removeItem(TOKEN_KEY)
        localStorage.removeItem(USER_KEY)
        localStorage.removeItem(EXPIRY_KEY)
        return false
      }

      try {
        const userData: User = JSON.parse(storedUser)
        setUser(userData)
        setIsAuthenticated(true)
        return true
      } catch {
        localStorage.removeItem(TOKEN_KEY)
        localStorage.removeItem(USER_KEY)
        localStorage.removeItem(EXPIRY_KEY)
        return false
      }
    }
    return false
  }

  const setupAutoRefresh = (token: string) => {
    const expiry = getTokenExpiry(token)
    if (!expiry) return

    const now = Date.now()
    const timeUntilRefresh = expiry - now - 5 * 60 * 1000

    if (timeUntilRefresh > 0) {
      const timeout = setTimeout(async () => {
        await refreshToken()
      }, timeUntilRefresh)
      setRefreshTimeout(timeout)
    }
  }

  const cleanupAutoRefresh = () => {
    if (refreshTimeout) {
      clearTimeout(refreshTimeout)
      setRefreshTimeout(null)
    }
  }

  const fetchUserInfo = async (token: string): Promise<User> => {
    const response = await fetch(`${BACKEND_URL}/api/whoami-v2`, {
      headers: {
        Authorization: `Bearer ${token}`,
      },
    })

    if (!response.ok) {
      throw new Error('Failed to fetch user info')
    }

    const data = await response.json()
    return {
      id: data.userId || data.username,
      username: data.username,
      email: data.email,
      avatarUrl: data.avatarUrl,
      isPro: data.isPro,
      isAdmin: data.is_admin ?? false,
      scopes: data.scopes || data.permissions || ['read'],
    }
  }

  const login = async (username: string, password: string) => {
    try {
      const response = await fetch(`${BACKEND_URL}/api/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username, password }),
      })

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}))
        throw new Error(errorData.error || 'Invalid credentials')
      }

      const data = await response.json()
      const user: User = {
        id: data.username,
        username: data.username,
        email: data.user?.email || '',
        isAdmin: data.is_admin ?? false,
        scopes: data.scopes || ['read'],
      }

      saveAuthState(data.token, user)
      setUser(user)
      setIsAuthenticated(true)
      setupAutoRefresh(data.token)

    } catch (error) {
      localStorage.removeItem(TOKEN_KEY)
      localStorage.removeItem(USER_KEY)
      localStorage.removeItem(EXPIRY_KEY)
      throw error
    }
  }

  const loginWithToken = async (token: string) => {
    const userInfo = await fetchUserInfo(token)
    saveAuthState(token, userInfo)
    setUser(userInfo)
    setIsAuthenticated(true)
    setupAutoRefresh(token)
  }

  /** The SSO callback redirects back with the session token in the URL fragment. */
  const consumeSSOToken = (): string | null => {
    const hash = window.location.hash.startsWith('#') ? window.location.hash.slice(1) : ''
    if (!hash.includes('sso_token=')) return null
    const params = new URLSearchParams(hash)
    const token = params.get('sso_token')
    window.history.replaceState(null, '', window.location.pathname + window.location.search)
    return token
  }

  const logout = () => {
    localStorage.removeItem(TOKEN_KEY)
    localStorage.removeItem(USER_KEY)
    localStorage.removeItem(EXPIRY_KEY)
    setUser(null)
    setIsAuthenticated(false)
    cleanupAutoRefresh()
  }

  const refreshToken = async (): Promise<boolean> => {
    const storedToken = localStorage.getItem(TOKEN_KEY)
    const storedUser = localStorage.getItem(USER_KEY)

    if (!storedToken || !storedUser) {
      logout()
      return false
    }

    try {
      const userData: User = JSON.parse(storedUser)
      const response = await fetch(`${BACKEND_URL}/api/whoami-v2`, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${storedToken}`,
        },
      })

      if (!response.ok) {
        throw new Error('Failed to refresh token')
      }

      const data = await response.json()
      const updatedUser: User = {
        ...userData,
        scopes: data.permissions || data.scopes || ['read'],
      }

      saveAuthState(storedToken, updatedUser)
      setUser(updatedUser)
      setupAutoRefresh(storedToken)
      return true

    } catch (error) {
      logout()
      return false
    }
  }

  useEffect(() => {
    const restoreAuth = async () => {
      const ssoToken = consumeSSOToken()
      if (ssoToken) {
        try {
          await loginWithToken(ssoToken)
        } catch {
          logout()
        }
        setIsLoading(false)
        return
      }
      const restored = loadAuthState()
      if (restored) {
        try {
          const storedToken = localStorage.getItem(TOKEN_KEY)
          if (storedToken) {
            const userInfo = await fetchUserInfo(storedToken)
            saveAuthState(storedToken, userInfo)
            setUser(userInfo)
          }
        } catch {
          logout()
        }
      }
      setIsLoading(false)
    }

    restoreAuth()

    return () => {
      cleanupAutoRefresh()
    }
  }, [])

  useEffect(() => {
    if (!isAuthenticated) return

    const checkExpiry = setInterval(() => {
      const storedExpiry = localStorage.getItem(EXPIRY_KEY)
      if (storedExpiry) {
        const expiry = parseInt(storedExpiry, 10)
        const now = Date.now()
        if (expiry < now) {
          logout()
        }
      }
    }, 60000)

    return () => clearInterval(checkExpiry)
  }, [isAuthenticated])

  const value: AuthContextType = {
    user,
    isAuthenticated,
    login,
    loginWithToken,
    logout,
    refreshToken,
  }

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary"></div>
      </div>
    )
  }

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}
