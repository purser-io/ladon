import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { Eye, EyeOff, Loader, LogIn } from 'lucide-react'
import BrandMark from '../components/BrandMark'
import { useBranding } from '../contexts/BrandingContext'
import { oidcAPI, OidcStatus } from '../services/api'

export default function Login() {
  const { login } = useAuth()
  const { branding, backdropSrc } = useBranding()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [sso, setSso] = useState<OidcStatus | null>(null)
  const [showPasswordForm, setShowPasswordForm] = useState(false)

  useEffect(() => {
    // An SSO failure comes back as ?sso_error=...; show it once and clean the URL.
    const params = new URLSearchParams(window.location.search)
    const ssoError = params.get('sso_error')
    if (ssoError) {
      setError(ssoError)
      params.delete('sso_error')
      const qs = params.toString()
      window.history.replaceState(null, '', window.location.pathname + (qs ? `?${qs}` : ''))
    }
    oidcAPI.status().then((res) => {
      if (res.data) setSso(res.data)
      else setSso({ enabled: false, provider: '', displayName: '', allowPasswordLogin: true, loginUrl: '' })
    })
  }, [])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (err) {
      setError(err instanceof Error && err.message ? err.message : 'Invalid username or password')
    } finally {
      setLoading(false)
    }
  }

  const ssoEnabled = !!sso?.enabled
  const passwordVisible = !sso || sso.allowPasswordLogin || showPasswordForm
  const returnTo = window.location.origin + window.location.pathname

  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      {backdropSrc && <div className="app-backdrop login-backdrop" aria-hidden="true" />}
      <div className="w-full max-w-md space-y-8">
        <div className="text-center">
          <div className="mx-auto mb-5 flex justify-center">
            <BrandMark size={56} />
          </div>
          <h1 className="text-2xl font-bold tracking-tight">Sign in to {branding.instanceName}</h1>
          <p className="mt-2 text-foreground/70 text-sm">{branding.tagline || (ssoEnabled ? 'Use your organisation account' : 'Use the account an administrator created for you')}</p>
        </div>

        <div className="bg-card rounded-xl border border-border p-8 shadow-sm space-y-5">
          {error && (
            <div role="alert" className="p-3 bg-red-50 border border-red-200 rounded-lg text-red-700 text-sm dark:bg-red-900/20 dark:border-red-800 dark:text-red-300">
              {error}
            </div>
          )}

          {ssoEnabled && (
            <a
              href={oidcAPI.loginUrl(returnTo)}
              className="w-full py-2.5 bg-primary text-primary-foreground rounded-md font-medium hover:bg-primary/90 transition-colors flex items-center justify-center gap-2"
            >
              <LogIn size={18} aria-hidden="true" />
              {sso?.displayName || 'Single sign-on'}
            </a>
          )}

          {ssoEnabled && passwordVisible && (
            <div className="flex items-center gap-3 text-xs text-foreground/60" aria-hidden="true">
              <span className="h-px flex-1 bg-border" />
              or with a local account
              <span className="h-px flex-1 bg-border" />
            </div>
          )}

          {passwordVisible ? (
            <form onSubmit={handleSubmit} className="space-y-5" noValidate>
              <div className="space-y-2">
                <label htmlFor="login-username" className="text-sm font-medium">
                  Username
                </label>
                <input
                  id="login-username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full px-4 py-2.5 bg-secondary border border-input rounded-md focus:outline-none focus:ring-2 focus:ring-ring focus:border-transparent"
                  required
                />
              </div>

              <div className="space-y-2">
                <label htmlFor="login-password" className="text-sm font-medium">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="login-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full pl-4 pr-10 py-2.5 bg-secondary border border-input rounded-md focus:outline-none focus:ring-2 focus:ring-ring focus:border-transparent"
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-foreground/70 hover:text-foreground"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    aria-pressed={showPassword}
                  >
                    {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || !username || !password}
                className={`w-full py-2.5 rounded-md font-medium transition-colors flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed ${
                  ssoEnabled ? 'border border-border hover:bg-secondary' : 'bg-primary text-primary-foreground hover:bg-primary/90'
                }`}
              >
                {loading ? (
                  <>
                    <Loader className="animate-spin" size={18} aria-hidden="true" />
                    Signing in…
                  </>
                ) : (
                  'Sign in'
                )}
              </button>
              {sso && !sso.allowPasswordLogin && <p className="text-xs text-foreground/60 text-center">Password sign-in is limited to administrators.</p>}
            </form>
          ) : (
            <button type="button" onClick={() => setShowPasswordForm(true)} className="w-full text-xs text-foreground/60 hover:text-foreground underline-offset-2 hover:underline">
              Administrator? Sign in with a password
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
