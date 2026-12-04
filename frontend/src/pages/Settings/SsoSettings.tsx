import { useEffect, useState } from 'react'
import { Copy, Check, Plug, Save, ShieldCheck, AlertTriangle } from 'lucide-react'
import { oidcAPI, OidcConfig, OidcTestResult } from '../../services/api'
import { useErrorHandler } from '../../components/ErrorBoundary'
import { useToast } from '../../contexts/ToastContext'

type Provider = OidcConfig['provider']

const PRESETS: Record<Provider, { name: string; issuerHint: string; issuerExample: string; notes: string[] }> = {
  keycloak: {
    name: 'Keycloak',
    issuerHint: 'Realm URL',
    issuerExample: 'https://keycloak.example.com/realms/myrealm',
    notes: [
      'Create a confidential OpenID Connect client with Standard flow enabled and add the redirect URI shown below.',
      'For group mapping, add a "Group Membership" mapper to the client (claim name "groups"); or set the groups claim to realm_access.roles to map realm roles instead.',
    ],
  },
  authentik: {
    name: 'Authentik',
    issuerHint: 'Provider issuer URL',
    issuerExample: 'https://authentik.example.com/application/o/ladon/',
    notes: [
      'Create an OAuth2/OpenID provider (confidential client, authorization code flow) and an application bound to it. The issuer is the provider\'s "OpenID Configuration Issuer".',
      'Authentik includes a "groups" claim with the default profile scope, so group mapping works out of the box.',
    ],
  },
  generic: {
    name: 'Generic OpenID Connect',
    issuerHint: 'Issuer URL',
    issuerExample: 'https://idp.example.com',
    notes: ['The issuer must serve /.well-known/openid-configuration. Authorization code flow with PKCE is used; the client secret is optional for public clients.'],
  },
}

const defaults: OidcConfig = {
  enabled: false,
  provider: 'keycloak',
  displayName: '',
  issuerUrl: '',
  clientId: '',
  clientSecret: '',
  scopes: 'openid profile email',
  uiUrl: '',
  usernameClaim: 'preferred_username',
  emailClaim: 'email',
  groupsClaim: 'groups',
  adminGroups: [],
  defaultGroups: [],
  syncGroups: false,
  autoCreateUsers: true,
  allowPasswordLogin: true,
  insecureSkipVerify: false,
}

function listToText(list: string[]) {
  return (list || []).join(', ')
}
function textToList(text: string) {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export default function SsoSettings() {
  const { handleError } = useErrorHandler()
  const { showToast } = useToast()
  const [form, setForm] = useState<OidcConfig>(defaults)
  const [saved, setSaved] = useState<OidcConfig | null>(null)
  const [adminGroupsText, setAdminGroupsText] = useState('')
  const [defaultGroupsText, setDefaultGroupsText] = useState('')
  const [busy, setBusy] = useState<'save' | 'test' | null>(null)
  const [test, setTest] = useState<OidcTestResult | null>(null)
  const [copied, setCopied] = useState(false)
  const [advanced, setAdvanced] = useState(false)

  useEffect(() => {
    oidcAPI.get().then((res) => {
      if (res.error) {
        handleError(res.error)
        return
      }
      if (res.data) {
        setSaved(res.data)
        setForm({ ...defaults, ...res.data, clientSecret: '' })
        setAdminGroupsText(listToText(res.data.adminGroups))
        setDefaultGroupsText(listToText(res.data.defaultGroups))
        if (res.data.usernameClaim !== 'preferred_username' || res.data.groupsClaim !== 'groups' || res.data.emailClaim !== 'email' || res.data.insecureSkipVerify) setAdvanced(true)
      }
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const payload = (): Partial<OidcConfig> => {
    const p: Partial<OidcConfig> = { ...form, adminGroups: textToList(adminGroupsText), defaultGroups: textToList(defaultGroupsText) }
    if (!p.clientSecret) delete p.clientSecret
    delete p.redirectUri
    delete p.label
    delete p.clientSecretSet
    delete p.updatedAt
    return p
  }

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy('save')
    const res = await oidcAPI.update(payload())
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setSaved(res.data!)
    setForm({ ...defaults, ...res.data!, clientSecret: '' })
    showToast(res.data!.enabled ? 'Single sign-on saved and enabled' : 'Single sign-on saved (disabled)', 'success')
  }

  const runTest = async () => {
    setBusy('test')
    setTest(null)
    const res = await oidcAPI.test(payload())
    setBusy(null)
    if (res.error) {
      handleError(res.error)
      return
    }
    setTest(res.data!)
  }

  const copyRedirect = async () => {
    if (!saved?.redirectUri) return
    try {
      await navigator.clipboard.writeText(saved.redirectUri)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      showToast('Copy failed; select the text instead', 'error')
    }
  }

  const preset = PRESETS[form.provider] || PRESETS.generic
  const inputClass = 'w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring'
  const set = <K extends keyof OidcConfig>(key: K, value: OidcConfig[K]) => setForm((f) => ({ ...f, [key]: value }))

  return (
    <form onSubmit={save} className="space-y-8" noValidate>
      <div>
        <h2 className="text-lg font-semibold">Single sign-on</h2>
        <p className="text-sm text-foreground/70">
          Let users sign in through an OpenID Connect identity provider. Accounts are created on first login and groups can be mirrored from the provider.
          {saved?.enabled ? (
            <span className="ml-2 inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300">
              <ShieldCheck size={12} aria-hidden="true" /> enabled
            </span>
          ) : (
            <span className="ml-2 px-2 py-0.5 rounded text-xs bg-secondary">disabled</span>
          )}
        </p>
      </div>

      <fieldset className="space-y-3">
        <legend className="font-medium text-sm">Provider</legend>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label="Identity provider">
          {(Object.keys(PRESETS) as Provider[]).map((p) => (
            <button
              key={p}
              type="button"
              role="radio"
              aria-checked={form.provider === p}
              onClick={() => set('provider', p)}
              className={`text-left px-4 py-3 rounded-lg border transition-colors ${form.provider === p ? 'border-primary bg-primary/5 ring-1 ring-primary' : 'border-border hover:bg-secondary/50'}`}
            >
              <span className="font-medium block">{PRESETS[p].name}</span>
              <span className="text-xs text-foreground/70">{p === 'generic' ? 'Any compliant IdP' : 'Preset'}</span>
            </button>
          ))}
        </div>
        <ul className="text-xs text-foreground/70 list-disc pl-5 space-y-1">
          {preset.notes.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      </fieldset>

      <div className="rounded-lg border border-border p-4 space-y-2 text-sm">
        <p className="font-medium">Redirect URI to register at the provider</p>
        <div className="flex items-center gap-2">
          <code className="font-mono text-xs flex-1 break-all bg-secondary px-2 py-1.5 rounded">{saved?.redirectUri || '…'}</code>
          <button type="button" onClick={copyRedirect} className="p-2 rounded-md text-foreground/70 hover:text-foreground hover:bg-secondary" aria-label="Copy redirect URI">
            {copied ? <Check size={16} /> : <Copy size={16} />}
          </button>
        </div>
        <p className="text-xs text-foreground/70">Derived from HF_PUBLIC_URL (or the request host). Behind a proxy, set HF_PUBLIC_URL so the provider receives the public address.</p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <label className="text-sm sm:col-span-2">
          {preset.issuerHint}
          <input value={form.issuerUrl} onChange={(e) => set('issuerUrl', e.target.value)} className={`${inputClass} mt-1 font-mono`} placeholder={preset.issuerExample} required />
        </label>
        <label className="text-sm">
          Client ID
          <input value={form.clientId} onChange={(e) => set('clientId', e.target.value)} className={`${inputClass} mt-1 font-mono`} required />
        </label>
        <label className="text-sm">
          Client secret {saved?.clientSecretSet && <span className="text-foreground/70">(blank keeps the current one)</span>}
          <input type="password" autoComplete="new-password" value={form.clientSecret || ''} onChange={(e) => set('clientSecret', e.target.value)} className={`${inputClass} mt-1`} />
        </label>
        <label className="text-sm">
          Button label <span className="text-foreground/70">(optional)</span>
          <input value={form.displayName} onChange={(e) => set('displayName', e.target.value)} className={`${inputClass} mt-1`} placeholder={`Sign in with ${preset.name === 'Generic OpenID Connect' ? 'SSO' : preset.name}`} />
        </label>
        <label className="text-sm">
          Web UI URL <span className="text-foreground/70">(optional)</span>
          <input value={form.uiUrl} onChange={(e) => set('uiUrl', e.target.value)} className={`${inputClass} mt-1 font-mono`} placeholder={window.location.origin} />
          <span className="block text-xs text-foreground/70 mt-1">Where users land after signing in. Leave empty when the UI is served from this server.</span>
        </label>
      </div>

      <fieldset className="space-y-4">
        <legend className="font-medium text-sm">Accounts and groups</legend>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="text-sm">
            Administrator groups
            <input value={adminGroupsText} onChange={(e) => setAdminGroupsText(e.target.value)} className={`${inputClass} mt-1`} placeholder="ladon-admins, platform" />
            <span className="block text-xs text-foreground/70 mt-1">Members of any of these provider groups become administrators; everyone else loses the flag on login. Leave empty to manage admins locally.</span>
          </label>
          <label className="text-sm">
            Default local groups
            <input value={defaultGroupsText} onChange={(e) => setDefaultGroupsText(e.target.value)} className={`${inputClass} mt-1`} placeholder="everyone" />
            <span className="block text-xs text-foreground/70 mt-1">Local groups every SSO user is added to.</span>
          </label>
        </div>
        <div className="flex flex-col gap-2 text-sm">
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={form.syncGroups} onChange={(e) => set('syncGroups', e.target.checked)} />
            <span>
              Mirror provider groups
              <span className="block text-xs text-foreground/70">On every login the user's local groups are replaced by the provider's groups (missing local groups are created). Off: provider groups are only added when a local group of the same name exists.</span>
            </span>
          </label>
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={form.autoCreateUsers} onChange={(e) => set('autoCreateUsers', e.target.checked)} />
            <span>
              Create accounts on first login
              <span className="block text-xs text-foreground/70">Off: only users that already exist locally can sign in through the provider.</span>
            </span>
          </label>
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={form.allowPasswordLogin} onChange={(e) => set('allowPasswordLogin', e.target.checked)} />
            <span>
              Keep password sign-in for everyone
              <span className="block text-xs text-foreground/70">Off: the login page only offers single sign-on. Administrators can still sign in with a password as a fallback.</span>
            </span>
          </label>
        </div>
      </fieldset>

      <div>
        <button type="button" onClick={() => setAdvanced(!advanced)} className="text-sm text-primary hover:underline" aria-expanded={advanced}>
          {advanced ? 'Hide' : 'Show'} advanced claim mapping
        </button>
        {advanced && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mt-3">
            <label className="text-sm">
              Scopes
              <input value={form.scopes} onChange={(e) => set('scopes', e.target.value)} className={`${inputClass} mt-1 font-mono`} />
            </label>
            <label className="text-sm">
              Username claim
              <input value={form.usernameClaim} onChange={(e) => set('usernameClaim', e.target.value)} className={`${inputClass} mt-1 font-mono`} />
            </label>
            <label className="text-sm">
              Email claim
              <input value={form.emailClaim} onChange={(e) => set('emailClaim', e.target.value)} className={`${inputClass} mt-1 font-mono`} />
            </label>
            <label className="text-sm">
              Groups claim <span className="text-foreground/70">(dotted path allowed)</span>
              <input value={form.groupsClaim} onChange={(e) => set('groupsClaim', e.target.value)} className={`${inputClass} mt-1 font-mono`} placeholder="groups or realm_access.roles" />
            </label>
            <label className="flex items-start gap-2 text-sm sm:col-span-2">
              <input type="checkbox" className="mt-1" checked={form.insecureSkipVerify} onChange={(e) => set('insecureSkipVerify', e.target.checked)} />
              <span>
                Skip TLS certificate verification towards the provider
                <span className="block text-xs text-amber-700 dark:text-amber-300">Only for labs with self-signed certificates.</span>
              </span>
            </label>
          </div>
        )}
      </div>

      {test && (
        <div className={`rounded-lg border p-4 text-sm space-y-2 ${test.ok ? 'border-green-300 bg-green-50 dark:bg-green-900/20 dark:border-green-800' : 'border-red-300 bg-red-50 dark:bg-red-900/20 dark:border-red-800'}`} role="status">
          {test.ok ? (
            <>
              <p className="font-medium text-green-800 dark:text-green-300">Provider reachable</p>
              <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-foreground/70">Issuer</dt>
                <dd className="font-mono break-all">{test.issuer}</dd>
                <dt className="text-foreground/70">Authorize</dt>
                <dd className="font-mono break-all">{test.authorizationEndpoint}</dd>
                <dt className="text-foreground/70">Token</dt>
                <dd className="font-mono break-all">{test.tokenEndpoint}</dd>
                <dt className="text-foreground/70">Scopes</dt>
                <dd className="font-mono break-all">{(test.scopesSupported || []).join(' ') || 'not advertised'}</dd>
              </dl>
              {test.warnings?.map((w) => (
                <p key={w} className="flex items-start gap-1 text-amber-700 dark:text-amber-300">
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" /> {w}
                </p>
              ))}
            </>
          ) : (
            <>
              <p className="font-medium text-red-800 dark:text-red-300">Discovery failed</p>
              <p className="text-red-700 dark:text-red-300">{test.error}</p>
              <p className="text-xs font-mono break-all text-foreground/70">{test.discoveryUrl}</p>
            </>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-border">
        <label className="flex items-center gap-2 text-sm font-medium mr-auto">
          <input type="checkbox" checked={form.enabled} onChange={(e) => set('enabled', e.target.checked)} />
          Enable single sign-on
        </label>
        <button type="button" onClick={runTest} disabled={busy !== null || !form.issuerUrl} className="flex items-center gap-2 px-4 py-2 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-60">
          <Plug size={16} aria-hidden="true" />
          {busy === 'test' ? 'Testing…' : 'Test connection'}
        </button>
        <button type="submit" disabled={busy !== null} className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
          <Save size={16} aria-hidden="true" />
          {busy === 'save' ? 'Saving…' : 'Save'}
        </button>
      </div>
    </form>
  )
}
