import { useEffect, useRef, useState } from 'react'
import { Upload, Trash2 } from 'lucide-react'
import { API_BASE_URL, authHeaders, brandingAPI } from '../../services/api'
import { useToast } from '../../contexts/ToastContext'
import { useErrorHandler } from '../../components/ErrorBoundary'
import { useBranding, hexToHslTriple, THEMES, THEME_BACKDROPS, ThemeName, BackdropMode } from '../../contexts/BrandingContext'
import BrandMark from '../../components/BrandMark'
import LadonMark, { LADON_ASSETS } from '../../components/LadonMark'

interface GeneralConfig {
  instanceName: string
  tagline: string
  accentColor: string
  theme: ThemeName
  backdrop: BackdropMode
  publicUrl: string
}

const PRESETS = ['', '#2563eb', '#7c3aed', '#db2777', '#dc2626', '#ea580c', '#16a34a', '#0d9488', '#0f172a']

export default function GeneralSettings() {
  const { showToast } = useToast()
  const { handleError } = useErrorHandler()
  const { branding, refresh, customBackdropSrc } = useBranding()
  const [config, setConfig] = useState<GeneralConfig>({ instanceName: '', tagline: '', accentColor: '', theme: 'default', backdrop: 'theme', publicUrl: '' })
  const [saving, setSaving] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [uploadingBackdrop, setUploadingBackdrop] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)
  const backdropInput = useRef<HTMLInputElement>(null)

  const onBackdropChosen = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (file.size > 8 * 1024 * 1024) {
      handleError('Backdrop must be 8 MiB or smaller')
      return
    }
    setUploadingBackdrop(true)
    const res = await brandingAPI.uploadBackdrop(file)
    setUploadingBackdrop(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    await refresh()
    showToast('Backdrop updated', 'success')
  }

  const removeBackdrop = async () => {
    const res = await brandingAPI.removeBackdrop()
    if (res.error) {
      handleError(res.error)
      return
    }
    await refresh()
    showToast('Backdrop removed', 'success')
  }

  useEffect(() => {
    fetch(`${API_BASE_URL}/settings`, { headers: authHeaders() })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => data && setConfig({ instanceName: data.instanceName || '', tagline: data.tagline || '', accentColor: data.accentColor || '', theme: data.theme || 'default', backdrop: data.backdrop || 'theme', publicUrl: data.publicUrl || '' }))
      .catch(() => {})
  }, [])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (config.accentColor && !hexToHslTriple(config.accentColor)) {
      handleError('Accent colour must be a hex value like #2563eb')
      return
    }
    setSaving(true)
    try {
      const res = await fetch(`${API_BASE_URL}/settings`, {
        method: 'PUT',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(config),
      })
      if (!res.ok) throw new Error((await res.json().catch(() => ({})))?.error || `Save failed (${res.status})`)
      await refresh()
      showToast('Branding saved', 'success')
    } catch (err) {
      handleError(err as Error)
    } finally {
      setSaving(false)
    }
  }

  const onLogoChosen = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (file.size > 1024 * 1024) {
      handleError('Logo must be 1 MB or smaller')
      return
    }
    setUploading(true)
    const res = await brandingAPI.uploadLogo(file)
    setUploading(false)
    if (res.error) {
      handleError(res.error)
      return
    }
    await refresh()
    showToast('Logo updated', 'success')
  }

  const removeLogo = async () => {
    const res = await brandingAPI.removeLogo()
    if (res.error) {
      handleError(res.error)
      return
    }
    await refresh()
    showToast('Logo removed', 'success')
  }

  const inputClass = 'w-full px-3 py-2 bg-background border border-input rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-ring'
  const previewAccent = hexToHslTriple(config.accentColor)

  return (
    <div className="space-y-8 max-w-2xl">
      <div>
        <h2 className="text-lg font-semibold">Branding</h2>
        <p className="text-sm text-foreground/70">What every user sees in the header, the sign-in page and the browser tab. Server behaviour is configured through environment variables; see the README.</p>
      </div>

      <section className="space-y-3" aria-labelledby="logo-heading">
        <h3 id="logo-heading" className="text-sm font-medium">
          Logo
        </h3>
        <div className="flex items-center gap-4">
          <div className="p-3 border border-border rounded-lg bg-secondary/40">
            <BrandMark size={56} />
          </div>
          <div className="space-y-2">
            <div className="flex gap-2">
              <button type="button" onClick={() => fileInput.current?.click()} disabled={uploading} className="flex items-center gap-2 px-3 py-2 bg-secondary rounded-md text-sm hover:bg-secondary/80 disabled:opacity-60">
                <Upload size={16} aria-hidden="true" />
                {uploading ? 'Uploading…' : branding.logoUrl ? 'Replace logo' : 'Upload logo'}
              </button>
              {branding.logoUrl && (
                <button type="button" onClick={removeLogo} className="flex items-center gap-2 px-3 py-2 rounded-md text-sm text-red-700 hover:bg-red-50 dark:text-red-300 dark:hover:bg-red-900/20">
                  <Trash2 size={16} aria-hidden="true" />
                  Remove
                </button>
              )}
            </div>
            <p className="text-xs text-foreground/70">
              {branding.logoUrl
                ? 'Your uploaded logo replaces the built-in Ladon mark. Remove it to go back.'
                : 'Showing the built-in Ladon mark, which follows the theme and accent colour. Upload an image to replace it.'}{' '}
              SVG, PNG, JPEG or WebP up to 1 MB. Square images look best.
            </p>
            <input ref={fileInput} type="file" accept="image/svg+xml,image/png,image/jpeg,image/webp" className="sr-only" onChange={onLogoChosen} aria-label="Choose logo file" />
          </div>
        </div>
      </section>

      <details className="rounded-lg border border-border p-4 text-sm">
        <summary className="cursor-pointer font-medium">The Ladon mark</summary>
        <div className="mt-3 space-y-3">
          <p className="text-foreground/70">
            Ladon, the never-sleeping serpent-dragon of Greek myth, coiled around the golden apple of the Hesperides it guarded. The built-in mark is drawn in your
            theme's colours; the files below are for favicons, documentation and other tools.
          </p>
          <div className="flex flex-wrap items-end gap-4" aria-hidden="true">
            {[64, 40, 24, 16].map((s) => (
              <span key={s} className="flex flex-col items-center gap-1 text-xs text-foreground/60">
                <LadonMark size={s} />
                {s}px
              </span>
            ))}
            <img src="/brand/ladon-mark-junkyard.svg" alt="" width={40} height={40} />
            <img src="/brand/ladon-mark-grid.svg" alt="" width={40} height={40} />
            <img src="/brand/ladon-mark-light.svg" alt="" width={40} height={40} className="rounded-[9px] border border-border" />
          </div>
          <ul className="flex flex-wrap gap-2">
            {LADON_ASSETS.map((a) => (
              <li key={a.file}>
                <a href={`/brand/${a.file}`} download className="inline-block px-2.5 py-1 rounded-md border border-border hover:bg-secondary text-xs">
                  {a.label}
                </a>
              </li>
            ))}
          </ul>
        </div>
      </details>

      <form onSubmit={handleSubmit} className="space-y-6">
        <div>
          <label htmlFor="instance-name" className="block text-sm font-medium mb-1">
            Instance name
          </label>
          <input id="instance-name" value={config.instanceName} onChange={(e) => setConfig({ ...config, instanceName: e.target.value })} className={inputClass} maxLength={60} placeholder="Ladon" />
        </div>
        <div>
          <label htmlFor="tagline" className="block text-sm font-medium mb-1">
            Tagline <span className="font-normal text-foreground/70">(shown on the sign-in page)</span>
          </label>
          <input id="tagline" value={config.tagline} onChange={(e) => setConfig({ ...config, tagline: e.target.value })} className={inputClass} maxLength={120} placeholder="Internal model registry" />
        </div>
        <fieldset>
          <legend className="block text-sm font-medium mb-2">Theme</legend>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label="Theme">
            {THEMES.map((t) => (
              <button
                key={t.id}
                type="button"
                role="radio"
                aria-checked={config.theme === t.id}
                onClick={() => setConfig({ ...config, theme: t.id })}
                className={`text-left rounded-lg border p-3 transition-colors ${config.theme === t.id ? 'border-primary ring-1 ring-primary bg-primary/5' : 'border-border hover:bg-secondary/50'}`}
              >
                <span className="flex gap-1 mb-2" aria-hidden="true">
                  {t.swatches.map((c) => (
                    <span key={c} className="h-5 flex-1 rounded-sm border border-black/10" style={{ background: c }} />
                  ))}
                </span>
                <span className="font-medium block">{t.name}</span>
                <span className="text-xs text-foreground/70">{t.description}</span>
                <span className="block text-xs text-foreground/60 mt-1">{t.backdropNote}</span>
              </button>
            ))}
          </div>
          <p className="text-xs text-foreground/70 mt-1">
            Applies to everyone, in both light and dark mode. The accent colour below still overrides the theme's primary colour; leave it empty to use the theme's own.
            {config.theme !== branding.theme && ' Save to apply.'}
          </p>
        </fieldset>
        <fieldset>
          <legend className="block text-sm font-medium mb-2">Backdrop</legend>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label="Backdrop">
            {(
              [
                { id: 'theme', name: 'Theme default', note: THEME_BACKDROPS[config.theme] ? 'The image that ships with the selected theme.' : config.theme === 'grid' ? 'Wireframe drones drawn by the Grid theme.' : 'The Neutral theme has no backdrop.' },
                { id: 'none', name: 'None', note: 'Plain theme colours only.' },
                { id: 'custom', name: 'Custom image', note: customBackdropSrc ? 'Your uploaded image.' : 'Upload an image below.' },
              ] as { id: BackdropMode; name: string; note: string }[]
            ).map((o) => (
              <button
                key={o.id}
                type="button"
                role="radio"
                aria-checked={config.backdrop === o.id}
                onClick={() => setConfig({ ...config, backdrop: o.id })}
                className={`text-left rounded-lg border p-3 transition-colors ${config.backdrop === o.id ? 'border-primary ring-1 ring-primary bg-primary/5' : 'border-border hover:bg-secondary/50'}`}
              >
                <span className="block h-12 w-full rounded-sm border border-black/10 mb-2 bg-secondary overflow-hidden" aria-hidden="true">
                  {o.id === 'theme' && THEME_BACKDROPS[config.theme] && <img src={THEME_BACKDROPS[config.theme]} alt="" className="h-full w-full object-cover" />}
                  {o.id === 'custom' && customBackdropSrc && <img src={customBackdropSrc} alt="" className="h-full w-full object-cover" />}
                </span>
                <span className="font-medium block">{o.name}</span>
                <span className="text-xs text-foreground/70">{o.note}</span>
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-3 mt-3">
            <input ref={backdropInput} type="file" accept="image/png,image/jpeg,image/webp" className="hidden" onChange={onBackdropChosen} aria-label="Choose backdrop image" />
            <button type="button" onClick={() => backdropInput.current?.click()} disabled={uploadingBackdrop} className="flex items-center gap-2 px-3 py-2 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-60">
              <Upload size={16} aria-hidden="true" />
              {uploadingBackdrop ? 'Uploading…' : customBackdropSrc ? 'Replace custom image' : 'Upload custom image'}
            </button>
            {customBackdropSrc && (
              <button type="button" onClick={removeBackdrop} className="flex items-center gap-2 px-3 py-2 border border-border rounded-md text-sm hover:bg-secondary">
                <Trash2 size={16} aria-hidden="true" />
                Remove custom image
              </button>
            )}
            <span className="text-xs text-foreground/70">PNG, JPEG or WebP up to 8 MiB. Shown behind the sign-in page and, dimmed, behind the app.</span>
          </div>
        </fieldset>
        <div>
          <label htmlFor="accent-color" className="block text-sm font-medium mb-1">
            Accent colour
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <input
              id="accent-color"
              type="color"
              value={previewAccent ? config.accentColor : '#18181b'}
              onChange={(e) => setConfig({ ...config, accentColor: e.target.value })}
              className="h-10 w-14 p-1 bg-background border border-input rounded-md cursor-pointer"
              aria-label="Pick accent colour"
            />
            <input
              value={config.accentColor}
              onChange={(e) => setConfig({ ...config, accentColor: e.target.value.trim() })}
              className={`${inputClass} w-36 font-mono`}
              placeholder="#2563eb"
              aria-label="Accent colour hex value"
            />
            <div className="flex gap-1.5" role="group" aria-label="Accent presets">
              {PRESETS.map((c) => (
                <button
                  key={c || 'default'}
                  type="button"
                  onClick={() => setConfig({ ...config, accentColor: c })}
                  className={`w-7 h-7 rounded-full border ${config.accentColor === c ? 'ring-2 ring-offset-2 ring-ring' : 'border-border'}`}
                  style={{ background: c || 'linear-gradient(135deg, #18181b 50%, #fafafa 50%)' }}
                  aria-label={c ? `Use ${c}` : 'Use default accent'}
                  title={c || 'Default'}
                />
              ))}
            </div>
          </div>
          <p className="text-xs text-foreground/70 mt-1">Used for buttons, links and the active navigation item. Leave empty for the default neutral theme.</p>
          {previewAccent && (
            <div className="mt-3 flex items-center gap-3">
              <span className="px-3 py-1.5 rounded-md text-sm" style={{ background: config.accentColor, color: previewAccent.light ? '#09090b' : '#fafafa' }}>
                Preview button
              </span>
              <span className="text-xs text-foreground/70">{previewAccent.light ? 'Dark text will be used on this colour.' : 'White text will be used on this colour.'}</span>
            </div>
          )}
        </div>
        <div>
          <label htmlFor="public-url" className="block text-sm font-medium mb-1">
            Public URL
          </label>
          <input id="public-url" type="url" value={config.publicUrl} onChange={(e) => setConfig({ ...config, publicUrl: e.target.value })} className={inputClass} placeholder="https://ladon.example.com" />
          <p className="text-xs text-foreground/70 mt-1">Shown in client snippets. The address the server uses for links comes from HF_PUBLIC_URL.</p>
        </div>
        <button type="submit" disabled={saving} className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 disabled:opacity-60">
          {saving ? 'Saving…' : 'Save branding'}
        </button>
      </form>
    </div>
  )
}
