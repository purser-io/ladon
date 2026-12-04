import { createContext, useCallback, useContext, useEffect, useState, ReactNode } from 'react'
import { BACKEND_BASE_URL } from '../services/api'
import { themeFavicon } from '../components/LadonMark'

export type ThemeName = 'default' | 'junkyard' | 'grid'

export type BackdropMode = 'theme' | 'none' | 'custom'

/** Backdrop images that ship with the app, per theme. Grid draws its
 *  wireframe drones with CSS instead of an image. */
export const THEME_BACKDROPS: Partial<Record<ThemeName, string>> = {
  junkyard: '/themes/junkyard-scene.jpg',
}

export const THEMES: { id: ThemeName; name: string; description: string; swatches: string[]; backdropNote: string }[] = [
  { id: 'default', name: 'Neutral', description: 'The stock look: greys with your accent colour.', swatches: ['#ffffff', '#f4f4f5', '#18181b', '#09090b'], backdropNote: 'no built-in backdrop' },
  { id: 'junkyard', name: 'Junkyard', description: 'Rusted steel, charcoal tiles and the amber neon of the Junkyard Labs home page.', swatches: ['#161b1f', '#2a211c', '#f5a623', '#6b7f2a'], backdropNote: 'built-in backdrop: the junkyard scene' },
  { id: 'grid', name: 'Grid', description: 'Neon light-lines on black, after the Tron films and cyberpunk interfaces.', swatches: ['#060a14', '#0b1424', '#00e5ff', '#ff7a1a'], backdropNote: 'built-in backdrop: wireframe drones over the grid' },
]

export interface Branding {
  instanceName: string
  tagline: string
  accentColor: string
  theme: ThemeName
  /** theme = the theme's built-in image, none, or the uploaded custom image. */
  backdrop: BackdropMode
  logoUrl: string | null
  backdropUrl: string | null
}

interface BrandingContextType {
  branding: Branding
  refresh: () => Promise<void>
  /** Absolute URL for the logo, or null. */
  logoSrc: string | null
  /** URL of the effective backdrop image (built-in or custom), or null. */
  backdropSrc: string | null
  /** URL of the uploaded custom image, if any. */
  customBackdropSrc: string | null
}

const DEFAULT: Branding = { instanceName: 'Ladon', tagline: '', accentColor: '', theme: 'default', backdrop: 'theme', logoUrl: null, backdropUrl: null }

function applyTheme(theme: ThemeName) {
  const root = document.documentElement
  if (theme === 'default') root.removeAttribute('data-theme')
  else root.setAttribute('data-theme', theme)
}

function applyBackdrop(src: string | null) {
  const root = document.documentElement
  if (src) root.style.setProperty('--backdrop-url', `url("${src}")`)
  else root.style.removeProperty('--backdrop-url')
}

const BrandingContext = createContext<BrandingContextType | undefined>(undefined)

/** Converts #rrggbb to the "h s% l%" triple the Tailwind theme variables expect. */
export function hexToHslTriple(hex: string): { triple: string; light: boolean } | null {
  const m = /^#([0-9a-f]{6})$/i.exec(hex.trim())
  if (!m) return null
  const n = parseInt(m[1], 16)
  const r = ((n >> 16) & 255) / 255
  const g = ((n >> 8) & 255) / 255
  const b = (n & 255) / 255
  const max = Math.max(r, g, b)
  const min = Math.min(r, g, b)
  const l = (max + min) / 2
  let h = 0
  let s = 0
  if (max !== min) {
    const d = max - min
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min)
    if (max === r) h = (g - b) / d + (g < b ? 6 : 0)
    else if (max === g) h = (b - r) / d + 2
    else h = (r - g) / d + 4
    h *= 60
  }
  // Relative luminance decides whether white or black text sits on the accent.
  const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
  const lum = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
  return { triple: `${Math.round(h)} ${Math.round(s * 100)}% ${Math.round(l * 100)}%`, light: lum > 0.5 }
}

function applyAccent(hex: string) {
  const root = document.documentElement
  const parsed = hexToHslTriple(hex)
  if (!parsed) {
    root.style.removeProperty('--primary')
    root.style.removeProperty('--primary-foreground')
    root.style.removeProperty('--ring')
    return
  }
  root.style.setProperty('--primary', parsed.triple)
  root.style.setProperty('--ring', parsed.triple)
  root.style.setProperty('--primary-foreground', parsed.light ? '240 10% 3.9%' : '0 0% 98%')
}

export function BrandingProvider({ children }: { children: ReactNode }) {
  const [branding, setBranding] = useState<Branding>(DEFAULT)

  const refresh = useCallback(async () => {
    try {
      const res = await fetch(`${BACKEND_BASE_URL}/api/branding`, { cache: 'no-store' })
      if (!res.ok) return
      const data = await res.json()
      setBranding({
        instanceName: data.instanceName || DEFAULT.instanceName,
        tagline: data.tagline || '',
        accentColor: data.accentColor || '',
        theme: (['default', 'junkyard', 'grid'].includes(data.theme) ? data.theme : 'default') as ThemeName,
        backdrop: (['theme', 'none', 'custom'].includes(data.backdrop) ? data.backdrop : 'theme') as BackdropMode,
        logoUrl: data.logoUrl || null,
        backdropUrl: data.backdropUrl || null,
      })
    } catch {
      // keep defaults; branding is cosmetic
    }
  }, [])

  useEffect(() => {
    refresh()
  }, [refresh])

  const logoSrc = branding.logoUrl ? `${BACKEND_BASE_URL}${branding.logoUrl}` : null
  const customSrc = branding.backdropUrl ? `${BACKEND_BASE_URL}${branding.backdropUrl}` : null
  const backdropSrc = branding.backdrop === 'none' ? null : branding.backdrop === 'custom' ? customSrc : THEME_BACKDROPS[branding.theme] || null

  useEffect(() => {
    document.title = branding.instanceName
    applyTheme(branding.theme)
    applyAccent(branding.accentColor)
    applyBackdrop(backdropSrc)
    // Favicon: the uploaded logo, else the Ladon mark matching the theme.
    let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (!link) {
      link = document.createElement('link')
      link.rel = 'icon'
      document.head.appendChild(link)
    }
    const href = logoSrc || themeFavicon(branding.theme)
    link.type = href.endsWith('.svg') ? 'image/svg+xml' : ''
    link.href = href
  }, [branding, backdropSrc, logoSrc])

  return <BrandingContext.Provider value={{ branding, refresh, logoSrc, backdropSrc, customBackdropSrc: customSrc }}>{children}</BrandingContext.Provider>
}

export function useBranding() {
  const ctx = useContext(BrandingContext)
  if (!ctx) throw new Error('useBranding must be used within a BrandingProvider')
  return ctx
}
