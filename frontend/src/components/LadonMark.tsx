/**
 * The Ladon mark: the serpent-dragon of the Hesperides coiled around a
 * golden apple. Drawn from theme tokens so it follows the active theme,
 * light/dark mode and the admin's accent colour. The static variants in
 * public/brand are generated from the same geometry by scripts/build-brand.py.
 */
export default function LadonMark({ size = 32, title = 'Ladon' }: { size?: number; title?: string }) {
  const tile = 'hsl(var(--primary))'
  const body = 'hsl(var(--primary-foreground))'
  const apple = 'hsl(var(--brand-apple, 43 91% 54%))'
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label={title} style={{ display: 'block', flexShrink: 0 }}>
      <rect width="64" height="64" rx="14" style={{ fill: tile }} />
      <path
        d="M30.6 30.4c-2-1.4-5.6-1.3-7.3 1.4-2 3.3-1.1 8.7 2 11.4 1.7 1.5 3.3 1.8 5.3.9 2 .9 3.6.6 5.3-.9 3.1-2.7 4-8.1 2-11.4-1.7-2.7-5.3-2.8-7.3-1.4z"
        style={{ fill: apple, stroke: body }}
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path d="M30.6 30.5c0-1.8.5-3.2 1.8-4.3" fill="none" style={{ stroke: body }} strokeWidth="1.6" strokeLinecap="round" />
      <path d="M40.5 48.7A17 17 0 1 1 37.8 18" fill="none" style={{ stroke: body }} strokeWidth="6" strokeLinecap="round" />
      <path d="M37.8 18c3.4 1 5.4 3.6 5.2 7.2" fill="none" style={{ stroke: body }} strokeWidth="5.4" strokeLinecap="round" />
      <path d="M42.4 51.2C46.2 49.4 48.6 45.4 49 39.6 46.6 44 43.4 46.2 39.2 46.4Z" style={{ fill: body }} />
      <g transform="translate(42.2 26.8) rotate(146)">
        <path d="M-1 2.6 L-4.6 6.2 L1.2 3.4 Z M1.6 3.4 L-0.4 7.6 L3.6 3.6 Z" style={{ fill: body, stroke: tile }} strokeWidth="0.9" strokeLinejoin="round" />
        <path d="M-3 -3.6 C-5 -2.2 -5 2.2 -3 3.6 L2.6 3.6 L7.4 1.3 Q8.6 0 7.4 -1.3 L2.6 -3.6 Z" style={{ fill: body, stroke: tile }} strokeWidth="1.1" strokeLinejoin="round" />
        <circle cx="1.4" cy="1.4" r="1.2" style={{ fill: tile }} />
      </g>
    </svg>
  )
}

/** Static files for use outside the app (favicons, docs, other tools). */
export const LADON_ASSETS = [
  { file: 'ladon-mark.svg', label: 'SVG, dark tile' },
  { file: 'ladon-mark-light.svg', label: 'SVG, light tile' },
  { file: 'ladon-mark-junkyard.svg', label: 'SVG, Junkyard' },
  { file: 'ladon-mark-grid.svg', label: 'SVG, Grid' },
  { file: 'ladon-mark-mono.svg', label: 'SVG, single colour' },
  { file: 'ladon-mark-512.png', label: 'PNG 512' },
  { file: 'ladon-mark-192.png', label: 'PNG 192' },
]

/** Favicon matching the theme when no logo is uploaded. */
export function themeFavicon(theme: string): string {
  if (theme === 'junkyard') return '/brand/ladon-mark-junkyard.svg'
  if (theme === 'grid') return '/brand/ladon-mark-grid.svg'
  return '/brand/ladon-mark.svg'
}
