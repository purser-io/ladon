import { useBranding } from '../contexts/BrandingContext'
import LadonMark from './LadonMark'

/** The instance logo (uploaded or default) at a given pixel size. */
export default function BrandMark({ size = 32 }: { size?: number }) {
  const { branding, logoSrc } = useBranding()
  if (logoSrc) {
    return <img src={logoSrc} alt={`${branding.instanceName} logo`} width={size} height={size} className="rounded-lg object-contain" style={{ width: size, height: size }} />
  }
  return <LadonMark size={size} title={`${branding.instanceName} logo`} />
}
