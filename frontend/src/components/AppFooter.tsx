import { useEffect, useState } from 'react'
import { useBranding } from '../contexts/BrandingContext'
import { healthAPI } from '../services/api'

export default function AppFooter() {
  const { branding } = useBranding()
  const [info, setInfo] = useState<{ version?: string; blobs?: string }>({})

  useEffect(() => {
    healthAPI.check().then((res) => res.data && setInfo({ version: res.data.version, blobs: res.data.blobs }))
  }, [])

  return (
    <footer className="border-t border-border mt-auto">
      <div className="px-4 md:px-8 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-foreground/70">
        <span>
          {branding.instanceName}
          {info.version && <> · v{info.version}</>}
          {info.blobs && <> · storage: {info.blobs}</>}
        </span>
        <span>
          HuggingFace API at <code className="font-mono">/api</code> · APT at <code className="font-mono">/apt</code> · Prometheus at <code className="font-mono">/metrics</code>
        </span>
      </div>
    </footer>
  )
}
