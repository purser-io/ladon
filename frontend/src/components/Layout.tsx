import { ReactNode, useEffect, useState } from 'react'
import Sidebar from './Sidebar'
import AppHeader from './AppHeader'
import AppFooter from './AppFooter'
import { useTheme } from '../contexts/ThemeContext'
import { useBranding } from '../contexts/BrandingContext'

interface LayoutProps {
  children: ReactNode
}

export default function Layout({ children }: LayoutProps) {
  const { theme } = useTheme()
  const { backdropSrc } = useBranding()
  const [mobileNavOpen, setMobileNavOpen] = useState(false)

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark')
  }, [theme])

  return (
    <div className="min-h-screen flex flex-col text-foreground">
      {backdropSrc && <div className="app-backdrop" aria-hidden="true" />}
      <AppHeader onMenuClick={() => setMobileNavOpen(true)} />
      <div className="flex flex-1">
        <Sidebar mobileOpen={mobileNavOpen} onMobileClose={() => setMobileNavOpen(false)} />
        <main id="main" className="flex-1 min-w-0 px-4 py-6 md:px-8 md:py-8 max-w-7xl">
          {children}
        </main>
      </div>
      <AppFooter />
    </div>
  )
}
