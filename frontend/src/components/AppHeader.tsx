import { Link } from 'react-router-dom'
import { LogOut, Menu } from 'lucide-react'
import BrandMark from './BrandMark'
import { useBranding } from '../contexts/BrandingContext'
import { useAuth } from '../contexts/AuthContext'
import { useTheme } from '../contexts/ThemeContext'

interface AppHeaderProps {
  onMenuClick: () => void
}

export default function AppHeader({ onMenuClick }: AppHeaderProps) {
  const { themeIcon, toggleTheme, theme } = useTheme()
  const { user, logout } = useAuth()
  const { branding } = useBranding()

  return (
    <header className="sticky top-0 z-30 w-full bg-background/95 backdrop-blur border-b border-border">
      <div className="px-4 md:px-6 h-16 flex items-center justify-between gap-4">
        <div className="flex items-center gap-2">
          <button
            onClick={onMenuClick}
            className="md:hidden p-2 rounded-lg hover:bg-secondary text-foreground"
            aria-label="Open navigation"
          >
            <Menu size={20} />
          </button>
          <Link to="/" className="flex items-center gap-2 font-bold text-lg min-w-0">
            <BrandMark size={32} />
            <span className="truncate">{branding.instanceName}</span>
          </Link>
        </div>

        <div className="flex items-center gap-1 sm:gap-2">
          <button
            onClick={toggleTheme}
            className="p-2 rounded-lg hover:bg-secondary text-foreground/70 hover:text-foreground transition-colors"
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          >
            {themeIcon}
          </button>
          {user && (
            <div className="flex items-center gap-2 pl-2 ml-1 border-l border-border">
              <span className="hidden sm:inline text-sm text-foreground/80">{user.username}</span>
              <button
                onClick={logout}
                className="p-2 rounded-lg hover:bg-secondary text-foreground/70 hover:text-foreground transition-colors"
                aria-label="Sign out"
                title="Sign out"
              >
                <LogOut size={18} />
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
