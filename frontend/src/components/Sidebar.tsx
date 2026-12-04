import { Link, useLocation } from 'react-router-dom'
import { Home, Database, FolderOpen, Settings, X, Package } from 'lucide-react'
import { useAuth } from '../contexts/AuthContext'

const navItems = [
  { path: '/', label: 'Dashboard', icon: Home, exact: true },
  { path: '/repositories', label: 'Repositories', icon: FolderOpen },
  { path: '/models', label: 'Models', icon: Database },
  { path: '/apt', label: 'APT', icon: Package },
  { path: '/settings', label: 'Settings', icon: Settings },
]

interface SidebarProps {
  mobileOpen: boolean
  onMobileClose: () => void
}

export default function Sidebar({ mobileOpen, onMobileClose }: SidebarProps) {
  const location = useLocation()
  const { user } = useAuth()

  const isActive = (path: string, exact = false) =>
    exact ? location.pathname === path : location.pathname.startsWith(path)

  const nav = (onNavigate?: () => void) => (
    <nav aria-label="Main" className="px-3 space-y-1">
      {navItems.map((item) => {
        const active = isActive(item.path, item.exact)
        return (
          <Link
            key={item.path}
            to={item.path}
            onClick={onNavigate}
            aria-current={active ? 'page' : undefined}
            className={`flex items-center gap-3 px-3 py-2.5 rounded-lg transition-colors ${
              active ? 'bg-primary text-primary-foreground' : 'text-foreground hover:bg-secondary'
            }`}
          >
            <item.icon size={20} className="flex-shrink-0" aria-hidden="true" />
            <span className="font-medium">{item.label}</span>
          </Link>
        )
      })}
    </nav>
  )

  const userCard = user && (
    <div className="mt-6 px-4">
      <div className="flex items-center gap-3 p-3 rounded-lg bg-secondary/50 border border-border">
        <div className="w-9 h-9 rounded-full bg-primary/15 flex items-center justify-center text-primary font-bold" aria-hidden="true">
          {user.username[0].toUpperCase()}
        </div>
        <div className="flex-1 min-w-0">
          <p className="font-medium text-sm truncate">{user.username}</p>
          <p className="text-xs text-foreground/70 truncate">{user.isAdmin ? 'Administrator' : 'Member'}</p>
        </div>
      </div>
    </div>
  )

  return (
    <>
      {/* Desktop: a normal flex child that sticks below the header */}
      <aside className="hidden md:flex w-60 shrink-0 flex-col border-r border-border sticky top-16 h-[calc(100vh-4rem)] py-4 overflow-y-auto">
        {nav()}
        {userCard}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 md:hidden">
          <div className="absolute inset-0 bg-black/50" onClick={onMobileClose} aria-hidden="true" />
          <aside
            className="absolute inset-y-0 left-0 w-72 max-w-[85vw] bg-background border-r border-border py-4 flex flex-col"
            role="dialog"
            aria-modal="true"
            aria-label="Navigation"
          >
            <div className="flex items-center justify-between px-4 mb-2">
              <span className="font-semibold">Menu</span>
              <button onClick={onMobileClose} className="p-2 rounded-lg hover:bg-secondary" aria-label="Close navigation">
                <X size={20} />
              </button>
            </div>
            {nav(onMobileClose)}
            {userCard}
          </aside>
        </div>
      )}
    </>
  )
}
