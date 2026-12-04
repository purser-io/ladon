import { useState } from 'react'
import { Settings as SettingsIcon, Users, Shield, KeyRound, Globe, HardDrive, ArrowLeftRight, Fingerprint, ShieldAlert } from 'lucide-react'
import UsersPage from './Users'
import GroupsPage from './Groups'
import GeneralSettings from './Settings/GeneralSettings'
import TokensSettings from './Settings/TokensSettings'
import RemotesSettings from './Settings/RemotesSettings'
import StorageSettings from './Settings/StorageSettings'
import TransferSettings from './Settings/TransferSettings'
import SsoSettings from './Settings/SsoSettings'
import VulnerabilitySettings from './Settings/VulnerabilitySettings'
import { useAuth } from '../contexts/AuthContext'

type TabId = 'general' | 'users' | 'groups' | 'tokens' | 'remotes' | 'storage' | 'transfer' | 'sso' | 'vulnerabilities'

export default function Settings() {
  const { user } = useAuth()
  const isAdmin = !!user?.isAdmin
  const tabs: { id: TabId; label: string; icon: typeof SettingsIcon; adminOnly: boolean }[] = [
    { id: 'tokens', label: 'API tokens', icon: KeyRound, adminOnly: false },
    { id: 'remotes', label: 'Remotes', icon: Globe, adminOnly: true },
    { id: 'storage', label: 'Storage', icon: HardDrive, adminOnly: true },
    { id: 'transfer', label: 'Transfer', icon: ArrowLeftRight, adminOnly: true },
    { id: 'vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert, adminOnly: true },
    { id: 'sso', label: 'Single sign-on', icon: Fingerprint, adminOnly: true },
    { id: 'general', label: 'Branding', icon: SettingsIcon, adminOnly: true },
    { id: 'users', label: 'Users', icon: Users, adminOnly: true },
    { id: 'groups', label: 'Groups', icon: Shield, adminOnly: true },
  ]
  const visibleTabs = tabs.filter((t) => isAdmin || !t.adminOnly)
  const [activeTab, setActiveTab] = useState<TabId>('tokens')

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground">Settings</h1>
        <p className="text-foreground/70">{isAdmin ? 'Instance configuration, accounts and access' : 'Your API tokens'}</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        <nav className="lg:col-span-1" aria-label="Settings sections">
          <ul className="flex lg:flex-col gap-1 overflow-x-auto">
            {visibleTabs.map((item) => (
              <li key={item.id}>
                <button
                  onClick={() => setActiveTab(item.id)}
                  aria-current={activeTab === item.id ? 'page' : undefined}
                  className={`w-full flex items-center gap-3 px-4 py-2.5 rounded-lg transition-colors whitespace-nowrap ${
                    activeTab === item.id ? 'bg-secondary text-foreground font-medium' : 'text-foreground/70 hover:bg-secondary/50 hover:text-foreground'
                  }`}
                >
                  <item.icon size={18} aria-hidden="true" />
                  {item.label}
                </button>
              </li>
            ))}
          </ul>
        </nav>

        <div className="lg:col-span-3 bg-card rounded-lg border border-border p-6">
          {activeTab === 'tokens' && <TokensSettings />}
          {activeTab === 'remotes' && <RemotesSettings />}
          {activeTab === 'storage' && <StorageSettings />}
          {activeTab === 'transfer' && <TransferSettings />}
          {activeTab === 'sso' && <SsoSettings />}
          {activeTab === 'vulnerabilities' && <VulnerabilitySettings />}
          {activeTab === 'general' && <GeneralSettings />}
          {activeTab === 'users' && <UsersPage />}
          {activeTab === 'groups' && <GroupsPage />}
        </div>
      </div>
    </div>
  )
}
