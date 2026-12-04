import { 
  Shield, Eye, User as UserIcon
} from 'lucide-react'
import { Badge } from '../components/ui/Badge'

interface RoleBadgeProps {
  role: 'admin' | 'user' | 'viewer'
  size?: 'sm' | 'md' | 'lg'
  showIcon?: boolean
  className?: string
}

const roleConfig = {
  admin: {
    label: 'Admin',
    color: 'red',
    description: 'Full access to all features and settings',
    icon: <Shield size={16} />,
  },
  user: {
    label: 'User',
    color: 'blue',
    description: 'Standard user access with repository permissions',
    icon: <UserIcon size={16} />,
  },
  viewer: {
    label: 'Viewer',
    color: 'green',
    description: 'Read-only access to repositories',
    icon: <Eye size={16} />,
  },
}

export default function RoleBadge({ 
  role, 
  size = 'md',
  showIcon = true,
  className = ''
}: RoleBadgeProps) {
  const config = roleConfig[role]
  
  const sizeClasses = {
    sm: 'text-xs px-2 py-0.5',
    md: 'text-sm px-3 py-1',
    lg: 'text-base px-4 py-1.5',
  }

  const colorClasses = {
    red: 'bg-primary/10 text-primary border-primary/20',
    blue: 'bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300 border-blue-200 dark:border-blue-800/30',
    green: 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400 border-green-200 dark:border-green-800/30',
  }

  return (
    <Badge 
      variant="outline"
      className={`${sizeClasses[size]} ${colorClasses[config.color as keyof typeof colorClasses]} ${className} flex items-center gap-1.5 font-medium`}
    >
      {showIcon && config.icon}
      <span>{config.label}</span>
    </Badge>
  )
}
