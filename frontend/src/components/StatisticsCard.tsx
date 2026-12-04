import { 
  TrendingUp, Target, Download, Upload, 
  Users, Activity, BarChart3, File, Folder, TrendingDown
} from 'lucide-react'
import { Card, CardHeader, CardTitle, CardContent } from './Card'

interface StatisticData {
  label: string
  value: string | number
  trend?: number
  trendLabel?: string
  icon?: 'trendingUp' | 'trendingDown' | 'target' | 'download' | 'upload' | 'users' | 'activity' | 'barChart' | 'file' | 'folder'
  color?: 'blue' | 'green' | 'purple' | 'orange' | 'red' | 'gray'
}

interface StatisticsCardProps {
  title: string
  statistics: StatisticData[]
  className?: string
}

const getIcon = (iconName?: string) => {
  const iconMap: Record<string, React.ReactNode> = {
    trendingUp: <TrendingUp size={20} />,
    target: <Target size={20} />,
    download: <Download size={20} />,
    upload: <Upload size={20} />,
    users: <Users size={20} />,
    activity: <Activity size={20} />,
    barChart: <BarChart3 size={20} />,
    file: <File size={20} />,
    folder: <Folder size={20} />
  }
  return iconMap[iconName || 'barChart']
}

const getColorClasses = (color?: string) => {
  const colorMap: Record<string, string> = {
    blue: 'text-blue-600 bg-blue-50 dark:bg-blue-900/20 dark:text-blue-400',
    green: 'text-green-600 bg-green-50 dark:bg-green-900/20 dark:text-green-400',
    purple: 'text-purple-600 bg-purple-50 dark:bg-purple-900/20 dark:text-purple-400',
    orange: 'text-orange-600 bg-orange-50 dark:bg-orange-900/20 dark:text-orange-400',
    red: 'text-red-600 bg-red-50 dark:bg-red-900/20 dark:text-red-400',
    gray: 'text-gray-600 bg-gray-50 dark:bg-gray-900/20 dark:text-gray-400'
  }
  return colorMap[color || 'blue']
}

const TrendIcon = ({ trend }: { trend?: number }) => {
  if (trend === undefined) return null
  
  const isPositive = trend > 0
  const isZero = trend === 0
  
  return (
    <div className={`flex items-center gap-1 text-xs font-medium ${
      isZero ? 'text-gray-500' : isPositive ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'
    }`}>
      {isPositive ? <TrendingUp size={14} /> : <TrendingDown size={14} />}
      <span>{Math.abs(trend)}%</span>
    </div>
  )
}

export default function StatisticsCard({ 
  title, 
  statistics, 
  className = ''
}: StatisticsCardProps) {
  return (
    <Card className={`overflow-hidden ${className}`}>
      <CardHeader className="pb-3 border-b border-border">
        <CardTitle className="text-sm font-medium text-foreground">{title}</CardTitle>
      </CardHeader>
      <CardContent className="p-0">
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4">
          {statistics.map((stat, index) => (
            <div 
              key={index}
              className="p-4 hover:bg-secondary/30 transition-colors cursor-default"
            >
              <div className="flex items-start justify-between mb-3">
                <div className={`p-2 rounded-lg ${getColorClasses(stat.color)}`}>
                  {getIcon(stat.icon)}
                </div>
                <TrendIcon trend={stat.trend} />
              </div>
              <div>
                <p className="text-2xl font-bold text-foreground mb-1">{stat.value}</p>
                <p className="text-sm text-foreground/70">{stat.label}</p>
                {stat.trendLabel && (
                  <p className="text-xs text-foreground/60 mt-1">{stat.trendLabel}</p>
                )}
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  )
}
