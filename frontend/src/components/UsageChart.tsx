import { useEffect, useState } from 'react'
import { 
  LineChart, Line, BarChart, Bar, PieChart, Pie, AreaChart, Area, 
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer,
  Cell
} from 'recharts'
import { 
  TrendingUp, Activity, BarChart3, Layers
} from 'lucide-react'
import { Card, CardHeader, CardTitle, CardContent } from './Card'

interface DataPoint {
  label: string
  value: number
  [key: string]: any
}

interface UsageChartProps {
  title: string
  type: 'line' | 'bar' | 'pie' | 'area'
  data: DataPoint[]
  dataKey: string
  categoryKey?: string
  height?: number
  showLegend?: boolean
  colors?: string[]
  formatValue?: (value: number) => string
  tooltipFormatter?: (value: any, name: string, props: any) => React.ReactNode
}

const COLORS = ['#3b82f6', '#10b981', '#8b5cf6', '#f59e0b', '#ef4444', '#ec4899']

/** Resolves a theme token (e.g. --primary) to a CSS colour, following
 *  theme and light/dark changes so charts match the active theme. */
export function useThemeColor(token: string, fallback: string): string {
  const read = () => {
    const v = getComputedStyle(document.documentElement).getPropertyValue(token).trim()
    return v ? `hsl(${v})` : fallback
  }
  const [color, setColor] = useState(read)
  useEffect(() => {
    setColor(read())
    const obs = new MutationObserver(() => setColor(read()))
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-theme', 'style'] })
    return () => obs.disconnect()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token])
  return color
}

export default function UsageChart({ 
  title, 
  type, 
  data, 
  dataKey, 
  categoryKey = 'label',
  height = 300,
  showLegend = true,
  colors = COLORS,
  formatValue
}: UsageChartProps) {
  const [activeChart, setActiveChart] = useState<string>(type)
  const primary = useThemeColor('--primary', '#3b82f6')
  const gridLine = useThemeColor('--border', '#e5e7eb')
  const palette = colors === COLORS ? [primary, ...COLORS.slice(1)] : colors

  const CustomTooltip = ({ active, payload, label }: any) => {
    if (active && payload && payload.length) {
      return (
        <div className="bg-card border border-border rounded-lg p-3 shadow-lg text-sm">
          <p className="font-medium text-foreground mb-1">{label}</p>
          {payload.map((entry: any, index: number) => (
            <p key={index} style={{ color: entry.color }} className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
              {entry.name}: {formatValue ? formatValue(entry.value) : entry.value}
            </p>
          ))}
        </div>
      )
    }
    return null
  }

  const renderChart = () => {
    const chartProps = {
      width: 600,
      height: height,
      data: data,
      margin: { top: 5, right: 30, left: 20, bottom: 5 }
    }

    switch (activeChart) {
      case 'bar':
        return (
          <BarChart {...chartProps}>
            <CartesianGrid strokeDasharray="3 3" stroke={gridLine} strokeOpacity={0.6} />
            <XAxis dataKey={categoryKey} tick={{ fontSize: 12 }} tickLine={false} axisLine={false} />
            <YAxis tick={{ fontSize: 12 }} tickLine={false} axisLine={false} tickFormatter={formatValue} />
            <Tooltip content={<CustomTooltip />} />
            {showLegend && <Legend iconType="square" wrapperStyle={{ fontSize: 12 }} />}
            <Bar dataKey={dataKey} fill={primary} radius={[4, 4, 0, 0]} barSize={32} />
          </BarChart>
        )
      
      case 'area':
        return (
          <AreaChart {...chartProps}>
            <defs>
              <linearGradient id="colorValue" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={primary} stopOpacity={0.3} />
                <stop offset="95%" stopColor={primary} stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke={gridLine} strokeOpacity={0.6} />
            <XAxis dataKey={categoryKey} tick={{ fontSize: 12 }} tickLine={false} axisLine={false} />
            <YAxis tick={{ fontSize: 12 }} tickLine={false} axisLine={false} tickFormatter={formatValue} />
            <Tooltip content={<CustomTooltip />} />
            {showLegend && <Legend iconType="square" wrapperStyle={{ fontSize: 12 }} />}
            <Area 
              type="monotone" 
              dataKey={dataKey} 
              stroke={primary} 
              fillOpacity={1} 
              fill="url(#colorValue)" 
              strokeWidth={2}
            />
          </AreaChart>
        )
      
      case 'pie':
        return (
          <ResponsiveContainer width="100%" height={height}>
            <PieChart>
              <Pie
                data={data}
                cx="50%"
                cy="50%"
                innerRadius={60}
                outerRadius={100}
                fill={primary}
                paddingAngle={2}
                dataKey={dataKey}
              >
                {data.map((_, index) => (
                  <Cell key={`cell-${index}`} fill={palette[index % palette.length]} />
                ))}
              </Pie>
              <Tooltip content={<CustomTooltip />} />
              {showLegend && (
                <Legend 
                  iconType="circle" 
                  wrapperStyle={{ fontSize: 12, marginTop: 10 }}
                  verticalAlign="bottom"
                  height={36}
                />
              )}
            </PieChart>
          </ResponsiveContainer>
        )
      
      case 'line':
      default:
        return (
          <LineChart {...chartProps}>
            <CartesianGrid strokeDasharray="3 3" stroke={gridLine} strokeOpacity={0.6} />
            <XAxis dataKey={categoryKey} tick={{ fontSize: 12 }} tickLine={false} axisLine={false} />
            <YAxis tick={{ fontSize: 12 }} tickLine={false} axisLine={false} tickFormatter={formatValue} />
            <Tooltip content={<CustomTooltip />} />
            {showLegend && <Legend iconType="square" wrapperStyle={{ fontSize: 12 }} />}
            <Line 
              type="monotone" 
              dataKey={dataKey} 
              stroke={primary} 
              strokeWidth={2} 
              dot={{ r: 4, strokeWidth: 2 }}
              activeDot={{ r: 6 }}
            />
          </LineChart>
        )
    }
  }

  return (
    <Card>
      <CardHeader className="pb-3 border-b border-border">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm font-medium text-foreground">{title}</CardTitle>
          <div className="flex gap-2">
            <button
              onClick={() => setActiveChart('line')}
              className={`p-1.5 rounded-md transition-colors ${
                activeChart === 'line' 
                  ? 'bg-primary text-primary-foreground' 
                  : 'hover:bg-secondary text-foreground/70'
              }`}
              title="Line Chart"
            >
              <TrendingUp size={16} />
            </button>
            <button
              onClick={() => setActiveChart('bar')}
              className={`p-1.5 rounded-md transition-colors ${
                activeChart === 'bar' 
                  ? 'bg-primary text-primary-foreground' 
                  : 'hover:bg-secondary text-foreground/70'
              }`}
              title="Bar Chart"
            >
              <BarChart3 size={16} />
            </button>
            {type === 'pie' && (
              <button
                onClick={() => setActiveChart('pie')}
                className={`p-1.5 rounded-md transition-colors ${
                  activeChart === 'pie' 
                    ? 'bg-primary text-primary-foreground' 
                    : 'hover:bg-secondary text-foreground/70'
                }`}
                title="Pie Chart"
              >
                <Layers size={16} />
              </button>
            )}
            {type !== 'pie' && (
              <button
                onClick={() => setActiveChart('area')}
                className={`p-1.5 rounded-md transition-colors ${
                  activeChart === 'area' 
                    ? 'bg-primary text-primary-foreground' 
                    : 'hover:bg-secondary text-foreground/70'
                }`}
                title="Area Chart"
              >
                <Activity size={16} />
              </button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent className="p-4">
        <div className="w-full">
          {renderChart()}
        </div>
      </CardContent>
    </Card>
  )
}
