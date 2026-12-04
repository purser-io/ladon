import * as React from 'react'

import { cn } from '../../lib/utils'

interface AlertProps
  extends React.HTMLAttributes<HTMLDivElement>,
    React.RefAttributes<HTMLDivElement> {
  variant?: 'default' | 'destructive'
}

const Alert = React.forwardRef<HTMLDivElement, AlertProps>(
  ({ className, variant = 'default', ...props }, ref) => {
    const variants = {
      default: 'bg-background text-foreground',
      destructive:
        'border-destructive/50 text-destructive dark:border-destructive [&>svg]:text-destructive',
    }

    return (
      <div
        ref={ref}
        role="alert"
        className={cn(
          'relative w-full rounded-lg border border-slate-200 px-4 py-3 text-sm [&>svg+div]:translate-y-[-3px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-4 [&>svg]:text-slate-950 [&>svg]:text-foreground [&>svg]:stroke-2 [&>svg]:h-4 [&>svg]:w-4 [&>svg]:opacity-100 [&>svg]:-translate-y-1/2 [&>svg]:left-3 [&>svg]:top-3.5 [&>svg]:data-[slot=icon]:justify-center [&>svg]:data-[slot=icon]:items-center [&>svg]:data-[slot=icon]:size-4',
          variants[variant],
          className
        )}
        {...props}
      />
    )
  }
)
Alert.displayName = 'Alert'

export { Alert }
