import * as React from 'react'
import { cn } from '@/lib/utils'

interface SwitchProps extends Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, 'onChange'> {
  checked: boolean
  onCheckedChange: (checked: boolean) => void
}

export function Switch({
  checked,
  onCheckedChange,
  disabled,
  className,
  ...props
}: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      data-checked={checked ? '' : undefined}
      disabled={disabled}
      onClick={() => !disabled && onCheckedChange(!checked)}
      className={cn(
        'group/toggle relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors duration-150 ease-[cubic-bezier(0.16,1,0.3,1)]',
        'outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/60 focus-visible:ring-offset-2 focus-visible:ring-offset-background',
        'disabled:pointer-events-none disabled:opacity-45',
        checked ? 'bg-[var(--cui-accent)]' : 'bg-[var(--cui-toggle-off)]',
        className,
      )}
      {...props}
    >
      <span
        className={cn(
          'pointer-events-none block h-5 w-5 rounded-full bg-white elevation-cui-low transition-[transform,width] duration-150 ease-[cubic-bezier(0.16,1,0.3,1)]',
          'group-active/toggle:w-6',
          checked
            ? 'translate-x-[21px] group-active/toggle:translate-x-[17px]'
            : 'translate-x-0.5',
        )}
      />
    </button>
  )
}
