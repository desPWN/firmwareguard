import * as React from "react"

import { cn } from "@/lib/utils"

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      data-slot="input"
      className={cn(
        "file:text-foreground placeholder:text-[var(--cui-text-tertiary)] selection:bg-[var(--cui-accent-subtle)] selection:text-foreground bg-[var(--cui-base-0)] border-border h-9 w-full min-w-0 rounded-lg border px-3 py-1.5 text-sm transition-[border-color,box-shadow,background-color] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] outline-none file:inline-flex file:h-7 file:border-0 file:bg-transparent file:text-sm file:font-medium hover:border-white/15 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50",
        "focus-visible:border-[var(--cui-accent)]/75 focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/25",
        "aria-invalid:ring-destructive/25 aria-invalid:border-destructive",
        className
      )}
      {...props}
    />
  )
}

export { Input }
