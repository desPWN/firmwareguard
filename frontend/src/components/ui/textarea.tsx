import * as React from "react"

import { cn } from "@/lib/utils"

function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return (
    <textarea
      data-slot="textarea"
      className={cn(
        "border-border bg-[var(--cui-base-0)] placeholder:text-[var(--cui-text-tertiary)] hover:border-white/15 focus-visible:border-[var(--cui-accent)]/75 focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/25 aria-invalid:ring-destructive/25 aria-invalid:border-destructive flex field-sizing-content min-h-20 w-full rounded-lg border px-3 py-2 text-sm transition-[border-color,box-shadow,background-color] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] outline-none disabled:cursor-not-allowed disabled:opacity-50",
        className
      )}
      {...props}
    />
  )
}

export { Textarea }
