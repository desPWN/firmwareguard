import * as React from "react"
import { CheckIcon } from "lucide-react"
import { Checkbox as CheckboxPrimitive } from "radix-ui"

import { cn } from "@/lib/utils"

function Checkbox({
  className,
  ...props
}: React.ComponentProps<typeof CheckboxPrimitive.Root>) {
  return (
    <CheckboxPrimitive.Root
      data-slot="checkbox"
      className={cn(
        "peer border-white/20 bg-[var(--cui-base-0)] data-[state=checked]:bg-[var(--cui-accent)] data-[state=checked]:text-white data-[state=checked]:border-[var(--cui-accent)] hover:border-white/30 focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/50 focus-visible:ring-offset-1 focus-visible:ring-offset-background aria-invalid:ring-destructive/25 aria-invalid:border-destructive size-[18px] shrink-0 rounded-[4px] border transition-[background-color,border-color,transform] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] active:scale-95 outline-none disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer",
        className
      )}
      {...props}
    >
      <CheckboxPrimitive.Indicator
        data-slot="checkbox-indicator"
        className="grid place-content-center text-current transition-none"
      >
        <CheckIcon className="size-3 stroke-[2.5]" />
      </CheckboxPrimitive.Indicator>
    </CheckboxPrimitive.Root>
  )
}

export { Checkbox }
