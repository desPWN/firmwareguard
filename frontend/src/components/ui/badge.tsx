import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { Slot } from "radix-ui"

import { cn } from "@/lib/utils"

const badgeVariants = cva(
  "inline-flex items-center justify-center rounded-md border border-transparent px-2 py-0.5 text-[11px] font-medium w-fit whitespace-nowrap shrink-0 [&>svg]:size-3 gap-1 [&>svg]:pointer-events-none focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:ring-[2px] transition-colors duration-100 overflow-hidden",
  {
    variants: {
      variant: {
        default:
          "bg-primary text-primary-foreground",
        accent:
          "bg-[var(--cui-accent-subtle)] border-[var(--cui-accent-border)] text-[#ff874d]",
        secondary:
          "bg-[var(--cui-tint)] text-muted-foreground border-border",
        destructive:
          "bg-red-500/12 text-red-400 border-red-500/30",
        outline:
          "border-border bg-[var(--cui-base-0)] text-foreground",
        ghost:
          "text-muted-foreground",
        link:
          "text-[var(--cui-accent)] underline-offset-4 hover:underline",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

function Badge({
  className,
  variant = "default",
  asChild = false,
  ...props
}: React.ComponentProps<"span"> &
  VariantProps<typeof badgeVariants> & { asChild?: boolean }) {
  const Comp = asChild ? Slot.Root : "span"

  return (
    <Comp
      data-slot="badge"
      data-variant={variant}
      className={cn(badgeVariants({ variant }), className)}
      {...props}
    />
  )
}

export { Badge, badgeVariants }
