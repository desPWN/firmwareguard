import * as React from 'react'
import { cn } from '@/lib/utils'

type PixelLoaderSize = 'xs' | 'sm' | 'md' | 'lg'
type PixelLoaderTone = 'neutral' | 'accent'
type PixelLoaderPattern = 'trail' | 'wave' | 'radiate' | 'flicker'

const SIZE_MAP: Record<PixelLoaderSize, { box: string; cell: string; gap: string }> = {
  xs: { box: 'size-3', cell: 'size-[3px]', gap: 'gap-[1.5px]' },
  sm: { box: 'size-3.5', cell: 'size-[3.5px]', gap: 'gap-[1.5px]' },
  md: { box: 'size-4', cell: 'size-[4px]', gap: 'gap-[2px]' },
  lg: { box: 'size-5', cell: 'size-[5px]', gap: 'gap-[2.5px]' },
}

const TRAIL_STEP: Record<number, number> = {
  0: 0,
  1: 1,
  2: 2,
  5: 3,
  8: 4,
  7: 5,
  6: 6,
  3: 7,
  4: -1,
}

const WAVE_DELAY_MS = [0, 90, 180, 90, 180, 270, 180, 270, 360]
const RADIATE_DELAY_MS = [240, 120, 240, 120, 0, 120, 240, 120, 240]
const FLICKER_KEYFRAMES = [
  'pxs-flicker-a',
  'pxs-flicker-b',
  'pxs-flicker-c',
  'pxs-flicker-b',
  'pxs-flicker-c',
  'pxs-flicker-a',
  'pxs-flicker-c',
  'pxs-flicker-a',
  'pxs-flicker-b',
]

function cellAnimationStyle(idx: number, pattern: PixelLoaderPattern): React.CSSProperties {
  if (pattern === 'trail') {
    const step = TRAIL_STEP[idx]
    if (step === -1) {
      return { animation: 'pxs-wave 1.1s ease-in-out 0.2s infinite' }
    }
    return {
      animation: `pxs-trail-5 1.04s linear ${step * 130}ms infinite`,
    }
  }
  if (pattern === 'wave') {
    return {
      animation: `pxs-wave 1.1s ease-in-out ${WAVE_DELAY_MS[idx]}ms infinite`,
    }
  }
  if (pattern === 'radiate') {
    return {
      animation: `pxs-radiate 1.05s ease-out ${RADIATE_DELAY_MS[idx]}ms infinite`,
    }
  }
  return {
    animation: `${FLICKER_KEYFRAMES[idx]} 960ms steps(1, end) ${(idx % 3) * 140}ms infinite`,
  }
}

export function PixelLoader({
  size = 'md',
  tone = 'neutral',
  pattern = 'trail',
  label,
  className,
}: {
  size?: PixelLoaderSize
  tone?: PixelLoaderTone
  pattern?: PixelLoaderPattern
  label?: string
  className?: string
}) {
  const dims = SIZE_MAP[size]
  const colorClass = tone === 'accent' ? 'bg-[var(--cui-accent)]' : 'bg-current'

  return (
    <span
      role="status"
      aria-label={label || 'Loading'}
      className={cn('inline-flex items-center gap-2.5', className)}
    >
      <span
        aria-hidden="true"
        className={cn('grid shrink-0 grid-cols-3 place-items-center', dims.box, dims.gap)}
      >
        {Array.from({ length: 9 }).map((_, idx) => (
          <span
            key={idx}
            className={cn('pxs-cell block', dims.cell, colorClass)}
            style={cellAnimationStyle(idx, pattern)}
          />
        ))}
      </span>
      {label && <span className="text-sm text-foreground/90">{label}</span>}
    </span>
  )
}

export function PixelSkeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('cr-skeleton', className)} />
}

export function PageLoadingSkeleton({
  label = 'Loading.',
  className,
}: {
  label?: string
  className?: string
}) {
  return (
    <div className={cn('space-y-6', className)} aria-busy="true" aria-label={label}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-2">
          <PixelSkeleton className="h-6 w-52" />
          <PixelSkeleton className="h-3.5 w-80 max-w-full" />
        </div>
        <div className="flex items-center gap-2">
          <PixelSkeleton className="h-8 w-28 rounded-lg" />
          <PixelSkeleton className="h-8 w-28 rounded-lg" />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <div
            key={i}
            className="rounded-xl border border-border bg-card p-4 space-y-2.5"
          >
            <PixelSkeleton className="h-3 w-24" />
            <PixelSkeleton className="h-7 w-16" />
            <PixelSkeleton className="h-3 w-32" />
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-border bg-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-border bg-[var(--cui-base-2)] px-4 py-3">
          <PixelSkeleton className="h-4 w-40" />
          <PixelLoader size="xs" label={label} className="text-xs text-muted-foreground" />
        </div>
        <div className="divide-y divide-border/70 p-4 space-y-3">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="flex items-center justify-between gap-4 pt-3 first:pt-0">
              <div className="space-y-1.5 flex-1">
                <PixelSkeleton className="h-4 w-48" />
                <PixelSkeleton className="h-3 w-72 max-w-full" />
              </div>
              <PixelSkeleton className="h-6 w-20 rounded-md" />
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

export function SplitWorkbenchSkeleton({
  fullBleed = true,
  label = 'Loading workspace.',
  className,
}: {
  fullBleed?: boolean
  label?: string
  className?: string
}) {
  return (
    <div
      aria-busy="true"
      aria-label={label}
      className={cn(
        'flex flex-col bg-background',
        fullBleed ? '-m-6 h-[calc(100vh-4rem-2px)]' : 'h-full w-full',
        className,
      )}
    >
      {/* Top action strip skeleton */}
      <div className="flex items-center justify-between gap-4 border-b border-border px-6 py-3.5">
        <div className="flex items-center gap-3">
          <PixelSkeleton className="h-5 w-36" />
          <PixelSkeleton className="h-5 w-24 rounded-full" />
        </div>
        <div className="flex items-center gap-2">
          <PixelSkeleton className="h-8 w-24 rounded-lg" />
          <PixelSkeleton className="h-8 w-8 rounded-lg" />
        </div>
      </div>

      {/* Two-column CodeRabbit split skeleton */}
      <div className="flex flex-1 flex-col overflow-hidden lg:flex-row">
        <div className="w-full shrink-0 border-b border-border p-5 space-y-4 lg:w-[360px] lg:border-b-0 lg:border-r">
          <div className="space-y-2">
            <PixelSkeleton className="h-3 w-20" />
            <PixelSkeleton className="h-9 w-full rounded-lg" />
          </div>
          <PixelSkeleton className="h-9 w-full rounded-lg" />
          <div className="space-y-2 pt-1">
            <PixelSkeleton className="h-3 w-24" />
            <PixelSkeleton className="h-9 w-full rounded-lg" />
          </div>
          <div className="divide-y divide-border border-y border-border">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="flex items-center justify-between py-3">
                <PixelSkeleton className="h-3.5 w-36" />
                <PixelSkeleton className="h-5 w-10 rounded-full" />
              </div>
            ))}
          </div>
          <div className="flex gap-2 pt-2">
            <PixelSkeleton className="h-9 flex-1 rounded-lg" />
            <PixelSkeleton className="h-9 flex-1 rounded-lg" />
          </div>
        </div>

        <div className="flex-1 p-6 space-y-5 overflow-hidden">
          <div className="rounded-xl border border-border bg-card p-5 space-y-4">
            <div className="flex items-center justify-between">
              <PixelSkeleton className="h-4 w-44" />
              <PixelLoader size="xs" label={label} className="text-xs text-muted-foreground" />
            </div>
            <div className="divide-y divide-border/70">
              {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="flex items-center justify-between gap-4 py-3.5 first:pt-1 last:pb-0">
                  <div className="space-y-2 flex-1">
                    <PixelSkeleton className="h-3.5 w-44" />
                    <PixelSkeleton className="h-3 w-72 max-w-full" />
                  </div>
                  <PixelSkeleton className="h-6 w-14 rounded-full" />
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-border bg-card p-5 space-y-3">
            <PixelSkeleton className="h-4 w-28" />
            <PixelSkeleton className="h-3 w-3/4" />
            <PixelSkeleton className="h-3 w-1/2" />
            <PixelSkeleton className="h-3 w-2/3" />
          </div>
        </div>
      </div>
    </div>
  )
}

export function GraphCanvasSkeleton({
  fullBleed = true,
  label = 'Building component map.',
  className,
}: {
  fullBleed?: boolean
  label?: string
  className?: string
}) {
  return (
    <div
      aria-busy="true"
      aria-label={label}
      className={cn(
        'cr-dot-matrix relative flex flex-col items-center justify-center overflow-hidden',
        fullBleed ? '-m-6 h-[calc(100vh-4rem-2px)]' : 'h-full w-full',
        className,
      )}
    >
      <div className="grid grid-cols-3 gap-8 opacity-65">
        {Array.from({ length: 6 }).map((_, i) => (
          <div
            key={i}
            className="w-36 rounded-xl border border-border bg-card p-3 space-y-2"
          >
            <PixelSkeleton className="h-3.5 w-20" />
            <PixelSkeleton className="h-2.5 w-28" />
          </div>
        ))}
      </div>
      <div className="mt-6 rounded-lg border border-border bg-card/95 px-4 py-2 elevation-cui-low">
        <PixelLoader size="sm" tone="accent" label={label} className="text-xs text-muted-foreground" />
      </div>
    </div>
  )
}

export function RouteSkeleton({
  pathname,
  inMain = false,
}: {
  pathname: string
  inMain?: boolean
}) {
  if (pathname.includes('/map')) {
    return <GraphCanvasSkeleton fullBleed={inMain} />
  }
  if (
    pathname.includes('/explore') ||
    pathname.includes('/emulation') ||
    pathname.includes('/fuzzing') ||
    pathname.includes('/hardware')
  ) {
    return <SplitWorkbenchSkeleton fullBleed={inMain} />
  }
  return inMain ? (
    <PageLoadingSkeleton />
  ) : (
    <div className="p-6">
      <PageLoadingSkeleton />
    </div>
  )
}

export function CardGridSkeleton({ count = 6 }: { count?: number }) {
  return (
    <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3" aria-busy="true">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className="flex h-36 flex-col justify-between rounded-xl border border-border bg-card p-4"
        >
          <div className="space-y-2">
            <PixelSkeleton className="h-4 w-40" />
            <PixelSkeleton className="h-3 w-56 max-w-full" />
          </div>
          <div className="flex items-center justify-between pt-2">
            <PixelSkeleton className="h-5 w-16 rounded-md" />
            <PixelSkeleton className="h-3 w-20" />
          </div>
        </div>
      ))}
    </div>
  )
}

export function CenteredPixelLoader({
  label = 'Loading.',
  tone = 'neutral',
  className,
}: {
  label?: string
  tone?: PixelLoaderTone
  className?: string
}) {
  return (
    <div
      className={cn(
        'flex min-h-[260px] w-full flex-col items-center justify-center gap-3 text-muted-foreground',
        className,
      )}
    >
      <PixelLoader size="md" tone={tone} label={label} />
    </div>
  )
}

export function DotMatrixEmpty({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon?: React.ReactNode
  title: React.ReactNode
  description?: React.ReactNode
  action?: React.ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        'cr-dot-matrix flex flex-col items-center justify-center gap-3.5 rounded-xl border border-border px-6 py-14 text-center',
        className,
      )}
    >
      {icon && (
        <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-[var(--cui-base-2)] text-muted-foreground elevation-cui-low">
          {icon}
        </div>
      )}
      <div className="max-w-md space-y-1">
        <p className="text-sm font-semibold text-foreground">{title}</p>
        {description && (
          <p className="text-xs leading-relaxed text-muted-foreground">{description}</p>
        )}
      </div>
      {action && <div className="pt-1">{action}</div>}
    </div>
  )
}

export type TabPanelSkeletonVariant = 'table' | 'list' | 'code'

const TABLE_ROW_WIDTHS = ['w-36', 'w-44', 'w-32', 'w-48', 'w-40', 'w-36']
const CODE_LINE_WIDTHS = ['w-4/5', 'w-2/3', 'w-3/4', 'w-1/2', 'w-5/6', 'w-2/5', 'w-3/5', 'w-3/4']

export function TabPanelSkeleton({
  variant = 'table',
  rows = 6,
  label,
  className,
}: {
  variant?: TabPanelSkeletonVariant
  rows?: number
  label?: string
  className?: string
}) {
  if (variant === 'code') {
    return (
      <div
        className={cn('space-y-3 p-4', className)}
        aria-busy="true"
        aria-live="polite"
      >
        <div className="flex items-center justify-between border-b border-border pb-3">
          <PixelSkeleton className="h-3.5 w-40" />
          <PixelLoader size="xs" label={label ?? 'Loading view.'} className="text-xs text-muted-foreground" />
        </div>
        <div className="space-y-2.5 pt-1">
          {Array.from({ length: Math.max(rows, 8) }).map((_, i) => (
            <div key={i} className="flex items-center gap-3">
              <PixelSkeleton className="h-3 w-7 shrink-0 opacity-60" />
              <PixelSkeleton
                className={cn('h-3', CODE_LINE_WIDTHS[i % CODE_LINE_WIDTHS.length])}
              />
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (variant === 'list') {
    return (
      <div className={cn('space-y-4', className)} aria-busy="true" aria-live="polite">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <PixelSkeleton className="h-8 w-56 rounded-lg" />
            <PixelSkeleton className="h-8 w-44 rounded-lg" />
          </div>
          <PixelSkeleton className="h-3.5 w-24" />
        </div>

        <div className="overflow-hidden rounded-xl border border-border bg-card divide-y divide-border/70">
          {Array.from({ length: rows }).map((_, i) => (
            <div key={i} className="flex items-center justify-between gap-4 px-5 py-3.5">
              <div className="space-y-2">
                <PixelSkeleton className={cn('h-3.5', TABLE_ROW_WIDTHS[i % TABLE_ROW_WIDTHS.length])} />
                <PixelSkeleton className="h-2.5 w-60 max-w-full opacity-75" />
              </div>
              <div className="flex items-center gap-5 shrink-0">
                <PixelSkeleton className="hidden sm:block h-3 w-14" />
                <PixelSkeleton className="h-3.5 w-16" />
              </div>
            </div>
          ))}
        </div>
      </div>
    )
  }

  return (
    <div className={cn('space-y-4', className)} aria-busy="true" aria-live="polite">
      <div className="overflow-hidden rounded-xl border border-border bg-card">
        <div className="flex items-center justify-between border-b border-border px-5 py-3.5">
          <div className="space-y-1.5">
            <PixelSkeleton className="h-4 w-44" />
            <PixelSkeleton className="h-3 w-72 max-w-full opacity-75" />
          </div>
          {label ? (
            <PixelLoader size="xs" label={label} className="text-xs text-muted-foreground" />
          ) : (
            <PixelSkeleton className="h-3.5 w-14" />
          )}
        </div>
        <div className="flex items-center justify-between border-b border-border bg-[var(--cui-base-0)]/55 px-5 py-2.5">
          <div className="flex items-center gap-8">
            <PixelSkeleton className="h-3 w-16" />
            <PixelSkeleton className="h-3 w-24" />
            <PixelSkeleton className="hidden sm:block h-3 w-20" />
            <PixelSkeleton className="hidden md:block h-3 w-28" />
          </div>
          <PixelSkeleton className="h-3 w-16" />
        </div>
        <div className="divide-y divide-border/70">
          {Array.from({ length: rows }).map((_, i) => (
            <div key={i} className="flex items-center justify-between gap-4 px-5 py-3">
              <div className="flex items-center gap-6 min-w-0">
                <PixelSkeleton className="h-3 w-16 shrink-0" />
                <PixelSkeleton
                  className={cn('h-3', TABLE_ROW_WIDTHS[i % TABLE_ROW_WIDTHS.length])}
                />
                <PixelSkeleton className="hidden md:block h-3 w-24 opacity-75" />
              </div>
              <PixelSkeleton className="h-3 w-20 shrink-0" />
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

export function TabPanelTransition<T extends string>({
  activeKey,
  variant = 'table',
  rows = 6,
  loading = false,
  label,
  className,
  contentClassName,
  children,
}: {
  activeKey: T
  variant?: TabPanelSkeletonVariant
  rows?: number
  loading?: boolean
  label?: string
  className?: string
  contentClassName?: string
  children: React.ReactNode | ((renderedKey: T) => React.ReactNode)
}) {
  const [renderedKey, setRenderedKey] = React.useState<T>(activeKey)
  const [phase, setPhase] = React.useState<'idle' | 'loading' | 'fading'>('idle')
  const prevKeyRef = React.useRef<T>(activeKey)

  React.useEffect(() => {
    if (prevKeyRef.current === activeKey) return
    prevKeyRef.current = activeKey

    const reduceMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches

    if (reduceMotion) {
      setRenderedKey(activeKey)
      setPhase('idle')
      return
    }

    setPhase('loading')

    const mountTimer = window.setTimeout(() => {
      React.startTransition(() => {
        setRenderedKey(activeKey)
      })
    }, 24)

    const fadeTimer = window.setTimeout(() => {
      setPhase('fading')
    }, 210)

    const doneTimer = window.setTimeout(() => {
      setPhase('idle')
    }, 330)

    return () => {
      window.clearTimeout(mountTimer)
      window.clearTimeout(fadeTimer)
      window.clearTimeout(doneTimer)
    }
  }, [activeKey])

  const showSkeleton = loading || phase !== 'idle'
  const hideContent = loading || phase === 'loading'
  const content = typeof children === 'function' ? children(renderedKey) : children

  return (
    <div className={cn('relative', showSkeleton && 'min-h-[340px]', className)}>
      <div
        className={cn(
          'transition-opacity duration-120 ease-[cubic-bezier(0.16,1,0.3,1)]',
          hideContent ? 'pointer-events-none select-none opacity-0' : 'opacity-100',
          contentClassName,
        )}
      >
        {content}
      </div>

      {showSkeleton && (
        <div
          aria-hidden={!loading}
          className={cn(
            'pointer-events-none absolute inset-0 z-10 overflow-hidden bg-background transition-opacity duration-120 ease-[cubic-bezier(0.16,1,0.3,1)]',
            !loading && phase === 'fading' ? 'opacity-0' : 'opacity-100',
          )}
        >
          <TabPanelSkeleton variant={variant} rows={rows} label={label} />
        </div>
      )}
    </div>
  )
}
