import { Suspense, useEffect, useMemo, useRef, useState } from 'react'
import { Outlet, useLocation, useNavigate, useParams } from 'react-router-dom'
import {
  Bug,
  Cpu,
  FolderOpen,
  FolderSearch,
  GitCompareArrows,
  HelpCircle,
  KeyRound,
  LayoutDashboard,
  Network,
  Package,
  PlayCircle,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import Sidebar from './Sidebar'
import Header from './Header'
import ErrorBoundary from '@/components/ErrorBoundary'
import { RouteSkeleton } from '@/components/ui/coderabbit-loader'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { useProjectStore } from '@/stores/projectStore'

interface QuickJumpItem {
  id: string
  label: string
  group: string
  to: string
  icon: React.ComponentType<{ className?: string }>
}

function QuickJumpDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const navigate = useNavigate()
  const { projectId } = useParams<{ projectId: string }>()
  const projects = useProjectStore((s) => s.projects)
  const [query, setQuery] = useState('')

  const handleOpenChange = (next: boolean) => {
    if (!next) setQuery('')
    onOpenChange(next)
  }

  const items = useMemo<QuickJumpItem[]>(() => {
    const list: QuickJumpItem[] = [
      { id: 'projects', label: 'All Projects', group: 'Workspace', to: '/projects', icon: FolderOpen },
      { id: 'help', label: 'Help & MCP Guide', group: 'Workspace', to: '/help', icon: HelpCircle },
    ]

    if (projectId) {
      const toolLinks: Array<[string, string, React.ComponentType<{ className?: string }>]> = [
        ['', 'Project Overview', LayoutDashboard],
        ['/explore', 'File Explorer', FolderSearch],
        ['/findings', 'Findings Tracker', ShieldAlert],
        ['/hardening', 'Binary Hardening', ShieldCheck],
        ['/secrets', 'Secrets & Credentials', KeyRound],
        ['/map', 'Component Map', Network],
        ['/sbom', 'SBOM & CVEs', Package],
        ['/emulation', 'QEMU Emulation', PlayCircle],
        ['/fuzzing', 'AFL++ Fuzzing', Bug],
        ['/compare', 'Firmware Comparison', GitCompareArrows],
        ['/hardware', 'Hardware Flash Extractor', Cpu],
      ]
      for (const [suffix, label, icon] of toolLinks) {
        list.push({
          id: `tool-${suffix || 'overview'}`,
          label,
          group: 'Current Project',
          to: `/projects/${projectId}${suffix}`,
          icon,
        })
      }
    }

    for (const p of projects) {
      list.push({
        id: `proj-${p.id}`,
        label: p.name,
        group: 'Firmware Projects',
        to: `/projects/${p.id}`,
        icon: FolderOpen,
      })
    }

    const q = query.trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (item) =>
        item.label.toLowerCase().includes(q) || item.group.toLowerCase().includes(q),
    )
  }, [projectId, projects, query])

  const handleSelect = (to: string) => {
    handleOpenChange(false)
    navigate(to)
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent
        showCloseButton={false}
        className="max-w-lg gap-0 overflow-hidden p-0"
      >
        <DialogTitle className="sr-only">Quick navigation</DialogTitle>
        <div className="flex items-center gap-2.5 border-b border-border px-3.5 py-3">
          <Search className="h-4 w-4 shrink-0 text-muted-foreground" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && items.length > 0) {
                e.preventDefault()
                handleSelect(items[0].to)
              }
            }}
            placeholder="Jump to a project, tool, or view..."
            className="w-full bg-transparent text-sm text-foreground placeholder:text-[var(--cui-text-tertiary)] outline-none"
          />
          <kbd className="rounded border border-border bg-[var(--cui-base-0)] px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-1.5">
          {items.length === 0 ? (
            <p className="px-3 py-8 text-center text-xs text-muted-foreground">
              No matching pages or projects
            </p>
          ) : (
            items.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.to)}
                className="flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left text-sm text-foreground/90 transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground focus-visible:bg-[var(--cui-tint)] focus-visible:outline-none cursor-pointer"
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  <item.icon className="h-4 w-4 shrink-0 text-muted-foreground" />
                  <span className="truncate">{item.label}</span>
                </span>
                <span className="shrink-0 text-[11px] text-[var(--cui-text-tertiary)]">
                  {item.group}
                </span>
              </button>
            ))
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

export default function AppLayout() {
  const { pathname } = useLocation()
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [searchOpen, setSearchOpen] = useState(false)
  const [routeTransition, setRouteTransition] = useState<{
    active: boolean
    fading: boolean
  }>({ active: false, fading: false })
  const prevPathRef = useRef(pathname)

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setSearchOpen((prev) => !prev)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  // Show a crisp, layout-matched CodeRabbit skeleton on tab switches while the target view hydrates
  useEffect(() => {
    if (prevPathRef.current === pathname) return
    prevPathRef.current = pathname

    const reduceMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduceMotion) return

    const startTimer = window.setTimeout(() => {
      setRouteTransition({ active: true, fading: false })
    }, 0)
    const fadeTimer = window.setTimeout(() => {
      setRouteTransition({ active: true, fading: true })
    }, 220)
    const doneTimer = window.setTimeout(() => {
      setRouteTransition({ active: false, fading: false })
    }, 340)

    return () => {
      window.clearTimeout(startTimer)
      window.clearTimeout(fadeTimer)
      window.clearTimeout(doneTimer)
    }
  }, [pathname])

  return (
    <div className="flex h-screen overflow-hidden bg-sidebar text-foreground">
      <Sidebar
        collapsed={!sidebarOpen}
        onToggle={() => setSidebarOpen((v) => !v)}
        onOpenSearch={() => setSearchOpen(true)}
      />
      <div className="my-2 mr-2 flex min-w-0 flex-1 flex-col overflow-hidden rounded-xl border border-border bg-background">
        <Header />
        <div className="relative flex flex-1 flex-col overflow-hidden">
          <main className="flex-1 overflow-auto bg-background p-6">
            <ErrorBoundary resetKey={pathname}>
              <Suspense fallback={<RouteSkeleton pathname={pathname} inMain />}>
                <Outlet />
              </Suspense>
            </ErrorBoundary>
          </main>

          {routeTransition.active && (
            <div
              aria-hidden="true"
              className={`pointer-events-none absolute inset-0 z-20 overflow-hidden bg-background transition-opacity duration-120 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                routeTransition.fading ? 'opacity-0' : 'opacity-100'
              }`}
            >
              <RouteSkeleton pathname={pathname} />
            </div>
          )}
        </div>
      </div>
      <QuickJumpDialog open={searchOpen} onOpenChange={setSearchOpen} />
    </div>
  )
}
