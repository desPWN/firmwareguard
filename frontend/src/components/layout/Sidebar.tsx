import { useEffect } from 'react'
import { NavLink, Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import {
  Check,
  ChevronsUpDown,
  FolderOpen,
  HelpCircle,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
} from 'lucide-react'
import firmwareguardIcon from '@/assets/firmwareguard_logo.png'
import { useAuth } from '@/components/auth/authContext'
import { useProjectStore } from '@/stores/projectStore'
import { SignalLamp, type SignalTone } from '@/components/ui/split-flap'
import { PixelLoader } from '@/components/ui/coderabbit-loader'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  PROJECT_PILLARS,
  getActivePillar,
  getCurrentProjectSuffix,
} from './navigation'

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
  onOpenSearch?: () => void
}

function projectStatusTone(status: string): SignalTone {
  if (status === 'ready') return 'green'
  if (status === 'unpacking') return 'amber'
  if (status === 'error') return 'red'
  return 'idle'
}

function SidebarNavButton({
  to,
  end,
  active,
  icon: Icon,
  label,
  right,
}: {
  to: string
  end?: boolean
  active?: boolean
  icon: React.ComponentType<{ className?: string }>
  label: string
  right?: React.ReactNode
}) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) => {
        const on = active ?? isActive
        return `group/nav relative flex h-8 items-center justify-between gap-2 rounded-lg px-2.5 text-[13px] transition-colors duration-100 ${
          on ? 'text-foreground font-medium' : 'text-muted-foreground hover:text-foreground'
        }`
      }}
    >
      {({ isActive }) => {
        const on = active ?? isActive
        return (
          <>
            <span
              aria-hidden="true"
              className={`pointer-events-none absolute rounded-lg bg-[var(--cui-tint)] transition-[inset,opacity] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                on
                  ? 'inset-0 opacity-100'
                  : 'inset-1 opacity-0 group-hover/nav:inset-0 group-hover/nav:opacity-100'
              }`}
            />
            <span className="relative z-10 flex min-w-0 items-center gap-2.5">
              <Icon
                className={`h-4 w-4 shrink-0 transition-colors ${
                  on ? 'text-[var(--cui-accent)]' : 'text-muted-foreground group-hover/nav:text-foreground'
                }`}
              />
              <span className="truncate">{label}</span>
            </span>
            {right && <span className="relative z-10 shrink-0">{right}</span>}
          </>
        )
      }}
    </NavLink>
  )
}

export default function Sidebar({ collapsed, onToggle, onOpenSearch }: SidebarProps) {
  const { pathname } = useLocation()
  const { projectId: activeProjectId } = useParams<{ projectId: string }>()
  const navigate = useNavigate()
  const projects = useProjectStore((s) => s.projects)
  const currentProject = useProjectStore((s) => s.currentProject)
  const fetchProjects = useProjectStore((s) => s.fetchProjects)
  const { authEnabled, logout } = useAuth()

  useEffect(() => {
    fetchProjects()
  }, [fetchProjects])

  const activeProject =
    (activeProjectId && currentProject?.id === activeProjectId ? currentProject : null) ||
    (activeProjectId ? projects.find((p) => p.id === activeProjectId) : null)

  const activePillar = activeProjectId ? getActivePillar(pathname, activeProjectId) : null
  const currentSuffix = getCurrentProjectSuffix(pathname, activeProjectId)

  const switchProject = (targetId: string) => {
    if (activeProjectId && currentSuffix) {
      navigate(`/projects/${targetId}${currentSuffix}`)
    } else {
      navigate(`/projects/${targetId}`)
    }
  }

  return (
    <aside
      aria-label="Global navigation"
      className={`flex h-full shrink-0 flex-col bg-sidebar text-sidebar-foreground transition-[width] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)] overflow-hidden ${
        collapsed ? 'w-14 items-center' : 'w-[256px]'
      }`}
    >
      {/* Top Workspace / Project Switcher Bar (CodeRabbit Style) */}
      <div
        className={`flex h-12 shrink-0 items-center ${
          collapsed ? 'w-full justify-center px-2' : 'gap-1.5 px-3 pt-1'
        }`}
      >
        {collapsed ? (
          <button
            type="button"
            onClick={onToggle}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer"
            title="Expand sidebar"
            aria-label="Expand sidebar"
          >
            <img src={firmwareguardIcon} alt="FirmwareGuard" className="h-5 w-5 invert" />
          </button>
        ) : (
          <>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  className="flex h-8 min-w-0 flex-1 items-center gap-2 rounded-lg px-2 text-left transition-colors duration-100 hover:bg-[var(--cui-tint)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer"
                >
                  <img
                    src={firmwareguardIcon}
                    alt="FirmwareGuard"
                    className="h-5 w-5 shrink-0 invert"
                  />
                  <span className="min-w-0 flex-1 truncate text-[13px] font-semibold tracking-tight text-foreground">
                    {activeProject ? activeProject.name : 'FirmwareGuard'}
                  </span>
                  {activeProject && (
                    activeProject.status === 'unpacking' ? (
                      <PixelLoader size="xs" tone="accent" />
                    ) : (
                      <SignalLamp
                        tone={projectStatusTone(activeProject.status)}
                        label={`Status: ${activeProject.status}`}
                      />
                    )
                  )}
                  <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-[var(--cui-text-tertiary)]" />
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start" className="w-[232px]">
                <DropdownMenuLabel className="text-[11px] font-medium text-muted-foreground">
                  Firmware Targets ({projects.length})
                </DropdownMenuLabel>
                {projects.length === 0 ? (
                  <div className="px-2 py-2 text-xs text-muted-foreground">No projects yet</div>
                ) : (
                  projects.map((p) => {
                    const selected = p.id === activeProjectId
                    return (
                      <DropdownMenuItem
                        key={p.id}
                        onClick={() => switchProject(p.id)}
                        className="flex items-center justify-between gap-2 cursor-pointer"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <SignalLamp tone={projectStatusTone(p.status)} />
                          <span className="truncate font-mono text-xs">{p.name}</span>
                        </span>
                        {selected && <Check className="h-3.5 w-3.5 shrink-0 text-[var(--cui-accent)]" />}
                      </DropdownMenuItem>
                    )
                  })
                )}
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  onClick={() => navigate('/projects')}
                  className="cursor-pointer text-xs"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  All Projects
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>

            <button
              type="button"
              onClick={onToggle}
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer"
              title="Collapse sidebar"
              aria-label="Collapse sidebar"
            >
              <PanelLeftClose className="h-4 w-4" />
            </button>
          </>
        )}
      </div>

      {/* CodeRabbit Search Ctrl+K Trigger */}
      <div className={collapsed ? 'px-2 py-2' : 'px-3 py-2'}>
        {collapsed ? (
          <button
            type="button"
            onClick={onOpenSearch}
            title="Search (Ctrl K)"
            aria-label="Search"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
          >
            <Search className="h-4 w-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={onOpenSearch}
            className="flex h-8 w-full items-center justify-between rounded-lg border border-white/[0.06] bg-[var(--cui-tint)]/80 px-2.5 text-xs text-muted-foreground transition-[background-color,border-color,color] duration-100 hover:border-white/12 hover:bg-[var(--cui-tint)] hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <Search className="h-3.5 w-3.5 text-muted-foreground" />
              <span>Search</span>
            </span>
            <kbd className="font-mono text-[11px] text-[var(--cui-text-tertiary)]">Ctrl K</kbd>
          </button>
        )}
      </div>

      {collapsed ? (
        <nav className="flex flex-1 flex-col items-center gap-1.5 py-2">
          <button
            type="button"
            onClick={onToggle}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
            title="Expand navigation"
            aria-label="Expand navigation"
          >
            <PanelLeftOpen className="h-4 w-4" />
          </button>

          {activeProjectId ? (
            PROJECT_PILLARS.map((pillar) => {
              const isOn = activePillar?.id === pillar.id
              return (
                <Link
                  key={pillar.id}
                  to={`/projects/${activeProjectId}${pillar.defaultSuffix}`}
                  title={pillar.label}
                  className={`flex h-8 w-8 items-center justify-center rounded-lg transition-colors duration-100 ${
                    isOn
                      ? 'bg-[var(--cui-tint)] text-[var(--cui-accent)]'
                      : 'text-muted-foreground hover:bg-[var(--cui-tint)]/70 hover:text-foreground'
                  }`}
                >
                  <pillar.icon className="h-4 w-4" />
                </Link>
              )
            })
          ) : (
            <NavLink
              to="/projects"
              title="Projects"
              className={({ isActive }) =>
                `flex h-8 w-8 items-center justify-center rounded-lg transition-colors duration-100 ${
                  isActive
                    ? 'bg-[var(--cui-tint)] text-foreground'
                    : 'text-muted-foreground hover:bg-[var(--cui-tint)]/70 hover:text-foreground'
                }`
              }
            >
              <FolderOpen className="h-4 w-4" />
            </NavLink>
          )}
        </nav>
      ) : (
        <nav className="flex flex-1 flex-col overflow-y-auto px-2.5 py-2">
          {activeProjectId ? (
            /* 5 Focused Workflow Pillars (CodeRabbit Two-Level Architecture) */
            <div className="space-y-1">
              {PROJECT_PILLARS.map((pillar) => (
                <SidebarNavButton
                  key={pillar.id}
                  to={`/projects/${activeProjectId}${pillar.defaultSuffix}`}
                  active={activePillar?.id === pillar.id}
                  icon={pillar.icon}
                  label={pillar.label}
                  right={
                    pillar.tabs.length > 1 ? (
                      <span className="font-mono text-[11px] tabular-nums text-[var(--cui-text-tertiary)]">
                        {pillar.tabs.length}
                      </span>
                    ) : undefined
                  }
                />
              ))}
            </div>
          ) : (
            /* Workspace-level view when on /projects or /help */
            <div className="space-y-3">
              <div className="space-y-1">
                <SidebarNavButton
                  to="/projects"
                  end
                  icon={FolderOpen}
                  label="All Projects"
                  right={
                    <span className="font-mono text-[11px] tabular-nums text-[var(--cui-text-tertiary)]">
                      {projects.length}
                    </span>
                  }
                />
              </div>

              {projects.length > 0 && (
                <>
                  <div className="mx-1 border-t border-border" />
                  <div className="space-y-0.5">
                    {projects.map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => navigate(`/projects/${p.id}`)}
                        className="group/p relative flex h-8 w-full items-center justify-between gap-2 rounded-lg px-2.5 text-left text-[13px] text-muted-foreground transition-colors duration-100 hover:text-foreground cursor-pointer"
                      >
                        <span
                          aria-hidden="true"
                          className="pointer-events-none absolute inset-1 rounded-lg bg-[var(--cui-tint)] opacity-0 transition-[inset,opacity] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] group-hover/p:inset-0 group-hover/p:opacity-100"
                        />
                        <span className="relative z-10 min-w-0 truncate font-mono text-xs">
                          {p.name}
                        </span>
                        <span className="relative z-10 shrink-0">
                          {p.status === 'unpacking' ? (
                            <PixelLoader size="xs" tone="accent" />
                          ) : (
                            <SignalLamp
                              tone={projectStatusTone(p.status)}
                              label={`Status: ${p.status}`}
                            />
                          )}
                        </span>
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}

          {/* Lower Workspace Links (pinned above footer like CodeRabbit Scopes / Org settings) */}
          <div className="mt-auto pt-4 space-y-1">
            {activeProjectId && (
              <>
                <div className="mx-1 mb-2 border-t border-border" />
                <SidebarNavButton
                  to="/projects"
                  end
                  icon={FolderOpen}
                  label="All Projects"
                  right={
                    <span className="font-mono text-[11px] tabular-nums text-[var(--cui-text-tertiary)]">
                      {projects.length}
                    </span>
                  }
                />
              </>
            )}
            <SidebarNavButton to="/help" icon={HelpCircle} label="Help & MCP Guide" />
          </div>
        </nav>
      )}

      {/* Compact Footer */}
      <div
        className={`border-t border-border ${
          collapsed ? 'w-full py-3 flex flex-col items-center gap-1.5' : 'px-3 py-2.5'
        }`}
      >
        {collapsed ? (
          <>
            <NavLink
              to="/help"
              title="Help & MCP Guide"
              aria-label="Help & MCP Guide"
              className={({ isActive }) =>
                `flex h-8 w-8 items-center justify-center rounded-lg transition-colors duration-100 ${
                  isActive
                    ? 'bg-[var(--cui-tint)] text-foreground'
                    : 'text-muted-foreground hover:bg-[var(--cui-tint)]/70 hover:text-foreground'
                }`
              }
            >
              <HelpCircle className="h-4 w-4" />
            </NavLink>
            {authEnabled && (
              <button
                type="button"
                onClick={() => void logout()}
                title="Sign out"
                aria-label="Sign out"
                className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)]/70 hover:text-foreground cursor-pointer"
              >
                <LogOut className="h-4 w-4" />
              </button>
            )}
          </>
        ) : (
          <div className="flex items-center justify-between gap-2 rounded-lg px-2 py-1">
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-foreground">FirmwareGuard</div>
              <div className="truncate text-[11px] text-[var(--cui-text-tertiary)]">
                Local Workbench
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {authEnabled && (
                <button
                  type="button"
                  onClick={() => void logout()}
                  title="Sign out"
                  aria-label="Sign out"
                  className="flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              )}
              <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" title="Local session active" />
            </div>
          </div>
        )}
      </div>
    </aside>
  )
}
