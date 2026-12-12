import { useEffect, useState } from 'react'
import { NavLink, Link, useParams, useNavigate } from 'react-router-dom'
import {
  PanelLeftClose,
  PanelLeftOpen,
  FolderOpen,
  ChevronRight,
  LayoutDashboard,
  FolderSearch,
  ShieldAlert,
  ShieldCheck,
  KeyRound,
  Network,
  Package,
  PlayCircle,
  Bug,
  GitCompareArrows,
  Cpu,
  HelpCircle,
  Search,
} from 'lucide-react'
import firmwareguardIcon from '@/assets/firmwareguard_logo.png'
import { useProjectStore } from '@/stores/projectStore'
import { SignalLamp, type SignalTone } from '@/components/ui/split-flap'
import { PixelLoader } from '@/components/ui/coderabbit-loader'

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
  onOpenSearch?: () => void
}

const projectSubPages = [
  { suffix: '', label: 'Overview', icon: LayoutDashboard, experimental: false },
  { suffix: '/explore', label: 'File Explorer', icon: FolderSearch, experimental: false },
  { suffix: '/findings', label: 'Findings', icon: ShieldAlert, experimental: false },
  { suffix: '/hardening', label: 'Binary Hardening', icon: ShieldCheck, experimental: false },
  { suffix: '/secrets', label: 'Secrets & Creds', icon: KeyRound, experimental: false },
  { suffix: '/map', label: 'Component Map', icon: Network, experimental: false },
  { suffix: '/sbom', label: 'SBOM & CVEs', icon: Package, experimental: false },
  { suffix: '/emulation', label: 'Emulation', icon: PlayCircle, experimental: false },
  { suffix: '/fuzzing', label: 'Fuzzing', icon: Bug, experimental: true },
  { suffix: '/compare', label: 'Compare', icon: GitCompareArrows, experimental: false },
  { suffix: '/hardware', label: 'Hardware Flash', icon: Cpu, experimental: false },
]

function projectStatusTone(status: string): SignalTone {
  if (status === 'ready') return 'green'
  if (status === 'unpacking') return 'amber'
  if (status === 'error') return 'red'
  return 'idle'
}

export default function Sidebar({ collapsed, onToggle, onOpenSearch }: SidebarProps) {
  const { projectId: activeProjectId } = useParams<{ projectId: string }>()
  const navigate = useNavigate()
  const projects = useProjectStore((s) => s.projects)
  const fetchProjects = useProjectStore((s) => s.fetchProjects)
  const [expandedId, setExpandedId] = useState<string | null>(null)

  useEffect(() => {
    fetchProjects()
  }, [fetchProjects])

  useEffect(() => {
    if (activeProjectId) {
      setExpandedId(activeProjectId)
    }
  }, [activeProjectId])

  const toggleExpand = (id: string) => {
    setExpandedId((prev) => (prev === id ? null : id))
  }

  return (
    <aside
      aria-label="Global navigation"
      className={`flex h-full shrink-0 flex-col bg-sidebar text-sidebar-foreground transition-[width] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)] overflow-hidden ${
        collapsed ? 'w-14 items-center' : 'w-[256px]'
      }`}
    >
      {/* Top Brand Bar */}
      <div
        className={`flex h-12 shrink-0 items-center ${
          collapsed ? 'w-full justify-center px-2' : 'gap-2.5 px-3.5 pt-1'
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
            <Link
              to="/projects"
              title="FirmwareGuard Projects"
              className="flex min-w-0 items-center gap-2 rounded-lg px-1 py-1 transition-colors duration-100 hover:bg-[var(--cui-tint)]"
            >
              <img src={firmwareguardIcon} alt="FirmwareGuard" className="h-5 w-5 shrink-0 invert" />
              <span className="truncate text-sm font-semibold tracking-tight text-foreground">
                FirmwareGuard
              </span>
            </Link>
            <button
              type="button"
              onClick={onToggle}
              className="ml-auto flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors duration-100 hover:bg-[var(--cui-tint)] hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer"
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
        </nav>
      ) : (
        <>
          {/* Primary Navigation */}
          <div className="px-2.5 pt-1 pb-2">
            <NavLink
              to="/projects"
              end
              className={({ isActive }) =>
                `group/nav relative flex h-8 items-center justify-between rounded-lg px-2.5 text-[13px] font-medium transition-colors duration-100 ${
                  isActive
                    ? 'text-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  <span
                    aria-hidden="true"
                    className={`pointer-events-none absolute rounded-lg bg-[var(--cui-tint)] transition-[inset,opacity] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                      isActive
                        ? 'inset-0 opacity-100'
                        : 'inset-1 opacity-0 group-hover/nav:inset-0 group-hover/nav:opacity-100'
                    }`}
                  />
                  <span className="relative z-10 flex items-center gap-2.5">
                    <FolderOpen className="h-4 w-4 shrink-0" />
                    <span>Projects</span>
                  </span>
                  <span className="relative z-10 font-mono text-[11px] tabular-nums text-[var(--cui-text-tertiary)]">
                    {projects.length}
                  </span>
                </>
              )}
            </NavLink>
          </div>

          <div className="mx-3 border-t border-border" />

          {/* Project Tree */}
          <nav className="flex-1 overflow-y-auto px-2.5 py-2.5 space-y-1">
            {projects.length === 0 && (
              <p className="px-2.5 py-2 text-xs text-[var(--cui-text-tertiary)]">
                No firmware targets yet
              </p>
            )}
            {projects.map((project) => {
              const isExpanded = expandedId === project.id
              const isActive = activeProjectId === project.id
              const isUnpacking = project.status === 'unpacking'

              return (
                <div key={project.id} className="space-y-0.5">
                  <button
                    type="button"
                    onClick={() => toggleExpand(project.id)}
                    className={`group/proj relative flex h-8 w-full items-center gap-2 rounded-lg px-2.5 text-[13px] transition-colors duration-100 cursor-pointer ${
                      isActive
                        ? 'text-foreground font-medium'
                        : 'text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`pointer-events-none absolute rounded-lg bg-[var(--cui-tint)] transition-[inset,opacity] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                        isActive
                          ? 'inset-0 opacity-100'
                          : 'inset-1 opacity-0 group-hover/proj:inset-0 group-hover/proj:opacity-80'
                      }`}
                    />
                    <ChevronRight
                      className={`relative z-10 h-3.5 w-3.5 shrink-0 text-[var(--cui-text-tertiary)] transition-transform duration-150 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                        isExpanded ? 'rotate-90 text-foreground' : ''
                      }`}
                    />
                    <span className="relative z-10 min-w-0 flex-1 truncate text-left font-mono text-xs">
                      {project.name}
                    </span>
                    <span className="relative z-10 shrink-0">
                      {isUnpacking ? (
                        <PixelLoader size="xs" tone="accent" />
                      ) : (
                        <SignalLamp
                          tone={projectStatusTone(project.status)}
                          label={`Status: ${project.status}`}
                        />
                      )}
                    </span>
                  </button>

                  {isExpanded && (
                    <div className="ml-3.5 space-y-0.5 border-l border-border pl-2 py-0.5">
                      {projectSubPages.map((page) => (
                        <NavLink
                          key={page.suffix}
                          to={`/projects/${project.id}${page.suffix}`}
                          end={page.suffix === ''}
                          onClick={(e) => {
                            e.stopPropagation()
                            navigate(`/projects/${project.id}${page.suffix}`)
                          }}
                          className={({ isActive: linkActive }) =>
                            `group/sub relative flex h-8 items-center justify-between gap-2 rounded-lg px-2.5 text-[13px] transition-colors duration-100 ${
                              linkActive
                                ? 'text-foreground font-medium'
                                : 'text-muted-foreground hover:text-foreground'
                            }`
                          }
                        >
                          {({ isActive: linkActive }) => (
                            <>
                              <span
                                aria-hidden="true"
                                className={`pointer-events-none absolute rounded-lg bg-[var(--cui-tint)] transition-[inset,opacity] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                                  linkActive
                                    ? 'inset-0 opacity-100'
                                    : 'inset-1 opacity-0 group-hover/sub:inset-0 group-hover/sub:opacity-80'
                                }`}
                              />
                              <span className="relative z-10 flex min-w-0 items-center gap-2.5">
                                <page.icon
                                  className={`h-3.5 w-3.5 shrink-0 transition-colors ${
                                    linkActive ? 'text-[var(--cui-accent)]' : 'text-muted-foreground'
                                  }`}
                                />
                                <span className="truncate">{page.label}</span>
                              </span>
                              {page.experimental && (
                                <span className="relative z-10 rounded-md border border-[var(--cui-accent-border)] bg-[var(--cui-accent-subtle)] px-1.5 py-px text-[10px] font-medium text-[#ff874d]">
                                  Beta
                                </span>
                              )}
                            </>
                          )}
                        </NavLink>
                      ))}
                    </div>
                  )}
                </div>
              )
            })}
          </nav>
        </>
      )}

      {/* Footer Section */}
      <div className={`border-t border-border ${collapsed ? 'w-full py-3 flex justify-center' : 'p-2.5 space-y-1'}`}>
        {collapsed ? (
          <NavLink
            to="/help"
            title="Help & MCP Guide"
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
        ) : (
          <>
            <NavLink
              to="/help"
              className={({ isActive }) =>
                `group/help relative flex h-8 items-center gap-2.5 rounded-lg px-2.5 text-[13px] font-medium transition-colors duration-100 ${
                  isActive
                    ? 'text-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  <span
                    aria-hidden="true"
                    className={`pointer-events-none absolute rounded-lg bg-[var(--cui-tint)] transition-[inset,opacity] duration-100 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                      isActive
                        ? 'inset-0 opacity-100'
                        : 'inset-1 opacity-0 group-hover/help:inset-0 group-hover/help:opacity-100'
                    }`}
                  />
                  <HelpCircle className="relative z-10 h-4 w-4 shrink-0" />
                  <span className="relative z-10">Help &amp; MCP Guide</span>
                </>
              )}
            </NavLink>

            <div className="flex items-center justify-between rounded-lg px-2.5 py-1.5">
              <div className="min-w-0">
                <div className="truncate text-xs font-medium text-foreground">Local Workbench</div>
                <div className="truncate text-[11px] text-[var(--cui-text-tertiary)]">
                  Firmware Security Suite
                </div>
              </div>
              <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" title="Local session active" />
            </div>
          </>
        )}
      </div>
    </aside>
  )
}
