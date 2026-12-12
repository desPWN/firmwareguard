import { useEffect, useRef } from 'react'
import { Link, NavLink, useLocation, useParams } from 'react-router-dom'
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
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { useProjectStore } from '@/stores/projectStore'

const projectTabs = [
  { suffix: '', label: 'Overview', icon: LayoutDashboard },
  { suffix: '/explore', label: 'Explorer', icon: FolderSearch },
  { suffix: '/findings', label: 'Findings', icon: ShieldAlert },
  { suffix: '/hardening', label: 'Hardening', icon: ShieldCheck },
  { suffix: '/secrets', label: 'Secrets', icon: KeyRound },
  { suffix: '/map', label: 'Map', icon: Network },
  { suffix: '/sbom', label: 'SBOM', icon: Package },
  { suffix: '/emulation', label: 'Emulation', icon: PlayCircle },
  { suffix: '/fuzzing', label: 'Fuzzing', icon: Bug },
  { suffix: '/compare', label: 'Compare', icon: GitCompareArrows },
  { suffix: '/hardware', label: 'Hardware', icon: Cpu },
]

export default function Header() {
  const { pathname } = useLocation()
  const { projectId } = useParams<{ projectId: string }>()
  const projects = useProjectStore((s) => s.projects)
  const currentProject = useProjectStore((s) => s.currentProject)
  const navRef = useRef<HTMLElement>(null)

  useEffect(() => {
    const activeEl = navRef.current?.querySelector<HTMLElement>('[aria-current="page"]')
    activeEl?.scrollIntoView({ inline: 'nearest', block: 'nearest' })
  }, [pathname])

  const activeProject =
    (projectId && currentProject?.id === projectId ? currentProject : null) ||
    (projectId ? projects.find((p) => p.id === projectId) : null)

  if (projectId) {
    return (
      <header className="flex h-12 shrink-0 items-center gap-3 border-b border-border bg-background px-4 md:px-5">
        <nav
          ref={navRef}
          aria-label="Project sections"
          className="no-scrollbar flex h-full min-w-0 flex-1 items-center gap-0.5 overflow-x-auto"
        >
          {projectTabs.map((tab) => (
            <NavLink
              key={tab.suffix}
              to={`/projects/${projectId}${tab.suffix}`}
              end={tab.suffix === ''}
              className={({ isActive }) =>
                `group/tab relative flex h-full shrink-0 items-center border-b-2 px-0.5 text-[12.5px] font-medium transition-colors duration-100 ${
                  isActive
                    ? 'border-[var(--cui-accent)] text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground'
                }`
              }
            >
              <span className="flex items-center gap-1.5 rounded-md px-2 py-1 transition-colors duration-100 group-hover/tab:bg-[var(--cui-tint)]">
                <tab.icon className="h-3.5 w-3.5 shrink-0" />
                <span>{tab.label}</span>
              </span>
            </NavLink>
          ))}
        </nav>

        {activeProject && (
          <Link
            to={`/projects/${activeProject.id}`}
            title={activeProject.name}
            className="hidden shrink-0 items-center gap-1.5 rounded-md border border-border bg-[var(--cui-base-0)] px-2.5 py-1 font-mono text-xs text-muted-foreground transition-colors duration-100 hover:border-white/15 hover:text-foreground 2xl:inline-flex"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-[var(--cui-accent)]" />
            <span className="max-w-[160px] truncate">{activeProject.name}</span>
          </Link>
        )}
      </header>
    )
  }

  return (
    <header className="flex h-12 shrink-0 items-center justify-between gap-4 border-b border-border bg-background px-4 md:px-5">
      <nav aria-label="Workspace sections" className="flex h-full items-center gap-1">
        <NavLink
          to="/projects"
          end
          className={({ isActive }) =>
            `group/tab relative flex h-full items-center border-b-2 px-1 text-[13px] font-medium transition-colors duration-100 ${
              isActive || pathname === '/'
                ? 'border-[var(--cui-accent)] text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground'
            }`
          }
        >
          <span className="flex items-center gap-1.5 rounded-md px-2 py-1 transition-colors duration-100 group-hover/tab:bg-[var(--cui-tint)]">
            <FolderOpen className="h-3.5 w-3.5 shrink-0" />
            <span>Projects</span>
          </span>
        </NavLink>

        <NavLink
          to="/help"
          className={({ isActive }) =>
            `group/tab relative flex h-full items-center border-b-2 px-1 text-[13px] font-medium transition-colors duration-100 ${
              isActive
                ? 'border-[var(--cui-accent)] text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground'
            }`
          }
        >
          <span className="flex items-center gap-1.5 rounded-md px-2 py-1 transition-colors duration-100 group-hover/tab:bg-[var(--cui-tint)]">
            <HelpCircle className="h-3.5 w-3.5 shrink-0" />
            <span>Help &amp; MCP Guide</span>
          </span>
        </NavLink>
      </nav>
    </header>
  )
}
