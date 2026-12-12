import { Link, NavLink, useLocation, useParams } from 'react-router-dom'
import { FolderOpen, HelpCircle } from 'lucide-react'
import { useProjectStore } from '@/stores/projectStore'
import { getActivePillar } from './navigation'

export default function Header() {
  const { pathname } = useLocation()
  const { projectId } = useParams<{ projectId: string }>()
  const projects = useProjectStore((s) => s.projects)
  const currentProject = useProjectStore((s) => s.currentProject)

  const activeProject =
    (projectId && currentProject?.id === projectId ? currentProject : null) ||
    (projectId ? projects.find((p) => p.id === projectId) : null)

  if (projectId) {
    const activePillar = getActivePillar(pathname, projectId)

    return (
      <header className="flex h-12 shrink-0 items-center justify-between gap-4 border-b border-border bg-background px-4 md:px-5">
        <nav
          aria-label={`${activePillar.label} sections`}
          className="no-scrollbar flex h-full min-w-0 items-center gap-1 overflow-x-auto"
        >
          {activePillar.tabs.map((tab) => (
            <NavLink
              key={tab.suffix}
              to={`/projects/${projectId}${tab.suffix}`}
              end={tab.suffix === ''}
              className={({ isActive }) =>
                `group/tab relative flex h-full shrink-0 items-center border-b-2 px-1 text-[13px] font-medium transition-colors duration-100 ${
                  isActive
                    ? 'border-[var(--cui-accent)] text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground'
                }`
              }
            >
              <span className="flex items-center gap-1.5 rounded-md px-2 py-1 transition-colors duration-100 group-hover/tab:bg-[var(--cui-tint)]">
                <tab.icon className="h-3.5 w-3.5 shrink-0" />
                <span>{tab.label}</span>
                {tab.badge && (
                  <span className="rounded border border-[var(--cui-accent-border)] bg-[var(--cui-accent-subtle)] px-1 py-px text-[10px] font-medium text-[#ff874d]">
                    {tab.badge}
                  </span>
                )}
              </span>
            </NavLink>
          ))}
        </nav>

        {activeProject && (
          <Link
            to={`/projects/${activeProject.id}`}
            title={`Active target: ${activeProject.name}`}
            className="hidden shrink-0 items-center gap-1.5 rounded-md border border-border bg-[var(--cui-base-0)] px-2.5 py-1 font-mono text-xs text-muted-foreground transition-colors duration-100 hover:border-white/15 hover:text-foreground sm:inline-flex"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-[var(--cui-accent)]" />
            <span className="max-w-[180px] truncate">{activeProject.name}</span>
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
