import type { ComponentType } from 'react'
import {
  Bug,
  Cpu,
  FolderSearch,
  GitCompareArrows,
  KeyRound,
  LayoutDashboard,
  Network,
  Package,
  PlayCircle,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'

export interface ProjectSubTab {
  suffix: string
  label: string
  icon: ComponentType<{ className?: string }>
  badge?: string
}

export interface ProjectPillar {
  id: 'overview' | 'inspect' | 'security' | 'dynamic' | 'hardware'
  label: string
  icon: ComponentType<{ className?: string }>
  defaultSuffix: string
  tabs: ProjectSubTab[]
}

export const PROJECT_PILLARS: ProjectPillar[] = [
  {
    id: 'overview',
    label: 'Overview',
    icon: LayoutDashboard,
    defaultSuffix: '',
    tabs: [
      { suffix: '', label: 'Overview', icon: LayoutDashboard },
      { suffix: '/compare', label: 'Compare', icon: GitCompareArrows },
    ],
  },
  {
    id: 'inspect',
    label: 'Inspect',
    icon: FolderSearch,
    defaultSuffix: '/explore',
    tabs: [
      { suffix: '/explore', label: 'File Explorer', icon: FolderSearch },
      { suffix: '/map', label: 'Component Map', icon: Network },
    ],
  },
  {
    id: 'security',
    label: 'Security',
    icon: ShieldAlert,
    defaultSuffix: '/findings',
    tabs: [
      { suffix: '/findings', label: 'Findings', icon: ShieldAlert },
      { suffix: '/hardening', label: 'Binary Hardening', icon: ShieldCheck },
      { suffix: '/secrets', label: 'Secrets & Creds', icon: KeyRound },
      { suffix: '/sbom', label: 'SBOM & CVEs', icon: Package },
    ],
  },
  {
    id: 'dynamic',
    label: 'Dynamic',
    icon: PlayCircle,
    defaultSuffix: '/emulation',
    tabs: [
      { suffix: '/emulation', label: 'Emulation', icon: PlayCircle },
      { suffix: '/fuzzing', label: 'Fuzzing', icon: Bug, badge: 'Beta' },
    ],
  },
  {
    id: 'hardware',
    label: 'Hardware',
    icon: Cpu,
    defaultSuffix: '/hardware',
    tabs: [{ suffix: '/hardware', label: 'Hardware Flash', icon: Cpu }],
  },
]

export function getActivePillar(pathname: string, projectId?: string): ProjectPillar {
  if (!projectId) return PROJECT_PILLARS[0]
  const base = `/projects/${projectId}`
  const rest = pathname.startsWith(base) ? pathname.slice(base.length) : ''

  for (const pillar of PROJECT_PILLARS) {
    for (const tab of pillar.tabs) {
      if (tab.suffix === '' && (rest === '' || rest === '/')) {
        return pillar
      }
      if (tab.suffix !== '' && rest.startsWith(tab.suffix)) {
        return pillar
      }
    }
  }
  return PROJECT_PILLARS[0]
}

export function getCurrentProjectSuffix(pathname: string, projectId?: string): string {
  if (!projectId) return ''
  const base = `/projects/${projectId}`
  if (!pathname.startsWith(base)) return ''
  return pathname.slice(base.length)
}
