import { create } from 'zustand'
import type { Project, ProjectDetail } from '@/types'
import { listProjects, getProject, createProject, deleteProject } from '@/api/projects'
import { uploadFirmware as apiFirmwareUpload, unpackFirmware as apiUnpackFirmware } from '@/api/firmware'

interface ProjectState {
  projects: Project[]
  currentProject: ProjectDetail | null
  loading: boolean
  creating: boolean
  uploading: boolean
  unpacking: boolean
  uploadProgress: number
  error: string | null
}

interface ProjectActions {
  fetchProjects: () => Promise<void>
  fetchProject: (id: string, options?: { silent?: boolean }) => Promise<void>
  createProject: (name: string, description?: string) => Promise<ProjectDetail>
  removeProject: (id: string) => Promise<void>
  uploadFirmware: (projectId: string, file: File, versionLabel?: string) => Promise<void>
  unpackFirmware: (projectId: string, firmwareId: string) => Promise<void>
  syncProject: (detail: ProjectDetail) => void
  clearError: () => void
  clearCurrentProject: () => void
}

let fetchProjectSeq = 0

export const useProjectStore = create<ProjectState & ProjectActions>((set, get) => ({
  projects: [],
  currentProject: null,
  loading: false,
  creating: false,
  uploading: false,
  unpacking: false,
  uploadProgress: 0,
  error: null,

  fetchProjects: async () => {
    set({ loading: true, error: null })
    try {
      const projects = await listProjects()
      set({ projects, loading: false })
    } catch (e) {
      set({ loading: false, error: extractError(e) })
    }
  },

  fetchProject: async (id, options) => {
    const seq = ++fetchProjectSeq
    const silent = Boolean(options?.silent)
    if (!silent) {
      set({ loading: true, error: null })
    }
    try {
      const project = await getProject(id)
      if (seq !== fetchProjectSeq) return
      set({ currentProject: project, loading: false, error: null })
      syncProjectInList(set, get, project)
    } catch (e) {
      if (seq !== fetchProjectSeq) return
      if (silent) {
        set({ error: extractError(e) })
      } else {
        set({ currentProject: null, loading: false, error: extractError(e) })
      }
    }
  },

  createProject: async (name, description) => {
    set({ creating: true, error: null })
    try {
      const project = await createProject({ name, description })
      set((s) => ({ projects: [projectFromDetail(project), ...s.projects], creating: false }))
      return project
    } catch (e) {
      set({ creating: false, error: extractError(e) })
      throw e
    }
  },

  removeProject: async (id) => {
    set({ error: null })
    try {
      await deleteProject(id)
      set((s) => ({
        projects: s.projects.filter((p) => p.id !== id),
        currentProject: s.currentProject?.id === id ? null : s.currentProject,
      }))
    } catch (e) {
      set({ error: extractError(e) })
      throw e
    }
  },

  uploadFirmware: async (projectId, file, versionLabel) => {
    set({ uploading: true, uploadProgress: 0, error: null })
    try {
      await apiFirmwareUpload(projectId, file, versionLabel, (pct) => set({ uploadProgress: pct }))
      const project = await getProject(projectId)
      set({ uploading: false, uploadProgress: 100, currentProject: project })
      syncProjectInList(set, get, project)
    } catch (e) {
      set({ uploading: false, error: extractError(e) })
      throw e
    }
  },

  unpackFirmware: async (projectId, firmwareId) => {
    set({ unpacking: true, error: null })
    try {
      await apiUnpackFirmware(projectId, firmwareId)
      const project = await getProject(projectId)
      set({ unpacking: false, currentProject: project })
      syncProjectInList(set, get, project)
    } catch (e) {
      set({ unpacking: false, error: extractError(e) })
      throw e
    }
  },

  syncProject: (detail) => {
    set({ currentProject: detail })
    syncProjectInList(set, get, detail)
  },

  clearError: () => set({ error: null }),
  clearCurrentProject: () => {
    fetchProjectSeq += 1
    set({ currentProject: null, error: null })
  },
}))

function projectFromDetail(d: ProjectDetail): Project {
  return {
    id: d.id,
    name: d.name,
    description: d.description,
    status: d.status,
    created_at: d.created_at,
    updated_at: d.updated_at,
  }
}

function syncProjectInList(
  set: (fn: (s: ProjectState) => Partial<ProjectState>) => void,
  get: () => ProjectState,
  detail: ProjectDetail,
) {
  const base = projectFromDetail(detail)
  const existing = get().projects.find((p) => p.id === base.id)
  if (existing) {
    set((s) => ({ projects: s.projects.map((p) => (p.id === base.id ? base : p)) }))
  }
}

function extractError(e: unknown): string {
  if (e && typeof e === 'object' && 'response' in e) {
    const resp = (e as { response?: { data?: { detail?: string } } }).response
    if (resp?.data?.detail) return resp.data.detail
  }
  if (e instanceof Error) return e.message
  return 'An unexpected error occurred'
}
