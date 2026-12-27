import { create } from 'zustand'
import { listDirectory, readFile, getFileInfo } from '@/api/files'
import { listDocuments, readDocumentContent, createNote as apiCreateNote, updateDocumentContent } from '@/api/documents'
import type { FileContent, FileInfo, ProjectDocument } from '@/types'

/** MIME types that indicate text content (even though some start with application/) */
const TEXT_MIME_PREFIXES = ['text/', 'application/json', 'application/xml', 'application/javascript']

function isBinaryMime(mime: string): boolean {
  return !TEXT_MIME_PREFIXES.some((prefix) => mime.startsWith(prefix))
}

export interface TreeNode {
  id: string
  name: string
  fileType: 'file' | 'directory' | 'symlink' | 'other'
  size: number
  permissions: string
  symlinkTarget: string | null
  children?: TreeNode[]
}

const PLACEHOLDER_ID = '__placeholder__'

function makePlaceholder(parentId: string): TreeNode {
  return {
    id: `${parentId}/${PLACEHOLDER_ID}`,
    name: 'Loading…',
    fileType: 'other',
    size: 0,
    permissions: '',
    symlinkTarget: null,
  }
}

export function isPlaceholder(node: TreeNode): boolean {
  return node.id.endsWith(`/${PLACEHOLDER_ID}`)
}

function updateNodeInTree(
  nodes: TreeNode[],
  targetId: string,
  updater: (node: TreeNode) => TreeNode,
): TreeNode[] {
  return nodes.map((node) => {
    if (node.id === targetId) return updater(node)
    if (node.children) {
      const updated = updateNodeInTree(node.children, targetId, updater)
      if (updated !== node.children) return { ...node, children: updated }
    }
    return node
  })
}

function extractApiDetail(e: unknown, fallback: string): string {
  if (e && typeof e === 'object' && 'response' in e) {
    const detail = (e as { response?: { data?: { detail?: string } } }).response?.data?.detail
    if (detail) return detail
  }
  if (e instanceof Error && e.message) return e.message
  return fallback
}

interface ExplorerState {
  treeData: TreeNode[]
  selectedPath: string | null
  selectedNode: TreeNode | null
  fileContent: FileContent | null
  fileInfo: FileInfo | null
  contentLoading: boolean
  infoLoading: boolean
  treeError: string | null
  /** Set after navigateToPath completes so FileTree can expand and scroll */
  pendingNavPath: string | null
  documents: ProjectDocument[]
  documentsLoading: boolean
  selectedDocumentId: string | null
  documentDirty: boolean
  documentContent: string | null
  documentError: string | null
}

interface ExplorerActions {
  loadRootDirectory: (projectId: string) => Promise<void>
  loadDirectory: (projectId: string, path: string) => Promise<void>
  selectFile: (projectId: string, node: TreeNode) => Promise<void>
  navigateToPath: (projectId: string, targetPath: string) => Promise<void>
  clearPendingNavPath: () => void
  loadDocuments: (projectId: string) => Promise<void>
  selectDocument: (projectId: string, document: ProjectDocument) => Promise<void>
  setDocumentContent: (content: string) => void
  saveDocument: (projectId: string) => Promise<boolean>
  createNote: (projectId: string, title: string) => Promise<boolean>
  clearDocumentError: () => void
  reset: () => void
}

const initialState: ExplorerState = {
  treeData: [],
  selectedPath: null,
  selectedNode: null,
  fileContent: null,
  fileInfo: null,
  contentLoading: false,
  infoLoading: false,
  treeError: null,
  pendingNavPath: null,
  documents: [],
  documentsLoading: false,
  selectedDocumentId: null,
  documentDirty: false,
  documentContent: null,
  documentError: null,
}

const ROOTFS_CONTAINER_NAMES = new Set([
  'rootfs',
  'squashfs-root',
  'jffs2-root',
  'ubifs-root',
  'cpio-root',
  'cramfs-root',
  'ext-root',
])

function isRootfsContainer(name: string): boolean {
  const low = name.toLowerCase()
  return (
    ROOTFS_CONTAINER_NAMES.has(low) ||
    low.endsWith('-root') ||
    low.endsWith('.extracted')
  )
}

function findNodeById(nodes: TreeNode[], targetId: string): TreeNode | null {
  for (const n of nodes) {
    if (n.id === targetId) return n
    if (n.children) {
      const found = findNodeById(n.children, targetId)
      if (found) return found
    }
  }
  return null
}

let storeGeneration = 0
let loadedRootProjectId: string | null = null
let inFlightRootLoad: { projectId: string; generation: number; promise: Promise<void> } | null = null

export const useExplorerStore = create<ExplorerState & ExplorerActions>(
  (set, get) => ({
    ...initialState,

    loadRootDirectory: async (projectId) => {
      if (get().treeData.length > 0 && loadedRootProjectId === projectId) return
      if (
        inFlightRootLoad &&
        inFlightRootLoad.projectId === projectId &&
        inFlightRootLoad.generation === storeGeneration
      ) {
        return inFlightRootLoad.promise
      }

      const gen = storeGeneration
      set({ treeError: null })

      const promise = (async () => {
        try {
          const listing = await listDirectory(projectId, '')
          if (gen !== storeGeneration) return
          const nodes = listing.entries.map((entry) => {
            const id = `/${entry.name}`
            const node: TreeNode = {
              id,
              name: entry.name,
              fileType: entry.type,
              size: entry.size,
              permissions: entry.permissions,
              symlinkTarget: entry.symlink_target,
            }
            if (entry.type === 'directory') {
              node.children = [makePlaceholder(id)]
            }
            return node
          })
          // Sort: directories first, then alphabetical
          nodes.sort((a, b) => {
            if (a.fileType === 'directory' && b.fileType !== 'directory') return -1
            if (a.fileType !== 'directory' && b.fileType === 'directory') return 1
            return a.name.localeCompare(b.name)
          })
          // Never clobber treeData if navigateToPath already populated/expanded it for this project
          if (get().treeData.length === 0 || loadedRootProjectId !== projectId) {
            loadedRootProjectId = projectId
            set({ treeData: nodes })
          }
        } catch (e) {
          if (gen !== storeGeneration) return
          set({
            treeError: extractApiDetail(e, 'Failed to load directory'),
          })
        } finally {
          if (inFlightRootLoad?.generation === gen && inFlightRootLoad.projectId === projectId) {
            inFlightRootLoad = null
          }
        }
      })()

      inFlightRootLoad = { projectId, generation: gen, promise }
      return promise
    },

    loadDirectory: async (projectId, path) => {
      const gen = storeGeneration
      try {
        const listing = await listDirectory(projectId, path)
        if (gen !== storeGeneration) return
        const children = listing.entries.map((entry) => {
          const id = `${path}/${entry.name}`
          const node: TreeNode = {
            id,
            name: entry.name,
            fileType: entry.type,
            size: entry.size,
            permissions: entry.permissions,
            symlinkTarget: entry.symlink_target,
          }
          if (entry.type === 'directory') {
            node.children = [makePlaceholder(id)]
          }
          return node
        })
        children.sort((a, b) => {
          if (a.fileType === 'directory' && b.fileType !== 'directory') return -1
          if (a.fileType !== 'directory' && b.fileType === 'directory') return 1
          return a.name.localeCompare(b.name)
        })
        set((state) => ({
          treeData: updateNodeInTree(state.treeData, path, (node) => ({
            ...node,
            children,
          })),
        }))
      } catch (e) {
        if (gen !== storeGeneration) return
        // Preserve placeholder so collapsing and re-expanding retries cleanly
        set((state) => ({
          treeError: extractApiDetail(e, `Failed to load ${path}`),
          treeData: updateNodeInTree(state.treeData, path, (node) => ({
            ...node,
            children: [makePlaceholder(path)],
          })),
        }))
      }
    },

    selectFile: async (projectId, node) => {
      const gen = storeGeneration
      set({
        selectedPath: node.id,
        selectedNode: node,
        fileContent: null,
        fileInfo: null,
        contentLoading: true,
        infoLoading: true,
        selectedDocumentId: null,
        documentDirty: false,
        documentContent: null,
        documentError: null,
      })

      // Fetch file info first to determine if binary
      try {
        const info = await getFileInfo(projectId, node.id)
        if (gen !== storeGeneration || get().selectedPath !== node.id) return
        set({ fileInfo: info, infoLoading: false })

        // If binary, skip content fetch — HexViewer manages its own data
        if (isBinaryMime(info.mime_type)) {
          set({ contentLoading: false })
          return
        }
      } catch {
        if (gen !== storeGeneration || get().selectedPath !== node.id) return
        set({ infoLoading: false })
      }

      // Fetch text content
      try {
        const content = await readFile(projectId, node.id)
        if (gen === storeGeneration && get().selectedPath === node.id) {
          set({ fileContent: content, contentLoading: false })
        }
      } catch {
        if (gen === storeGeneration && get().selectedPath === node.id) {
          set({ contentLoading: false })
        }
      }
    },

    navigateToPath: async (projectId, rawTargetPath) => {
      const gen = storeGeneration
      const rawSegments = rawTargetPath.split('/').filter(Boolean)
      if (rawSegments.length === 0) return
      const normalizedPath = '/' + rawSegments.join('/')

      // Ensure root is loaded
      if (get().treeData.length === 0 || loadedRootProjectId !== projectId) {
        await get().loadRootDirectory(projectId)
      }
      if (gen !== storeGeneration) return

      const ensureLoaded = async (dirId: string) => {
        const node = findNodeById(get().treeData, dirId)
        if (node?.children?.length === 1 && isPlaceholder(node.children[0])) {
          await get().loadDirectory(projectId, dirId)
        }
      }

      // Resolve rootfs prefix if first segment is not directly under '/'
      let resolvedPath = normalizedPath
      const firstSeg = rawSegments[0]
      if (!findNodeById(get().treeData, '/' + firstSeg)) {
        const topDirs = get().treeData.filter(
          (n) => n.fileType === 'directory' && isRootfsContainer(n.name),
        )
        let matchedPrefix: string | null = null

        for (const dir of topDirs) {
          await ensureLoaded(dir.id)
          if (gen !== storeGeneration) return
          if (findNodeById(get().treeData, `${dir.id}/${firstSeg}`)) {
            matchedPrefix = dir.id
            break
          }
          // Handle nested extracted folders (e.g. /_fw.bin.extracted/squashfs-root)
          const updatedDir = findNodeById(get().treeData, dir.id)
          const nestedDirs = (updatedDir?.children ?? []).filter(
            (c) => c.fileType === 'directory' && isRootfsContainer(c.name),
          )
          for (const sub of nestedDirs) {
            await ensureLoaded(sub.id)
            if (gen !== storeGeneration) return
            if (findNodeById(get().treeData, `${sub.id}/${firstSeg}`)) {
              matchedPrefix = sub.id
              break
            }
          }
          if (matchedPrefix) break
        }

        if (matchedPrefix) {
          resolvedPath = `${matchedPrefix}${normalizedPath}`
        }
      }

      // Expand each parent directory sequentially
      const segments = resolvedPath.split('/').filter(Boolean)
      let currentPath = ''
      for (let i = 0; i < segments.length - 1; i++) {
        currentPath += '/' + segments[i]
        await ensureLoaded(currentPath)
        if (gen !== storeGeneration) return
      }

      // Now find and select the target node
      const targetNode = findNodeById(get().treeData, resolvedPath)
      if (targetNode && targetNode.fileType !== 'directory') {
        await get().selectFile(projectId, targetNode)
      }

      if (gen === storeGeneration) {
        set({ pendingNavPath: resolvedPath })
      }
    },

    clearPendingNavPath: () => set({ pendingNavPath: null }),

    loadDocuments: async (projectId) => {
      const gen = storeGeneration
      set({ documentsLoading: true })
      try {
        const docs = await listDocuments(projectId)
        if (gen !== storeGeneration) return
        set({ documents: docs, documentsLoading: false })
      } catch (e) {
        if (gen !== storeGeneration) return
        set({
          documentsLoading: false,
          documentError: extractApiDetail(e, 'Failed to load documents'),
        })
      }
    },

    selectDocument: async (projectId, document) => {
      const gen = storeGeneration
      set({
        selectedDocumentId: document.id,
        selectedPath: null,
        selectedNode: null,
        fileContent: null,
        fileInfo: null,
        contentLoading: true,
        infoLoading: false,
        documentDirty: false,
        documentContent: null,
        documentError: null,
      })

      try {
        const result = await readDocumentContent(projectId, document.id)
        if (gen === storeGeneration && get().selectedDocumentId === document.id) {
          set({
            fileContent: {
              content: result.content,
              is_binary: false,
              size: result.size,
              truncated: false,
            },
            contentLoading: false,
          })
        }
      } catch (e) {
        if (gen === storeGeneration && get().selectedDocumentId === document.id) {
          set({
            contentLoading: false,
            documentError: extractApiDetail(e, 'Failed to load document content'),
          })
        }
      }
    },

    setDocumentContent: (content) => {
      set({ documentContent: content, documentDirty: true, documentError: null })
    },

    saveDocument: async (projectId) => {
      const gen = storeGeneration
      const { selectedDocumentId, documentContent } = get()
      if (!selectedDocumentId || documentContent === null) return false
      set({ documentError: null })
      try {
        const updated = await updateDocumentContent(projectId, selectedDocumentId, documentContent)
        if (gen !== storeGeneration) return false
        set({
          documentDirty: false,
          fileContent: {
            content: documentContent,
            is_binary: false,
            size: updated.file_size,
            truncated: false,
          },
          documents: get().documents.map((d) =>
            d.id === selectedDocumentId ? { ...d, file_size: updated.file_size, sha256: updated.sha256 } : d,
          ),
        })
        return true
      } catch (e) {
        if (gen === storeGeneration) {
          set({ documentError: extractApiDetail(e, 'Failed to save document') })
        }
        return false
      }
    },

    createNote: async (projectId, title) => {
      const gen = storeGeneration
      set({ documentError: null })
      try {
        const doc = await apiCreateNote(projectId, title)
        const docs = await listDocuments(projectId)
        if (gen !== storeGeneration) return false
        set({ documents: docs })
        await get().selectDocument(projectId, doc)
        return true
      } catch (e) {
        if (gen === storeGeneration) {
          set({ documentError: extractApiDetail(e, 'Failed to create note') })
        }
        return false
      }
    },

    clearDocumentError: () => set({ documentError: null }),

    reset: () => {
      storeGeneration += 1
      loadedRootProjectId = null
      inFlightRootLoad = null
      set(initialState)
    },
  }),
)
