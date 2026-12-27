import { createElement, useEffect, useRef, useState, useCallback } from 'react'
import { Tree, TreeApi, type NodeRendererProps } from 'react-arborist'
import { ChevronRight, FileText, Loader2, PlayCircle, Plus, Check, X, AlertCircle } from 'lucide-react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  useExplorerStore,
  isPlaceholder,
  type TreeNode,
} from '@/stores/explorerStore'
import { getFileIcon } from '@/utils/fileIcons'
import { formatFileSize } from '@/utils/format'

interface ContextMenuState {
  x: number
  y: number
  node: TreeNode
}

function FileTypeIcon({
  name,
  fileType,
  isOpen,
  className,
}: {
  name: string
  fileType: string
  isOpen?: boolean
  className?: string
}) {
  return createElement(getFileIcon(name, fileType, isOpen), { className })
}

const CONTEXT_MENU_WIDTH = 200
const CONTEXT_MENU_HEIGHT = 48

export default function FileTree() {
  const { projectId } = useParams<{ projectId: string }>()
  const navigate = useNavigate()
  const {
    treeData,
    treeError,
    loadRootDirectory,
    loadDirectory,
    selectFile,
    pendingNavPath,
    clearPendingNavPath,
    documents,
    documentsLoading,
    selectedDocumentId,
    selectDocument,
    createNote,
    documentError,
    clearDocumentError,
  } = useExplorerStore()
  const [showNewNote, setShowNewNote] = useState(false)
  const [newNoteTitle, setNewNoteTitle] = useState('')
  const newNoteInputRef = useRef<HTMLInputElement>(null)

  const containerRef = useRef<HTMLDivElement>(null)
  const treeRef = useRef<TreeApi<TreeNode>>(null)
  const [height, setHeight] = useState(400)
  const [visibleCount, setVisibleCount] = useState(0)
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null)
  const visibleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const scheduleVisibleCountSync = useCallback((delay = 0) => {
    if (visibleTimerRef.current) clearTimeout(visibleTimerRef.current)
    visibleTimerRef.current = setTimeout(() => {
      const count = treeRef.current?.visibleNodes?.length ?? 0
      setVisibleCount((prev) => (prev !== count ? count : prev))
    }, delay)
  }, [])

  useEffect(() => {
    return () => {
      if (visibleTimerRef.current) clearTimeout(visibleTimerRef.current)
    }
  }, [])

  // Measure container height
  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setHeight(entry.contentRect.height)
      }
    })
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  // Load root on mount / project switch
  useEffect(() => {
    if (projectId) loadRootDirectory(projectId)
  }, [projectId, loadRootDirectory])

  // Update visible node count for dynamic tree height
  useEffect(() => {
    scheduleVisibleCountSync(0)
  }, [treeData, scheduleVisibleCountSync])

  // When navigateToPath finishes, open parent directories in the tree view and scroll to the node
  useEffect(() => {
    if (!pendingNavPath || !treeRef.current || treeData.length === 0) return
    const navPath = pendingNavPath
    clearPendingNavPath()

    const segments = navPath.split('/').filter(Boolean)
    let path = ''
    for (let i = 0; i < segments.length - 1; i++) {
      path += '/' + segments[i]
      treeRef.current.open(path)
    }

    const timer = setTimeout(() => {
      const tree = treeRef.current
      if (!tree) return
      const node = tree.get(navPath)
      if (node) {
        node.select()
        tree.scrollTo(navPath)
      }
      const count = tree.visibleNodes?.length ?? 0
      setVisibleCount((prev) => (prev !== count ? count : prev))
    }, 80)

    return () => clearTimeout(timer)
  }, [pendingNavPath, clearPendingNavPath, treeData])

  // Close context menu on click outside or Escape
  useEffect(() => {
    if (!contextMenu) return
    const close = () => setContextMenu(null)
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setContextMenu(null)
    }
    window.addEventListener('click', close)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('click', close)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [contextMenu])

  const handleToggle = useCallback(
    (id: string) => {
      if (!projectId) return
      const findNode = (nodes: TreeNode[]): TreeNode | null => {
        for (const n of nodes) {
          if (n.id === id) return n
          if (n.children) {
            const found = findNode(n.children)
            if (found) return found
          }
        }
        return null
      }
      const node = findNode(treeData)
      if (node?.children?.length === 1 && isPlaceholder(node.children[0])) {
        loadDirectory(projectId, id)
      }
      scheduleVisibleCountSync(0)
    },
    [projectId, treeData, loadDirectory, scheduleVisibleCountSync],
  )

  const handleActivate = useCallback(
    (node: { data: TreeNode }) => {
      if (!projectId) return
      if (node.data.fileType !== 'directory') {
        selectFile(projectId, node.data)
      }
    },
    [projectId, selectFile],
  )

  const openNodeContextMenu = useCallback((e: React.MouseEvent, data: TreeNode) => {
    if (data.fileType === 'directory' || !data.permissions.includes('x')) return
    e.preventDefault()
    e.stopPropagation()
    const x = Math.min(e.clientX, Math.max(8, window.innerWidth - CONTEXT_MENU_WIDTH - 8))
    const y = Math.min(e.clientY, Math.max(8, window.innerHeight - CONTEXT_MENU_HEIGHT - 8))
    setContextMenu({ x, y, node: data })
  }, [])

  const renderNode = useCallback(
    ({ node, style }: NodeRendererProps<TreeNode>) => {
      const data = node.data
      if (isPlaceholder(data)) {
        return (
          <div style={style} className="flex items-center gap-1.5 px-2 text-xs text-muted-foreground">
            <Loader2 className="h-3 w-3 animate-spin" />
            <span>Loading…</span>
          </div>
        )
      }

      const isDir = data.fileType === 'directory'

      return (
        <div
          style={style}
          className={`flex cursor-pointer items-center gap-1.5 rounded-sm px-2 text-sm ${
            node.isSelected
              ? 'bg-accent text-accent-foreground'
              : 'hover:bg-accent/50'
          }`}
          onClick={(e) => {
            if (isDir) {
              node.toggle()
            }
            node.handleClick(e)
          }}
          onContextMenu={(e) => openNodeContextMenu(e, data)}
        >
          {isDir ? (
            <ChevronRight
              className={`h-3 w-3 shrink-0 text-muted-foreground transition-transform ${
                node.isOpen ? 'rotate-90' : ''
              }`}
            />
          ) : (
            <span className="w-3 shrink-0" />
          )}
          <FileTypeIcon
            name={data.name}
            fileType={data.fileType}
            isOpen={node.isOpen}
            className="h-4 w-4 shrink-0 text-muted-foreground"
          />
          <span className="truncate">{data.name}</span>
          {data.symlinkTarget && (
            <span className="truncate text-xs text-muted-foreground">
              → {data.symlinkTarget}
            </span>
          )}
          {data.fileType === 'file' && data.size > 0 && (
            <span className="ml-auto shrink-0 text-xs text-muted-foreground">
              {formatFileSize(data.size)}
            </span>
          )}
        </div>
      )
    },
    [openNodeContextMenu],
  )

  const handleRunInEmulation = useCallback(() => {
    if (!contextMenu || !projectId) return
    const path = contextMenu.node.id
    navigate(`/projects/${projectId}/emulation?binary=${encodeURIComponent(path)}`)
    setContextMenu(null)
  }, [contextMenu, projectId, navigate])

  // Focus new note input when shown
  useEffect(() => {
    if (showNewNote) {
      newNoteInputRef.current?.focus()
    }
  }, [showNewNote])

  const handleCreateNote = useCallback(async () => {
    const title = newNoteTitle.trim()
    if (!title || !projectId) return
    const ok = await createNote(projectId, title)
    if (ok) {
      setNewNoteTitle('')
      setShowNewNote(false)
    }
  }, [projectId, newNoteTitle, createNote])

  const handleSelectDocument = useCallback(
    (doc: import('@/types').ProjectDocument) => {
      if (!projectId) return
      selectDocument(projectId, doc)
    },
    [projectId, selectDocument],
  )

  if (treeError && treeData.length === 0) {
    return (
      <div className="p-4 text-sm text-destructive space-y-2">
        <div>Failed to load files: {treeError}</div>
        {projectId && (
          <button
            type="button"
            onClick={() => void loadRootDirectory(projectId)}
            className="rounded border border-border px-2.5 py-1 text-xs text-foreground hover:bg-accent cursor-pointer"
          >
            Retry
          </button>
        )}
      </div>
    )
  }

  // Size tree to its content, capped at available space
  const newNoteRowHeight = showNewNote ? 32 : 0
  const docsHeight = documents.length > 0 || showNewNote || documentsLoading
    ? Math.min(documents.length * 28 + 36 + newNoteRowHeight, 220)
    : 36
  const maxTreeHeight = Math.max(height - docsHeight, 100)
  const contentHeight = visibleCount * 28
  const treeHeight = visibleCount > 0 ? Math.min(contentHeight, maxTreeHeight) : maxTreeHeight

  return (
    <div ref={containerRef} className="relative flex-1 overflow-hidden">
      <div style={{ height: treeHeight }}>
        <Tree<TreeNode>
          ref={treeRef}
          data={treeData}
          width="100%"
          height={treeHeight}
          rowHeight={28}
          indent={16}
          openByDefault={false}
          disableDrag
          disableDrop
          disableEdit
          disableMultiSelection
          onToggle={handleToggle}
          onActivate={handleActivate}
        >
          {renderNode}
        </Tree>
      </div>

      {/* Project Documents section */}
      <div className="border-t border-border">
        <div className="flex items-center gap-2 px-4 py-1.5 text-xs font-medium text-muted-foreground">
          <FileText className="h-3.5 w-3.5" />
          Documents
          <button
            type="button"
            onClick={() => {
              setShowNewNote(true)
              setNewNoteTitle('')
              clearDocumentError()
            }}
            className="ml-auto rounded p-0.5 hover:bg-accent hover:text-accent-foreground cursor-pointer"
            title="New note"
            aria-label="New note"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
        </div>

        {documentError && (
          <div
            role="alert"
            className="mx-2 mb-1 flex items-center gap-1.5 rounded border border-destructive/35 bg-destructive/10 px-2 py-1 text-[11px] text-rose-300"
          >
            <AlertCircle className="h-3 w-3 shrink-0" />
            <span className="truncate flex-1">{documentError}</span>
            <button
              type="button"
              onClick={clearDocumentError}
              aria-label="Dismiss document error"
              className="shrink-0 hover:text-foreground cursor-pointer"
            >
              <X className="h-3 w-3" />
            </button>
          </div>
        )}

        {showNewNote && (
          <div className="flex items-center gap-1 px-2 py-1">
            <input
              ref={newNoteInputRef}
              type="text"
              placeholder="Note title…"
              aria-label="New note title"
              value={newNoteTitle}
              onChange={(e) => setNewNoteTitle(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void handleCreateNote()
                if (e.key === 'Escape') {
                  setShowNewNote(false)
                  setNewNoteTitle('')
                }
              }}
              className="min-w-0 flex-1 rounded border border-border bg-background px-1.5 py-0.5 text-sm outline-none focus:border-ring"
            />
            <button
              type="button"
              onClick={() => void handleCreateNote()}
              disabled={!newNoteTitle.trim()}
              aria-label="Confirm new note"
              className="rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground disabled:opacity-40 cursor-pointer"
            >
              <Check className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setShowNewNote(false)
                setNewNoteTitle('')
              }}
              aria-label="Cancel new note"
              className="rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
        {documentsLoading ? (
          <div className="flex items-center gap-1.5 px-4 text-xs text-muted-foreground">
            <Loader2 className="h-3 w-3 animate-spin" />
            Loading…
          </div>
        ) : (
          <div className="overflow-auto" style={{ maxHeight: docsHeight - 36 }}>
            {documents.map((doc) => (
              <button
                key={doc.id}
                type="button"
                onClick={() => handleSelectDocument(doc)}
                className={`flex w-full cursor-pointer items-center gap-1.5 rounded-sm px-2 py-1 text-left text-sm ${
                  selectedDocumentId === doc.id
                    ? 'bg-accent text-accent-foreground'
                    : 'hover:bg-accent/50'
                }`}
              >
                <span className="w-3 shrink-0" />
                <FileText className="h-4 w-4 shrink-0 text-muted-foreground" />
                <span className="truncate">{doc.original_filename}</span>
                <span className="ml-auto shrink-0 text-xs text-muted-foreground">
                  {formatFileSize(doc.file_size)}
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Context menu (only rendered for executable files) */}
      {contextMenu && (
        <div
          role="menu"
          className="fixed z-50 min-w-[180px] rounded-md border border-border bg-popover py-1 text-sm shadow-md"
          style={{ left: contextMenu.x, top: contextMenu.y }}
        >
          <button
            type="button"
            role="menuitem"
            onClick={handleRunInEmulation}
            className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-accent hover:text-accent-foreground cursor-pointer"
          >
            <PlayCircle className="h-3.5 w-3.5" />
            Run in Emulation
          </button>
        </div>
      )}
    </div>
  )
}
