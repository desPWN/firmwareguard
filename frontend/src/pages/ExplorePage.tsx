import { useState, useEffect, useCallback, useRef } from 'react'
import { useParams, useSearchParams } from 'react-router-dom'
import { FolderTree, PanelLeftClose, PanelLeftOpen, TerminalSquare } from 'lucide-react'
import { useExplorerStore } from '@/stores/explorerStore'
import FileTree from '@/components/explorer/FileTree'
import FileViewer from '@/components/explorer/FileViewer'
import TerminalPanel from '@/components/explorer/TerminalPanel'

export default function ExplorePage() {
  const { projectId } = useParams<{ projectId: string }>()
  const [searchParams, setSearchParams] = useSearchParams()
  const resetExplorer = useExplorerStore((s) => s.reset)
  const loadDocuments = useExplorerStore((s) => s.loadDocuments)
  const navigateToPath = useExplorerStore((s) => s.navigateToPath)
  const [treeOpen, setTreeOpen] = useState(true)
  const [terminalOpen, setTerminalOpen] = useState(false)
  const [terminalHeight, setTerminalHeight] = useState(250)
  const draggingRef = useRef(false)
  const dragCleanupRef = useRef<(() => void) | null>(null)
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    return () => {
      dragCleanupRef.current?.()
    }
  }, [])

  useEffect(() => {
    if (projectId) {
      loadDocuments(projectId)
    }
    return () => {
      resetExplorer()
    }
  }, [projectId, loadDocuments, resetExplorer])

  // Handle ?path= query parameter: expand tree and select file
  useEffect(() => {
    const pathParam = searchParams.get('path')
    if (!projectId) return
    if (pathParam) {
      navigateToPath(projectId, pathParam)
      // Clear query params so they don't re-trigger on re-renders
      setSearchParams({}, { replace: true })
    }
  }, [projectId, searchParams, setSearchParams, navigateToPath])

  // Vertical resize drag handler for terminal panel
  const handleDragStart = useCallback((e: React.MouseEvent) => {
    e.preventDefault()
    dragCleanupRef.current?.()
    draggingRef.current = true

    const startY = e.clientY
    const startHeight = terminalHeight

    const onMouseMove = (moveEvent: MouseEvent) => {
      if (!draggingRef.current) return
      const delta = startY - moveEvent.clientY
      const newHeight = Math.min(600, Math.max(100, startHeight + delta))
      setTerminalHeight(newHeight)
    }

    const cleanup = () => {
      draggingRef.current = false
      document.removeEventListener('mousemove', onMouseMove)
      document.removeEventListener('mouseup', cleanup)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
      if (dragCleanupRef.current === cleanup) {
        dragCleanupRef.current = null
      }
    }

    dragCleanupRef.current = cleanup
    document.body.style.cursor = 'row-resize'
    document.body.style.userSelect = 'none'
    document.addEventListener('mousemove', onMouseMove)
    document.addEventListener('mouseup', cleanup)
  }, [terminalHeight])

  return (
    <div className="-m-6 flex h-[calc(100vh-4rem-2px)]">
      {/* Left panel: file tree */}
      {treeOpen && (
        <div className="flex w-72 shrink-0 flex-col border-r border-border bg-[var(--cui-base-0)]">
          <div className="board-header flex items-center gap-2 px-4 py-2.5">
            <FolderTree className="h-4 w-4 text-[var(--cui-accent)]" />
            <span className="text-sm font-semibold tracking-tight text-foreground">
              Filesystem
            </span>
            <button
              type="button"
              onClick={() => setTreeOpen(false)}
              className="ml-auto rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground cursor-pointer"
              title="Collapse panel"
              aria-label="Collapse file tree"
            >
              <PanelLeftClose className="h-4 w-4" />
            </button>
          </div>
          <FileTree />
        </div>
      )}

      {/* Center panel: file viewer + terminal */}
      <div ref={containerRef} className="relative flex min-w-0 flex-1 flex-col">
        {!treeOpen && (
          <button
            type="button"
            onClick={() => setTreeOpen(true)}
            className="absolute left-2 top-2 z-10 rounded border border-border bg-background p-1 text-muted-foreground shadow-sm hover:bg-accent hover:text-accent-foreground cursor-pointer"
            title="Show file tree"
            aria-label="Show file tree"
          >
            <PanelLeftOpen className="h-4 w-4" />
          </button>
        )}

        {/* File viewer (takes remaining space) */}
        <div className="min-h-0 flex-1">
          <FileViewer />
        </div>

        {/* Drag handle + terminal panel */}
        {terminalOpen && (
          <>
            <div
              onMouseDown={handleDragStart}
              className="h-1 shrink-0 cursor-row-resize border-t border-border bg-background hover:bg-accent"
            />
            <div style={{ height: terminalHeight }} className="shrink-0">
              <TerminalPanel
                projectId={projectId}
                isOpen={terminalOpen}
                onClose={() => setTerminalOpen(false)}
              />
            </div>
          </>
        )}

        {/* Terminal toggle — bottom-left */}
        {!terminalOpen && (
          <button
            type="button"
            onClick={() => setTerminalOpen(true)}
            className="absolute bottom-4 left-4 z-10 flex items-center gap-2 rounded-md border border-border bg-background px-3 py-2 text-sm font-medium text-muted-foreground shadow-sm hover:bg-accent hover:text-accent-foreground cursor-pointer"
            title="Open terminal"
            aria-label="Open terminal"
          >
            <TerminalSquare className="h-4 w-4" />
            Terminal
          </button>
        )}
      </div>
    </div>
  )
}
