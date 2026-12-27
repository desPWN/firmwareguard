import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { Loader2, FileSearch, AlertTriangle, Search, Save, Copy, Check } from 'lucide-react'
import Editor from '@monaco-editor/react'
import axios from 'axios'
import { useParams } from 'react-router-dom'
import '@/utils/monacoSetup'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { TabPanelTransition } from '@/components/ui/coderabbit-loader'
import { useExplorerStore } from '@/stores/explorerStore'
import { getMonacoLanguage } from '@/utils/fileIcons'
import { registerAssemblyLanguage } from '@/utils/monacoAssembly'
import { registerShellLanguage } from '@/utils/monacoShell'
import { formatFileSize } from '@/utils/format'
import { copyToClipboard } from '@/utils/clipboard'
import { listFunctions, listImports, disassembleFunction, decompileFunction, fetchCleanedCode } from '@/api/analysis'
import type { FunctionInfo, ImportInfo } from '@/types'
import HexViewer from './HexViewer'
import BinaryInfo from './BinaryInfo'

/** Matches backend EDITABLE_EXTENSIONS in backend/app/routers/documents.py */
const EDITABLE_EXTENSIONS = new Set([
  '.md', '.txt', '.json', '.xml', '.html', '.csv',
  '.py', '.sh', '.bash', '.js', '.ts',
  '.c', '.h', '.cpp', '.rs', '.go', '.java',
  '.yaml', '.yml', '.toml', '.ini', '.cfg',
  '.rb', '.pl', '.lua',
])

function isDocumentEditable(filename: string): boolean {
  const dot = filename.lastIndexOf('.')
  if (dot === -1) return false
  return EDITABLE_EXTENSIONS.has(filename.slice(dot).toLowerCase())
}

function formatFunctionAddress(offset: string | number): string {
  if (typeof offset === 'number') {
    return `0x${offset.toString(16).padStart(8, '0')}`
  }
  const raw = String(offset).trim()
  if (/^0x[0-9a-f]+$/i.test(raw)) {
    return `0x${raw.slice(2).padStart(8, '0')}`
  }
  if (/^[0-9a-f]+$/i.test(raw)) {
    return `0x${raw.padStart(8, '0')}`
  }
  return raw
}

export default function FileViewer() {
  const { projectId } = useParams<{ projectId: string }>()
  const {
    selectedNode, selectedPath, selectedDocumentId, documents,
    fileContent, fileInfo, contentLoading, infoLoading,
    documentDirty, documentContent, documentError,
    setDocumentContent, saveDocument,
  } = useExplorerStore()

  const saveRef = useRef<(() => void) | null>(null)

  useEffect(() => {
    saveRef.current = () => {
      if (projectId && documentDirty) void saveDocument(projectId)
    }
  }, [projectId, documentDirty, saveDocument])

  // Document view mode
  if (selectedDocumentId) {
    const doc = documents.find((d) => d.id === selectedDocumentId)
    const filename = doc?.original_filename ?? 'Document'
    const editable = isDocumentEditable(filename)
    const displayContent = documentContent !== null ? documentContent : (fileContent?.content ?? '')

    return (
      <div className="flex h-full flex-col">
        {/* Document header bar */}
        <div className="flex items-center gap-3 border-b border-border px-4 py-2">
          <span className="min-w-0 truncate font-mono text-sm">{filename}</span>
          {documentDirty && (
            <span className="h-2 w-2 shrink-0 rounded-full bg-blue-400" title="Unsaved changes" />
          )}
          <div className="ml-auto flex shrink-0 items-center gap-3 text-xs text-muted-foreground">
            {doc && (
              <>
                <span>{doc.content_type}</span>
                <span>{formatFileSize(doc.file_size)}</span>
              </>
            )}
            {editable && (
              <button
                type="button"
                onClick={() => projectId && void saveDocument(projectId)}
                disabled={!documentDirty}
                className="flex items-center gap-1 rounded px-2 py-1 text-xs hover:bg-accent hover:text-accent-foreground disabled:opacity-40 cursor-pointer"
                title="Save (Ctrl+S)"
              >
                <Save className="h-3.5 w-3.5" />
                Save
              </button>
            )}
          </div>
        </div>

        {documentError && (
          <div
            role="alert"
            className="mx-4 mt-2 flex items-center gap-2 rounded-md border border-destructive/35 bg-destructive/10 px-3 py-1.5 text-xs text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>{documentError}</span>
          </div>
        )}

        {/* Document content */}
        {contentLoading ? (
          <div className="flex flex-1 items-center justify-center">
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          </div>
        ) : fileContent ? (
          <div className="flex-1">
            <Editor
              language={getMonacoLanguage(filename, displayContent)}
              value={displayContent}
              theme="vs-dark"
              beforeMount={(monaco) => {
                registerAssemblyLanguage(monaco)
                registerShellLanguage(monaco)
              }}
              onChange={(value) => {
                if (editable && value !== undefined) {
                  setDocumentContent(value)
                }
              }}
              onMount={(editor, monaco) => {
                if (editable) {
                  editor.addAction({
                    id: 'save-document',
                    label: 'Save Document',
                    keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS],
                    run: () => { saveRef.current?.() },
                  })
                }
              }}
              options={{
                readOnly: !editable,
                minimap: { enabled: false },
                scrollBeyondLastLine: false,
                fontSize: 13,
                lineNumbers: 'on',
                wordWrap: 'on',
                renderLineHighlight: editable ? 'line' : 'none',
                contextmenu: false,
                automaticLayout: true,
              }}
            />
          </div>
        ) : (
          <div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">
            Failed to load document content.
          </div>
        )}
      </div>
    )
  }

  if (!selectedPath) {
    return (
      <div className="flex h-full items-center justify-center text-muted-foreground">
        <div className="flex flex-col items-center gap-2">
          <FileSearch className="h-10 w-10" />
          <p className="text-sm">Select a file to view its contents</p>
        </div>
      </div>
    )
  }

  const isBinary = fileContent?.is_binary || (fileInfo && !contentLoading && !fileContent)
  const isElf = !!fileInfo?.elf_info
  const isLoading = contentLoading && !fileContent && !fileInfo

  return (
    <div className="flex h-full flex-col">
      {/* File header bar */}
      <div className="flex items-center gap-3 border-b border-border px-4 py-2">
        <span className="min-w-0 truncate font-mono text-sm">{selectedPath}</span>
        <div className="ml-auto flex shrink-0 items-center gap-3 text-xs text-muted-foreground">
          {fileInfo && (
            <>
              <span>{fileInfo.mime_type}</span>
              <span>{formatFileSize(fileInfo.size)}</span>
              <span className="font-mono">{fileInfo.permissions}</span>
            </>
          )}
          {infoLoading && <Loader2 className="h-3 w-3 animate-spin" />}
        </div>
      </div>

      {/* Content area */}
      {isLoading ? (
        <div className="flex flex-1 items-center justify-center">
          <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
        </div>
      ) : isBinary && projectId && fileInfo ? (
        <BinaryTabs
          key={selectedPath}
          projectId={projectId}
          filePath={selectedPath}
          fileInfo={fileInfo}
          isElf={isElf}
          infoLoading={infoLoading}
        />
      ) : fileContent ? (
        <TextTabs
          key={selectedPath}
          selectedNode={selectedNode}
          fileContent={fileContent}
          fileInfo={fileInfo}
          infoLoading={infoLoading}
        />
      ) : (
        <div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">
          Failed to load file content.
        </div>
      )}
    </div>
  )
}

/* ── Binary file tabs: Hex, Functions, Disassembly, Decompile, Info ── */

function BinaryTabs({
  projectId,
  filePath,
  fileInfo,
  isElf,
  infoLoading,
}: {
  projectId: string
  filePath: string
  fileInfo: import('@/types').FileInfo
  isElf: boolean
  infoLoading: boolean
}) {
  const [functions, setFunctions] = useState<FunctionInfo[]>([])
  const [imports, setImports] = useState<ImportInfo[]>([])
  const [functionsLoading, setFunctionsLoading] = useState(false)
  const [functionsLoaded, setFunctionsLoaded] = useState(false)
  const [functionsError, setFunctionsError] = useState<string | null>(null)
  const [selectedFunction, setSelectedFunction] = useState<string | null>(null)
  const [disasm, setDisasm] = useState<string | null>(null)
  const [disasmLoading, setDisasmLoading] = useState(false)
  const [decompilation, setDecompilation] = useState<string | null>(null)
  const [decompilationLoading, setDecompilationLoading] = useState(false)
  const [decompilationFunction, setDecompilationFunction] = useState<string | null>(null)
  const [cleanedCode, setCleanedCode] = useState<string | null>(null)
  const [cleanedCodeChecked, setCleanedCodeChecked] = useState(false)
  const [activeTab, setActiveTab] = useState('content')

  const functionsAbortRef = useRef<AbortController | null>(null)
  const disasmAbortRef = useRef<AbortController | null>(null)
  const decompileAbortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    return () => {
      functionsAbortRef.current?.abort()
      disasmAbortRef.current?.abort()
      decompileAbortRef.current?.abort()
    }
  }, [])

  // Load functions when Functions tab is first selected; load decompilation when Decompile tab selected
  const handleTabChange = useCallback(
    (tab: string) => {
      setActiveTab(tab)
      if (tab === 'functions' && !functionsLoaded && !functionsLoading && isElf) {
        functionsAbortRef.current?.abort()
        const controller = new AbortController()
        functionsAbortRef.current = controller

        setFunctionsLoading(true)
        setFunctionsError(null)
        Promise.all([
          listFunctions(projectId, filePath, controller.signal),
          listImports(projectId, filePath, controller.signal).catch((err) => {
            if (axios.isCancel(err)) throw err
            return { imports: [] as ImportInfo[] }
          }),
        ])
          .then(([funcResp, impResp]) => {
            if (controller.signal.aborted) return
            setFunctions(funcResp.functions)
            setImports(impResp.imports)
            setFunctionsLoaded(true)
          })
          .catch((err) => {
            if (controller.signal.aborted || axios.isCancel(err)) return
            const detail = err?.response?.data?.detail
            const status = err?.response?.status
            if (status === 504 || (typeof detail === 'string' && detail.toLowerCase().includes('timed out'))) {
              setFunctionsError('Analysis timed out — this binary may be too large. Try again or increase GHIDRA_TIMEOUT.')
            } else {
              setFunctionsError(typeof detail === 'string' ? detail : 'Failed to analyze binary.')
            }
            setFunctions([])
          })
          .finally(() => {
            if (!controller.signal.aborted) setFunctionsLoading(false)
          })
      }
      if (tab === 'decompile' && selectedFunction && decompilationFunction !== selectedFunction) {
        decompileAbortRef.current?.abort()
        const controller = new AbortController()
        decompileAbortRef.current = controller

        setDecompilation(null)
        setDecompilationFunction(selectedFunction)
        setDecompilationLoading(true)
        setCleanedCode(null)
        setCleanedCodeChecked(false)

        decompileFunction(projectId, filePath, selectedFunction, controller.signal)
          .then((resp) => {
            if (!controller.signal.aborted) setDecompilation(resp.decompiled_code)
          })
          .catch((err) => {
            if (!controller.signal.aborted && !axios.isCancel(err)) {
              setDecompilation('Decompilation failed.')
            }
          })
          .finally(() => {
            if (!controller.signal.aborted) setDecompilationLoading(false)
          })

        fetchCleanedCode(projectId, filePath, selectedFunction, controller.signal)
          .then((resp) => {
            if (!controller.signal.aborted) {
              setCleanedCode(resp.available ? resp.cleaned_code : null)
              setCleanedCodeChecked(true)
            }
          })
          .catch((err) => {
            if (!controller.signal.aborted && !axios.isCancel(err)) {
              setCleanedCodeChecked(true)
            }
          })
      }
    },
    [projectId, filePath, functionsLoaded, functionsLoading, isElf, selectedFunction, decompilationFunction],
  )

  // Load disassembly when a function is selected
  const handleSelectFunction = useCallback(
    (funcName: string) => {
      disasmAbortRef.current?.abort()
      const controller = new AbortController()
      disasmAbortRef.current = controller

      setSelectedFunction(funcName)
      setDisasm(null)
      setDisasmLoading(true)
      setActiveTab('disasm')

      disassembleFunction(projectId, filePath, funcName, 100, controller.signal)
        .then((resp) => {
          if (!controller.signal.aborted) setDisasm(resp.disassembly)
        })
        .catch((err) => {
          if (!controller.signal.aborted && !axios.isCancel(err)) {
            setDisasm('Failed to disassemble function.')
          }
        })
        .finally(() => {
          if (!controller.signal.aborted) setDisasmLoading(false)
        })
    },
    [projectId, filePath],
  )

  return (
    <Tabs value={activeTab} onValueChange={handleTabChange} className="flex flex-1 flex-col overflow-hidden">
      <TabsList className="mx-4 mt-2 w-fit">
        <TabsTrigger value="content">Hex</TabsTrigger>
        {isElf && <TabsTrigger value="functions">Functions</TabsTrigger>}
        {isElf && selectedFunction && <TabsTrigger value="disasm">Disassembly</TabsTrigger>}
        {isElf && selectedFunction && <TabsTrigger value="decompile">Decompile</TabsTrigger>}
        <TabsTrigger value="info">Info</TabsTrigger>
      </TabsList>

      <TabPanelTransition
        activeKey={activeTab}
        variant="code"
        className="flex flex-1 flex-col overflow-hidden"
        contentClassName="flex flex-1 flex-col overflow-hidden"
      >
        <TabsContent value="content" className="flex flex-1 flex-col overflow-hidden mt-0 p-0">
          <div className="flex-1 overflow-hidden">
            <HexViewer key={filePath} projectId={projectId} filePath={filePath} fileSize={fileInfo.size} />
          </div>
          {fileInfo.elf_info && (
            <div className="border-t border-border p-4">
              <BinaryInfo fileInfo={fileInfo} />
            </div>
          )}
        </TabsContent>

        {isElf && (
          <TabsContent value="functions" className="flex-1 overflow-hidden mt-0 p-0">
            <FunctionListPanel
              functions={functions}
              imports={imports}
              loading={functionsLoading}
              error={functionsError}
              selectedFunction={selectedFunction}
              onSelectFunction={handleSelectFunction}
            />
          </TabsContent>
        )}

        {isElf && selectedFunction && (
          <TabsContent value="disasm" className="flex-1 overflow-hidden mt-0 p-0">
            <DisassemblyPanel
              functionName={selectedFunction}
              disassembly={disasm}
              loading={disasmLoading}
            />
          </TabsContent>
        )}

        {isElf && selectedFunction && (
          <TabsContent value="decompile" className="flex-1 overflow-hidden mt-0 p-0">
            <DecompilationPanel
              key={selectedFunction}
              functionName={selectedFunction}
              binaryPath={filePath}
              decompilation={decompilation}
              loading={decompilationLoading}
              cleanedCode={cleanedCode}
              cleanedCodeChecked={cleanedCodeChecked}
            />
          </TabsContent>
        )}

        <TabsContent value="info" className="flex-1 overflow-auto mt-0 p-4">
          <FileInfoPanel fileInfo={fileInfo} infoLoading={infoLoading} />
        </TabsContent>
      </TabPanelTransition>
    </Tabs>
  )
}

/* ── Function list panel with search ── */

function FunctionListPanel({
  functions,
  imports,
  loading,
  error,
  selectedFunction,
  onSelectFunction,
}: {
  functions: FunctionInfo[]
  imports: ImportInfo[]
  loading: boolean
  error: string | null
  selectedFunction: string | null
  onSelectFunction: (name: string) => void
}) {
  const [filter, setFilter] = useState('')

  const importMap = useMemo(() => {
    const map = new Map<string, string>()
    for (const imp of imports) {
      if (imp.name && imp.libname) {
        map.set(imp.name, imp.libname)
      }
    }
    return map
  }, [imports])

  const filtered = useMemo(() => {
    if (!filter) return functions
    const lower = filter.toLowerCase()
    return functions.filter((f) => {
      if (f.name.toLowerCase().includes(lower)) return true
      const lib = importMap.get(f.name)
      if (lib && lib.toLowerCase().includes(lower)) return true
      return false
    })
  }, [functions, filter, importMap])

  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center">
        <div className="flex flex-col items-center gap-2 text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin" />
          <span className="text-xs">Analyzing binary (this may take a few minutes for large binaries)…</span>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="flex flex-1 items-center justify-center">
        <div className="flex flex-col items-center gap-3 px-4 text-center">
          <AlertTriangle className="h-6 w-6 text-yellow-500" />
          <p className="text-sm text-muted-foreground">{error}</p>
        </div>
      </div>
    )
  }

  return (
    <div className="flex h-full flex-col">
      {/* Search bar */}
      <div className="flex items-center gap-2 border-b border-border px-4 py-2">
        <Search className="h-4 w-4 text-muted-foreground" />
        <input
          type="text"
          placeholder="Filter functions…"
          aria-label="Filter functions"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
        />
        <span className="text-xs text-muted-foreground">
          {filtered.length} / {functions.length}
        </span>
      </div>

      {/* Function list */}
      <div className="flex-1 overflow-auto">
        {filtered.length === 0 ? (
          <div className="p-4 text-center text-sm text-muted-foreground">
            {functions.length === 0 ? 'No functions found.' : 'No matches.'}
          </div>
        ) : (
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-background">
              <tr className="border-b border-border text-left text-muted-foreground">
                <th className="px-4 py-1.5 font-medium">Function</th>
                <th className="px-4 py-1.5 font-medium">Imported From</th>
                <th className="px-4 py-1.5 font-medium text-right">Size</th>
                <th className="px-4 py-1.5 font-medium text-right">Address</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((fn) => {
                const lib = importMap.get(fn.name)
                return (
                  <tr
                    key={`${fn.name}-${String(fn.offset)}`}
                    onClick={() => onSelectFunction(fn.name)}
                    className={`cursor-pointer border-b border-border/50 ${
                      fn.name === selectedFunction
                        ? 'bg-accent text-accent-foreground'
                        : 'hover:bg-accent/50'
                    }`}
                  >
                    <td className="px-4 py-1.5 font-mono">{fn.name}</td>
                    <td className="px-4 py-1.5 font-mono text-muted-foreground">
                      {lib ?? ''}
                    </td>
                    <td className="px-4 py-1.5 text-right text-muted-foreground">
                      {fn.size} B
                    </td>
                    <td className="px-4 py-1.5 text-right font-mono text-muted-foreground">
                      {formatFunctionAddress(fn.offset)}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

/* ── Disassembly display in Monaco ── */

function DisassemblyPanel({
  functionName,
  disassembly,
  loading,
}: {
  functionName: string
  disassembly: string | null
  loading: boolean
}) {
  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center">
        <div className="flex flex-col items-center gap-2 text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin" />
          <span className="text-xs">Disassembling {functionName}…</span>
        </div>
      </div>
    )
  }

  if (!disassembly) {
    return (
      <div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">
        No disassembly available.
      </div>
    )
  }

  return (
    <div className="flex h-full flex-col">
      <div className="border-b border-border px-4 py-1.5 text-xs text-muted-foreground">
        Disassembly of <span className="font-mono text-foreground">{functionName}</span>
      </div>
      <div className="flex-1">
        <Editor
          language="assembly"
          value={disassembly}
          theme="vs-dark"
          beforeMount={(monaco) => {
            registerAssemblyLanguage(monaco)
          }}
          options={{
            readOnly: true,
            minimap: { enabled: false },
            scrollBeyondLastLine: false,
            fontSize: 13,
            lineNumbers: 'on',
            wordWrap: 'off',
            renderLineHighlight: 'none',
            contextmenu: false,
            automaticLayout: true,
          }}
        />
      </div>
    </div>
  )
}

/* ── Decompilation (pseudo-C) display in Monaco with Raw/Cleaned toggle ── */

function DecompilationPanel({
  functionName,
  binaryPath,
  decompilation,
  loading,
  cleanedCode,
  cleanedCodeChecked,
}: {
  functionName: string
  binaryPath: string
  decompilation: string | null
  loading: boolean
  cleanedCode: string | null
  cleanedCodeChecked: boolean
}) {
  const [decompileView, setDecompileView] = useState<'raw' | 'cleaned'>('raw')
  const [copied, setCopied] = useState(false)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    }
  }, [])

  const promptText = `Please clean up the decompiled code for function ${functionName} in ${binaryPath} — rename variables, add comments, and annotate security-relevant patterns. Then save it using the save_code_cleanup tool.`

  const handleCopy = useCallback(async () => {
    const ok = await copyToClipboard(promptText)
    if (ok) {
      setCopied(true)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      copyTimerRef.current = setTimeout(() => setCopied(false), 2000)
    }
  }, [promptText])

  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center">
        <div className="flex flex-col items-center gap-2 text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin" />
          <span className="text-xs">Decompiling {functionName}... (this may take 30-120s on first call)</span>
        </div>
      </div>
    )
  }

  if (!decompilation) {
    return (
      <div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">
        Decompilation unavailable.
      </div>
    )
  }

  return (
    <div className="flex h-full flex-col">
      <div className="flex items-center gap-3 border-b border-border px-4 py-1.5">
        <span className="text-xs text-muted-foreground">
          Decompilation of <span className="font-mono text-foreground">{functionName}</span>
        </span>
        <div className="ml-auto flex items-center rounded-md border border-border text-xs">
          <button
            type="button"
            onClick={() => setDecompileView('raw')}
            className={`px-2.5 py-1 rounded-l-md transition-colors cursor-pointer ${
              decompileView === 'raw'
                ? 'bg-accent text-accent-foreground'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            Raw
          </button>
          <button
            type="button"
            onClick={() => setDecompileView('cleaned')}
            className={`px-2.5 py-1 rounded-r-md border-l border-border transition-colors cursor-pointer ${
              decompileView === 'cleaned'
                ? 'bg-accent text-accent-foreground'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            Cleaned
          </button>
        </div>
      </div>

      <div className="flex-1">
        {decompileView === 'raw' ? (
          <Editor
            language="c"
            value={decompilation}
            theme="vs-dark"
            options={{
              readOnly: true,
              minimap: { enabled: false },
              scrollBeyondLastLine: false,
              fontSize: 13,
              lineNumbers: 'on',
              wordWrap: 'off',
              renderLineHighlight: 'none',
              contextmenu: false,
              automaticLayout: true,
            }}
          />
        ) : cleanedCode ? (
          <Editor
            language="c"
            value={cleanedCode}
            theme="vs-dark"
            options={{
              readOnly: true,
              minimap: { enabled: false },
              scrollBeyondLastLine: false,
              fontSize: 13,
              lineNumbers: 'on',
              wordWrap: 'off',
              renderLineHighlight: 'none',
              contextmenu: false,
              automaticLayout: true,
            }}
          />
        ) : !cleanedCodeChecked ? (
          <div className="flex flex-1 items-center justify-center h-full">
            <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
          </div>
        ) : (
          <div className="flex flex-1 items-center justify-center h-full">
            <div className="max-w-lg space-y-4 text-center px-4">
              <p className="text-sm text-muted-foreground">
                No AI-cleaned version available yet.
              </p>
              <div className="rounded-md border border-border bg-muted/30 p-4 text-left">
                <p className="mb-2 text-xs text-muted-foreground">
                  Ask your AI assistant to clean up this function. Copy the prompt below:
                </p>
                <div className="relative">
                  <pre className="whitespace-pre-wrap rounded bg-background p-3 text-xs font-mono text-foreground">
                    {promptText}
                  </pre>
                  <button
                    type="button"
                    onClick={() => void handleCopy()}
                    className="absolute right-2 top-2 rounded p-1 text-muted-foreground hover:bg-accent hover:text-accent-foreground cursor-pointer"
                    title="Copy to clipboard"
                    aria-label="Copy prompt to clipboard"
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

/* ── Text file tabs: Content, Info ── */

function TextTabs({
  selectedNode,
  fileContent,
  fileInfo,
  infoLoading,
}: {
  selectedNode: import('@/stores/explorerStore').TreeNode | null
  fileContent: import('@/types').FileContent
  fileInfo: import('@/types').FileInfo | null
  infoLoading: boolean
}) {
  const [textTab, setTextTab] = useState('content')

  return (
    <Tabs value={textTab} onValueChange={setTextTab} className="flex flex-1 flex-col overflow-hidden">
      <TabsList className="mx-4 mt-2 w-fit">
        <TabsTrigger value="content">Content</TabsTrigger>
        <TabsTrigger value="info">Info</TabsTrigger>
      </TabsList>

      <TabPanelTransition
        activeKey={textTab}
        variant="code"
        className="flex flex-1 flex-col overflow-hidden"
        contentClassName="flex flex-1 flex-col overflow-hidden"
      >
        <TabsContent value="content" className="flex-1 overflow-hidden mt-0 p-0">
          <div className="flex h-full flex-col">
            {fileContent.truncated && (
              <div className="mx-4 mt-2 flex items-center gap-2 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-3 py-2 text-xs text-yellow-400">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                File content truncated. Only a portion of the file is shown.
              </div>
            )}
            <div className="flex-1">
              <Editor
                language={getMonacoLanguage(selectedNode?.name ?? '', fileContent.content)}
                value={fileContent.content}
                theme="vs-dark"
                beforeMount={(monaco) => {
                  registerAssemblyLanguage(monaco)
                  registerShellLanguage(monaco)
                }}
                options={{
                  readOnly: true,
                  minimap: { enabled: false },
                  scrollBeyondLastLine: false,
                  fontSize: 13,
                  lineNumbers: 'on',
                  wordWrap: 'on',
                  renderLineHighlight: 'none',
                  contextmenu: false,
                  automaticLayout: true,
                }}
              />
            </div>
          </div>
        </TabsContent>

        <TabsContent value="info" className="flex-1 overflow-auto mt-0 p-4">
          <FileInfoPanel fileInfo={fileInfo} infoLoading={infoLoading} />
        </TabsContent>
      </TabPanelTransition>
    </Tabs>
  )
}

/* ── File info panel (shared) ── */

function FileInfoPanel({
  fileInfo,
  infoLoading,
}: {
  fileInfo: import('@/types').FileInfo | null
  infoLoading: boolean
}) {
  if (fileInfo) {
    return (
      <div className="space-y-4">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
          <dt className="text-muted-foreground">Path</dt>
          <dd className="font-mono break-all">{fileInfo.path}</dd>
          <dt className="text-muted-foreground">Type</dt>
          <dd>{fileInfo.type}</dd>
          <dt className="text-muted-foreground">MIME</dt>
          <dd>{fileInfo.mime_type}</dd>
          <dt className="text-muted-foreground">Size</dt>
          <dd>{formatFileSize(fileInfo.size)}</dd>
          <dt className="text-muted-foreground">Permissions</dt>
          <dd className="font-mono">{fileInfo.permissions}</dd>
          {fileInfo.sha256 && (
            <>
              <dt className="text-muted-foreground">SHA256</dt>
              <dd className="font-mono break-all">{fileInfo.sha256}</dd>
            </>
          )}
        </dl>
        {fileInfo.elf_info && <BinaryInfo fileInfo={fileInfo} />}
      </div>
    )
  }

  if (infoLoading) {
    return (
      <div className="flex items-center justify-center py-8">
        <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
      </div>
    )
  }

  return <p className="text-sm text-muted-foreground">File info unavailable.</p>
}
