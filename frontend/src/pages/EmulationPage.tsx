import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useParams, useSearchParams } from 'react-router-dom'
import {
  Play,
  Square,
  RefreshCw,
  TerminalSquare,
  Plus,
  Trash2,
  Cpu,
  AlertCircle,
  FileText,
  Save,
  Search,
  X,
  RotateCcw,
  ArrowUpRight,
} from 'lucide-react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import {
  DotMatrixEmpty,
  PixelLoader,
  SplitWorkbenchSkeleton,
} from '@/components/ui/coderabbit-loader'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { formatDate, formatFileSize } from '@/utils/format'
import {
  startEmulation,
  stopEmulation,
  listSessions,
  getSessionStatus,
  getSessionLogs,
  buildEmulationTerminalURL,
  listPresets,
  createPreset,
  deletePreset,
} from '@/api/emulation'
import { listFirmware } from '@/api/firmware'
import { getBinaryHardening } from '@/api/analysis'
import KernelManager from '@/components/emulation/KernelManager'
import type {
  BinaryHardeningRecord,
  EmulationSession,
  EmulationMode,
  EmulationStatus,
  PortForward,
  EmulationPreset,
  StubProfile,
} from '@/types'
import '@xterm/xterm/css/xterm.css'

const STATUS_META: Record<EmulationStatus, { label: string; dot: string; text: string }> = {
  created: { label: 'Created', dot: 'bg-[#52565e]', text: 'text-muted-foreground' },
  starting: { label: 'Starting', dot: 'bg-amber-400/90', text: 'text-amber-300' },
  running: { label: 'Running', dot: 'bg-emerald-400/90', text: 'text-emerald-400' },
  stopped: { label: 'Stopped', dot: 'bg-[#52565e]', text: 'text-muted-foreground' },
  error: { label: 'Error', dot: 'bg-rose-400/90', text: 'text-rose-300' },
}

const INTERESTING_BINARIES = [
  'httpd',
  'uhttpd',
  'lighttpd',
  'boa',
  'busybox',
  'hostapd',
  'wpa_supplicant',
  'dropbear',
  'sshd',
  'telnetd',
  'dnsmasq',
  'miniupnpd',
  'iptables',
]

type ConsoleView = 'terminal' | 'logs'

function isPrunedLogMessage(logs: string | null): boolean {
  if (!logs) return true
  const trimmed = logs.trim().toLowerCase()
  return (
    trimmed.length === 0 ||
    trimmed === '(no log available)' ||
    trimmed.includes('container has been removed')
  )
}

function extractEmuError(err: unknown, fallback: string): string {
  if (err && typeof err === 'object' && 'response' in err) {
    const detail = (err as { response?: { data?: { detail?: string } } }).response?.data?.detail
    if (detail) return detail
  }
  return err instanceof Error && err.message ? err.message : fallback
}

export default function EmulationPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <EmulationPageContent key={projectId} projectId={projectId} />
}

function EmulationPageContent({ projectId }: { projectId: string | undefined }) {
  const [searchParams, setSearchParams] = useSearchParams()

  const [sessions, setSessions] = useState<EmulationSession[]>([])
  const [loading, setLoading] = useState(true)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Start form state
  const [mode, setMode] = useState<EmulationMode>('user')
  const [binaryPath, setBinaryPath] = useState('')
  const [arguments_, setArguments] = useState('')
  const [portForwards, setPortForwards] = useState<PortForward[]>([])

  // Kernel selection (system mode)
  const [kernelName, setKernelName] = useState<string | null>(null)
  const [firmwareArch, setFirmwareArch] = useState<string | null>(null)
  const [firmwareKernelPath, setFirmwareKernelPath] = useState<string | null>(null)
  const [initPath, setInitPath] = useState('')
  const [preInitScript, setPreInitScript] = useState('')
  const [stubProfile, setStubProfile] = useState<StubProfile>('none')

  // Presets
  const [presets, setPresets] = useState<EmulationPreset[]>([])
  const [showSavePreset, setShowSavePreset] = useState(false)
  const [presetName, setPresetName] = useState('')
  const [presetDescription, setPresetDescription] = useState('')
  const [savingPreset, setSavingPreset] = useState(false)

  // Active / inspected session + right-hand console (only auto-selected when live/running)
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [consoleView, setConsoleView] = useState<ConsoleView>('terminal')
  const [sessionLogs, setSessionLogs] = useState<string | null>(null)
  const [logsLoading, setLogsLoading] = useState(false)

  // Unpacked ELF executables (loaded upfront for both picker and quick-launch suggestions)
  const [pickerOpen, setPickerOpen] = useState(false)
  const [binaries, setBinaries] = useState<BinaryHardeningRecord[]>([])
  const [binariesLoading, setBinariesLoading] = useState(false)
  const [pickerFilter, setPickerFilter] = useState('')

  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? null

  const fetchLogsForSession = useCallback(
    async (sessionId: string) => {
      if (!projectId) return
      setLogsLoading(true)
      try {
        const text = await getSessionLogs(projectId, sessionId)
        setSessionLogs(text)
      } catch {
        setSessionLogs('Failed to fetch logs.')
      } finally {
        setLogsLoading(false)
      }
    },
    [projectId],
  )

  const loadBinaries = useCallback(async () => {
    if (!projectId) return
    setBinariesLoading(true)
    try {
      const res = await getBinaryHardening(projectId)
      const execs = res.binaries
        .filter((b) => b.binary_type === 'executable')
        .sort((a, b) => a.path.localeCompare(b.path))
      setBinaries(execs)
    } catch {
      // firmware may not be unpacked yet
    } finally {
      setBinariesLoading(false)
    }
  }, [projectId])

  const loadSessions = useCallback(async () => {
    if (!projectId) return
    try {
      const data = await listSessions(projectId)
      setSessions(data)

      // Only auto-attach an actively running or starting session — never open a dead removed container
      setActiveSessionId((prev) => {
        if (prev && data.some((s) => s.id === prev)) return prev
        const live = data.find((s) => s.status === 'running' || s.status === 'starting')
        return live?.id ?? null
      })
    } catch (err) {
      setError(extractEmuError(err, 'Failed to load emulation sessions'))
    } finally {
      setLoading(false)
    }
  }, [projectId])

  const loadPresets = useCallback(async () => {
    if (!projectId) return
    try {
      const data = await listPresets(projectId)
      setPresets(data)
    } catch {
      // ignore
    }
  }, [projectId])

  useEffect(() => {
    const binary = searchParams.get('binary')
    if (binary) {
      setBinaryPath(binary)
      setMode('user')
      setSearchParams({}, { replace: true })
    }
  }, [searchParams, setSearchParams])

  useEffect(() => {
    void loadSessions()
    void loadPresets()
    void loadBinaries()
  }, [loadSessions, loadPresets, loadBinaries])

  useEffect(() => {
    if (!projectId) return
    listFirmware(projectId)
      .then((fwList) => {
        const fw = fwList[0]
        if (fw) {
          setFirmwareArch(fw.architecture ?? null)
          setFirmwareKernelPath(fw.kernel_path ?? null)
        }
      })
      .catch(() => {})
  }, [projectId])

  const activeSessionKeyId = activeSession?.id ?? null
  const activeSessionStatus = activeSession?.status ?? null

  useEffect(() => {
    if (!activeSessionKeyId || !activeSessionStatus) {
      setSessionLogs(null)
      return
    }
    if (activeSessionStatus !== 'running') {
      setConsoleView('logs')
      void fetchLogsForSession(activeSessionKeyId)
    } else if (consoleView === 'logs') {
      void fetchLogsForSession(activeSessionKeyId)
    }
  }, [activeSessionKeyId, activeSessionStatus, consoleView, fetchLogsForSession])

  const hasActiveSession = sessions.some((s) => s.status === 'running' || s.status === 'starting')

  useEffect(() => {
    if (!projectId || !hasActiveSession) return
    const interval = setInterval(loadSessions, 2000)
    return () => clearInterval(interval)
  }, [projectId, hasActiveSession, loadSessions])

  const suggestedBinaries = useMemo(() => {
    if (binaries.length === 0) return []
    const scoreOf = (b: BinaryHardeningRecord) => {
      const name = b.filename.toLowerCase()
      const idx = INTERESTING_BINARIES.findIndex((kw) => name === kw || name.includes(kw))
      return idx >= 0 ? idx : 100
    }
    return binaries
      .filter((b) => !/\.so(\.|$)/i.test(b.filename))
      .sort((a, b) => {
        const diff = scoreOf(a) - scoreOf(b)
        if (diff !== 0) return diff
        return b.size - a.size
      })
      .slice(0, 6)
  }, [binaries])

  const filteredBinaries = useMemo(() => {
    const q = pickerFilter.trim().toLowerCase()
    return binaries.filter(
      (b) => !q || b.path.toLowerCase().includes(q) || b.filename.toLowerCase().includes(q),
    )
  }, [binaries, pickerFilter])

  const launchEmulation = async (overrides?: {
    mode?: EmulationMode
    binaryPath?: string
    args?: string
    portForwards?: PortForward[]
  }) => {
    if (!projectId) return
    const targetMode = overrides?.mode ?? mode
    const targetBin = (overrides?.binaryPath ?? binaryPath).trim()
    const targetArgs = (overrides?.args ?? arguments_).trim()
    const targetPorts = overrides?.portForwards ?? portForwards

    if (targetMode === 'user' && !targetBin) {
      setError('Binary path is required for user-mode emulation.')
      return
    }

    setStarting(true)
    setError(null)

    try {
      const session = await startEmulation(projectId, {
        mode: targetMode,
        binary_path: targetMode === 'user' ? targetBin : undefined,
        arguments: targetMode === 'user' && targetArgs ? targetArgs : undefined,
        port_forwards: targetMode === 'system' && targetPorts.length > 0 ? targetPorts : undefined,
        kernel_name: targetMode === 'system' && kernelName ? kernelName : undefined,
        init_path: targetMode === 'system' && initPath.trim() ? initPath.trim() : undefined,
        pre_init_script:
          targetMode === 'system' && preInitScript.trim() ? preInitScript.trim() : undefined,
        stub_profile: targetMode === 'system' && stubProfile !== 'none' ? stubProfile : undefined,
      })
      setActiveSessionId(session.id)
      setConsoleView(session.status === 'running' ? 'terminal' : 'logs')
      await loadSessions()
    } catch (err: unknown) {
      setError(extractEmuError(err, 'Failed to start emulation'))
    } finally {
      setStarting(false)
    }
  }

  const handleRerunSession = async (session: EmulationSession) => {
    setMode(session.mode)
    if (session.mode === 'user') {
      if (session.binary_path) setBinaryPath(session.binary_path)
      setArguments(session.arguments ?? '')
    } else if (session.port_forwards) {
      setPortForwards(session.port_forwards)
    }
    await launchEmulation({
      mode: session.mode,
      binaryPath: session.binary_path ?? '',
      args: session.arguments ?? '',
      portForwards: session.port_forwards ?? undefined,
    })
  }

  const handleStop = async (sessionId: string) => {
    if (!projectId) return
    setError(null)
    try {
      await stopEmulation(projectId, sessionId)
      if (activeSessionId === sessionId) {
        setConsoleView('logs')
      }
      await loadSessions()
    } catch (err) {
      setError(extractEmuError(err, 'Failed to stop emulation session'))
    }
  }

  const handleSelectSession = async (session: EmulationSession, preferredView?: ConsoleView) => {
    if (!projectId) return
    setActiveSessionId(session.id)
    try {
      const updated = await getSessionStatus(projectId, session.id)
      setSessions((prev) => prev.map((s) => (s.id === updated.id ? updated : s)))
      const nextView = preferredView ?? (updated.status === 'running' ? 'terminal' : 'logs')
      setConsoleView(nextView)
      if (nextView === 'logs') {
        void fetchLogsForSession(updated.id)
      }
    } catch {
      const nextView = preferredView ?? (session.status === 'running' ? 'terminal' : 'logs')
      setConsoleView(nextView)
      if (nextView === 'logs') {
        void fetchLogsForSession(session.id)
      }
    }
  }

  const handlePickBinary = (path: string) => {
    setMode('user')
    setBinaryPath(path)
    setPickerOpen(false)
    setPickerFilter('')
  }

  const addPortForward = () => {
    setPortForwards([...portForwards, { host: 8080, guest: 80 }])
  }

  const removePortForward = (index: number) => {
    setPortForwards(portForwards.filter((_, i) => i !== index))
  }

  const updatePortForward = (index: number, field: 'host' | 'guest', value: number) => {
    const updated = [...portForwards]
    updated[index] = { ...updated[index], [field]: value }
    setPortForwards(updated)
  }

  const loadPresetIntoForm = (preset: EmulationPreset) => {
    setMode(preset.mode)
    setBinaryPath(preset.binary_path || '')
    setArguments(preset.arguments || '')
    setPortForwards(preset.port_forwards || [])
    setKernelName(preset.kernel_name || null)
    setInitPath(preset.init_path || '')
    setPreInitScript(preset.pre_init_script || '')
    setStubProfile(preset.stub_profile || 'none')
  }

  const handleSavePreset = async () => {
    if (!projectId || !presetName.trim()) return
    setSavingPreset(true)
    setError(null)
    try {
      await createPreset(projectId, {
        name: presetName.trim(),
        description: presetDescription.trim() || undefined,
        mode,
        binary_path: mode === 'user' ? binaryPath.trim() || undefined : undefined,
        arguments: mode === 'user' && arguments_.trim() ? arguments_.trim() : undefined,
        architecture: firmwareArch || undefined,
        port_forwards: mode === 'system' && portForwards.length > 0 ? portForwards : undefined,
        kernel_name: mode === 'system' && kernelName ? kernelName : undefined,
        init_path: mode === 'system' && initPath.trim() ? initPath.trim() : undefined,
        pre_init_script: mode === 'system' && preInitScript.trim() ? preInitScript.trim() : undefined,
        stub_profile: mode === 'system' && stubProfile !== 'none' ? stubProfile : undefined,
      })
      setShowSavePreset(false)
      setPresetName('')
      setPresetDescription('')
      await loadPresets()
    } catch (err) {
      setError(extractEmuError(err, 'Failed to save preset'))
    } finally {
      setSavingPreset(false)
    }
  }

  const handleDeletePreset = async (presetId: string) => {
    if (!projectId) return
    setError(null)
    try {
      await deletePreset(projectId, presetId)
      await loadPresets()
    } catch (err) {
      setError(extractEmuError(err, 'Failed to delete preset'))
    }
  }

  if (loading) {
    return <SplitWorkbenchSkeleton fullBleed={false} label="Loading emulation sessions." />
  }

  const runningCount = sessions.filter((s) => s.status === 'running').length
  const activeMeta = activeSession ? STATUS_META[activeSession.status] ?? STATUS_META.stopped : null
  const logsPruned =
    activeSession != null &&
    activeSession.status !== 'running' &&
    !activeSession.error_message &&
    !logsLoading &&
    isPrunedLogMessage(sessionLogs)

  return (
    <div className="w-full space-y-5">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Firmware emulation
          </h1>
          <p className="text-xs text-muted-foreground">
            Run firmware binaries in a user-mode chroot or boot the full OS under QEMU
            {firmwareArch ? ` · ${firmwareArch}` : ''}
            {runningCount > 0 ? ` · ${runningCount} running` : ''}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button type="button" variant="outline" size="sm" onClick={loadSessions}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Main 12-Column Workbench Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12 items-start">
        {/* Left Column: Launch Session + Sessions History + Presets */}
        <div className="space-y-5 lg:col-span-4">
          {/* Launch Configuration Card */}
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
              <h2 className="text-sm font-semibold text-foreground">Launch session</h2>
              <button
                type="button"
                onClick={() => setShowSavePreset((v) => !v)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
                title="Save current configuration as preset"
              >
                <Save className="h-3.5 w-3.5" />
                Save preset
              </button>
            </div>

            <div className="space-y-4 p-5">
              {/* Segmented Mode Selector */}
              <div className="space-y-2">
                <div className="grid grid-cols-2 rounded-lg border border-border bg-[var(--cui-base-0)] p-0.5">
                  <button
                    type="button"
                    onClick={() => setMode('user')}
                    className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                      mode === 'user'
                        ? 'bg-[var(--cui-tint)] text-foreground'
                        : 'text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    <Cpu className="h-3.5 w-3.5" />
                    User mode
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('system')}
                    className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                      mode === 'system'
                        ? 'bg-[var(--cui-tint)] text-foreground'
                        : 'text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    <TerminalSquare className="h-3.5 w-3.5" />
                    System mode
                  </button>
                </div>
                <p className="text-xs text-[var(--cui-text-tertiary)]">
                  {mode === 'user'
                    ? 'Execute a single ELF binary inside a chroot for quick CLI or daemon testing.'
                    : 'Boot the full root filesystem with a QEMU kernel for multi-service and network analysis.'}
                </p>
              </div>

              {/* User mode fields */}
              {mode === 'user' && (
                <>
                  <div className="space-y-1.5">
                    <label htmlFor="emu-binary-path" className="block text-xs font-medium text-muted-foreground">
                      Binary path
                    </label>
                    <div className="flex gap-2">
                      <Input
                        id="emu-binary-path"
                        type="text"
                        value={binaryPath}
                        onChange={(e) => setBinaryPath(e.target.value)}
                        placeholder="/bin/busybox"
                        className="h-8 flex-1 bg-[var(--cui-base-0)] font-mono text-xs"
                      />
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setPickerOpen((v) => !v)}
                        title="Browse unpacked ELF executables"
                        aria-label="Browse unpacked ELF executables"
                      >
                        <Search className="h-3.5 w-3.5" />
                        Browse
                      </Button>
                    </div>

                    {pickerOpen && (
                      <div className="space-y-2 rounded-lg border border-border bg-[var(--cui-base-0)] p-2.5">
                        <div className="relative">
                          <Input
                            type="text"
                            value={pickerFilter}
                            onChange={(e) => setPickerFilter(e.target.value)}
                            placeholder="Filter executables (e.g. busybox, httpd)..."
                            autoFocus
                            className="h-7 bg-card pr-7 font-mono text-xs"
                          />
                          {pickerFilter && (
                            <button
                              type="button"
                              onClick={() => setPickerFilter('')}
                              className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground cursor-pointer"
                            >
                              <X className="h-3 w-3" />
                            </button>
                          )}
                        </div>
                        {binariesLoading ? (
                          <div className="flex justify-center py-4">
                            <PixelLoader
                              size="xs"
                              label="Scanning executables."
                              className="text-xs text-muted-foreground"
                            />
                          </div>
                        ) : filteredBinaries.length === 0 ? (
                          <div className="py-3 text-center text-xs text-muted-foreground">
                            No matching ELF executables found
                          </div>
                        ) : (
                          <div className="max-h-48 overflow-y-auto divide-y divide-border/60 rounded-md border border-border bg-card">
                            {filteredBinaries.map((b) => (
                              <button
                                key={b.path}
                                type="button"
                                onClick={() => handlePickBinary(b.path)}
                                className="flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left transition-colors hover:bg-[var(--cui-tint)] cursor-pointer"
                              >
                                <span className="truncate font-mono text-xs text-foreground">
                                  {b.path}
                                </span>
                                <span className="shrink-0 font-mono text-[11px] text-[var(--cui-text-tertiary)]">
                                  {b.architecture}
                                </span>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="emu-args" className="block text-xs font-medium text-muted-foreground">
                      Arguments
                    </label>
                    <Input
                      id="emu-args"
                      type="text"
                      value={arguments_}
                      onChange={(e) => setArguments(e.target.value)}
                      placeholder="--help"
                      className="h-8 bg-[var(--cui-base-0)] font-mono text-xs"
                    />
                  </div>
                </>
              )}

              {/* System mode fields */}
              {mode === 'system' && (
                <div className="space-y-4">
                  <KernelManager
                    firmwareArchitecture={firmwareArch}
                    firmwareKernelPath={firmwareKernelPath}
                    onKernelSelect={setKernelName}
                    selectedKernel={kernelName}
                  />

                  <div className="space-y-1.5">
                    <label htmlFor="emu-init" className="block text-xs font-medium text-muted-foreground">
                      Init override
                    </label>
                    <Input
                      id="emu-init"
                      type="text"
                      value={initPath}
                      onChange={(e) => setInitPath(e.target.value)}
                      placeholder="/bin/sh (default /sbin/init)"
                      className="h-8 bg-[var(--cui-base-0)] font-mono text-xs"
                    />
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-muted-foreground">Port forwarding</span>
                      <button
                        type="button"
                        onClick={addPortForward}
                        className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
                      >
                        <Plus className="h-3 w-3" /> Add port
                      </button>
                    </div>
                    {portForwards.length === 0 ? (
                      <p className="text-xs text-[var(--cui-text-tertiary)]">
                        No host-to-guest forwards configured.
                      </p>
                    ) : (
                      <div className="space-y-1.5">
                        {portForwards.map((pf, i) => (
                          <div key={i} className="flex items-center gap-2">
                            <Input
                              type="number"
                              value={pf.host}
                              onChange={(e) => updatePortForward(i, 'host', parseInt(e.target.value) || 0)}
                              className="h-8 w-24 bg-[var(--cui-base-0)] font-mono text-xs"
                              placeholder="Host"
                            />
                            <span className="text-xs text-[var(--cui-text-tertiary)]">→</span>
                            <Input
                              type="number"
                              value={pf.guest}
                              onChange={(e) => updatePortForward(i, 'guest', parseInt(e.target.value) || 0)}
                              className="h-8 w-24 bg-[var(--cui-base-0)] font-mono text-xs"
                              placeholder="Guest"
                            />
                            <button
                              type="button"
                              onClick={() => removePortForward(i)}
                              className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-rose-400 cursor-pointer"
                              aria-label="Remove port forward"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="emu-stubs" className="block text-xs font-medium text-muted-foreground">
                      Stub libraries
                    </label>
                    <select
                      id="emu-stubs"
                      value={stubProfile}
                      onChange={(e) => setStubProfile(e.target.value as StubProfile)}
                      className="h-8 w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <option value="none">None — no LD_PRELOAD stubs</option>
                      <option value="generic">Generic — MTD flash + wireless ioctl stubs</option>
                      <option value="tenda">Tenda — generic + Tenda-specific stubs</option>
                    </select>
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="emu-preinit" className="block text-xs font-medium text-muted-foreground">
                      Pre-init script
                    </label>
                    <textarea
                      id="emu-preinit"
                      value={preInitScript}
                      onChange={(e) => setPreInitScript(e.target.value)}
                      placeholder={'# Runs before firmware init\n/bin/httpd &'}
                      rows={4}
                      className="w-full resize-y rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                  </div>
                </div>
              )}

              {/* Inline Save Preset Drawer */}
              {showSavePreset && (
                <div className="space-y-2.5 rounded-lg border border-border bg-[var(--cui-base-0)] p-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-foreground">Save preset</span>
                    <button
                      type="button"
                      onClick={() => setShowSavePreset(false)}
                      className="text-muted-foreground hover:text-foreground cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <Input
                    type="text"
                    value={presetName}
                    onChange={(e) => setPresetName(e.target.value)}
                    placeholder="Preset name"
                    className="h-8 bg-card text-xs"
                  />
                  <Input
                    type="text"
                    value={presetDescription}
                    onChange={(e) => setPresetDescription(e.target.value)}
                    placeholder="Description (optional)"
                    className="h-8 bg-card text-xs"
                  />
                  <Button
                    type="button"
                    size="sm"
                    onClick={handleSavePreset}
                    disabled={savingPreset || !presetName.trim()}
                    className="w-full"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {savingPreset ? 'Saving...' : 'Save preset'}
                  </Button>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-xs text-rose-300"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <Button
                type="button"
                onClick={() => void launchEmulation()}
                disabled={starting}
                className="w-full"
              >
                <Play className="h-3.5 w-3.5" />
                {starting ? 'Starting session...' : 'Start emulation'}
              </Button>
            </div>
          </section>

          {/* Sessions History Card (in Left Column for instant visibility & balance) */}
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
              <h2 className="text-sm font-semibold text-foreground">Sessions</h2>
              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                {sessions.length}
              </span>
            </div>

            {sessions.length === 0 ? (
              <div className="px-5 py-6 text-center text-xs text-muted-foreground">
                No sessions started yet.
              </div>
            ) : (
              <div className="max-h-[340px] overflow-y-auto divide-y divide-border/70">
                {sessions.map((session) => {
                  const meta = STATUS_META[session.status] ?? STATUS_META.stopped
                  const isSelected = activeSessionId === session.id
                  return (
                    <div
                      key={session.id}
                      className={`px-5 py-3 transition-colors duration-100 ${
                        isSelected ? 'bg-[var(--cui-tint)]' : 'hover:bg-[var(--cui-tint)]/55'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <button
                          type="button"
                          onClick={() => void handleSelectSession(session)}
                          className="flex min-w-0 flex-1 items-center gap-2.5 text-left cursor-pointer"
                        >
                          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${meta.dot}`} />
                          <span className="truncate font-mono text-xs font-medium text-foreground">
                            {session.binary_path || 'System boot'}
                          </span>
                        </button>

                        <div className="flex items-center gap-1 shrink-0">
                          {session.status === 'running' ? (
                            <Button
                              type="button"
                              variant="destructive"
                              size="xs"
                              onClick={() => void handleStop(session.id)}
                            >
                              <Square className="h-2.5 w-2.5" />
                              Stop
                            </Button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void handleRerunSession(session)}
                              disabled={starting}
                              className="inline-flex items-center gap-1 rounded-md px-1.5 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-[var(--cui-base-2)] hover:text-foreground disabled:opacity-50 cursor-pointer"
                              title="Re-run this session"
                            >
                              <RotateCcw className="h-3 w-3" />
                              Re-run
                            </button>
                          )}
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => void handleSelectSession(session)}
                        className="mt-1 flex w-full flex-wrap items-center gap-x-2 text-left text-[11px] text-[var(--cui-text-tertiary)] cursor-pointer"
                      >
                        <span className={meta.text}>{meta.label}</span>
                        <span>·</span>
                        <span>{session.mode === 'user' ? 'User' : 'System'}</span>
                        {session.architecture && (
                          <>
                            <span>·</span>
                            <span>{session.architecture}</span>
                          </>
                        )}
                        <span>·</span>
                        <span>{formatDate(session.created_at)}</span>
                      </button>
                    </div>
                  )
                })}
              </div>
            )}
          </section>

          {/* Saved Presets */}
          {presets.length > 0 && (
            <section className="overflow-hidden rounded-xl border border-border bg-card">
              <div className="flex items-center justify-between border-b border-border px-5 py-3.5">
                <h2 className="text-sm font-semibold text-foreground">Presets</h2>
                <span className="font-mono text-xs text-muted-foreground tabular-nums">
                  {presets.length}
                </span>
              </div>
              <div className="divide-y divide-border/70">
                {presets.map((preset) => (
                  <div
                    key={preset.id}
                    className="group flex items-center justify-between gap-2 px-5 py-3 transition-colors hover:bg-[var(--cui-tint)]/55"
                  >
                    <button
                      type="button"
                      onClick={() => loadPresetIntoForm(preset)}
                      className="min-w-0 flex-1 text-left cursor-pointer"
                    >
                      <div className="flex items-center gap-2">
                        <span className="truncate text-xs font-medium text-foreground">
                          {preset.name}
                        </span>
                        <span className="shrink-0 text-[11px] text-[var(--cui-text-tertiary)]">
                          {preset.mode}
                          {preset.stub_profile && preset.stub_profile !== 'none'
                            ? ` · ${preset.stub_profile}`
                            : ''}
                        </span>
                      </div>
                      {preset.description && (
                        <p className="mt-0.5 truncate text-xs text-muted-foreground">
                          {preset.description}
                        </p>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeletePreset(preset.id)}
                      className="shrink-0 rounded p-1 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--cui-tint)] hover:text-rose-400 cursor-pointer"
                      title="Delete preset"
                      aria-label={`Delete preset ${preset.name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>

        {/* Right Column: Active Console / Session Inspector OR Interactive Quick-Launch Workspace */}
        <div className="space-y-5 lg:col-span-8 min-w-0">
          {activeSession && projectId ? (
            <section className="flex min-h-[520px] flex-col overflow-hidden rounded-xl border border-border bg-card lg:min-h-[600px]">
              {/* Console Header */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-[var(--cui-base-0)]/65 px-5 py-3">
                <div className="flex min-w-0 items-center gap-2.5 text-xs">
                  <TerminalSquare className="h-4 w-4 shrink-0 text-muted-foreground" />
                  <span className="truncate font-mono font-medium text-foreground">
                    {activeSession.binary_path || 'System boot'}
                  </span>
                  {activeMeta && (
                    <>
                      <span className="text-[var(--cui-text-tertiary)]">·</span>
                      <span className={`inline-flex items-center gap-1.5 font-medium ${activeMeta.text}`}>
                        <span className={`h-1.5 w-1.5 rounded-full ${activeMeta.dot}`} />
                        {activeMeta.label}
                      </span>
                    </>
                  )}
                  {activeSession.architecture && (
                    <>
                      <span className="text-[var(--cui-text-tertiary)]">·</span>
                      <span className="text-muted-foreground">{activeSession.architecture}</span>
                    </>
                  )}
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {activeSession.status === 'running' ? (
                    <>
                      <div className="inline-flex rounded-lg border border-border bg-card p-0.5">
                        <button
                          type="button"
                          onClick={() => setConsoleView('terminal')}
                          className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                            consoleView === 'terminal'
                              ? 'bg-[var(--cui-tint)] text-foreground'
                              : 'text-muted-foreground hover:text-foreground'
                          }`}
                        >
                          Terminal
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setConsoleView('logs')
                            void fetchLogsForSession(activeSession.id)
                          }}
                          className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                            consoleView === 'logs'
                              ? 'bg-[var(--cui-tint)] text-foreground'
                              : 'text-muted-foreground hover:text-foreground'
                          }`}
                        >
                          Logs
                        </button>
                      </div>
                      <Button
                        type="button"
                        variant="destructive"
                        size="xs"
                        onClick={() => void handleStop(activeSession.id)}
                      >
                        <Square className="h-3 w-3" />
                        Stop
                      </Button>
                    </>
                  ) : (
                    <>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => void handleRerunSession(activeSession)}
                        disabled={starting}
                      >
                        <RotateCcw className="h-3 w-3" />
                        Re-run
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => void fetchLogsForSession(activeSession.id)}
                        disabled={logsLoading}
                      >
                        <RefreshCw className={`h-3 w-3 ${logsLoading ? 'animate-spin' : ''}`} />
                        Reload
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setActiveSessionId(null)}
                        title="Close session view"
                        aria-label="Close session view"
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </>
                  )}
                </div>
              </div>

              {/* Console Body */}
              <div className="flex flex-1 flex-col bg-[var(--cui-canvas)]">
                {activeSession.status === 'running' && consoleView === 'terminal' ? (
                  <EmulationTerminal projectId={projectId} session={activeSession} />
                ) : logsPruned ? (
                  <div className="flex flex-1 items-center justify-center">
                    <DotMatrixEmpty
                      icon={<FileText className="h-5 w-5" />}
                      title="Session container removed"
                      description="Stopped emulation containers are cleaned up automatically, so past console logs are no longer available. Re-run this target to start a fresh shell."
                      action={
                        <div className="flex flex-wrap items-center justify-center gap-2">
                          <Button
                            type="button"
                            size="sm"
                            onClick={() => void handleRerunSession(activeSession)}
                            disabled={starting}
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            {starting ? 'Starting...' : 'Re-run session'}
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => setActiveSessionId(null)}
                          >
                            Back to targets
                          </Button>
                        </div>
                      }
                      className="h-full w-full rounded-none border-none py-16"
                    />
                  </div>
                ) : (
                  <div className="flex-1 space-y-4 overflow-y-auto p-5">
                    {activeSession.error_message && (
                      <div className="rounded-lg border border-destructive/35 bg-destructive/10 p-3.5 text-xs text-rose-300">
                        <div className="flex items-start gap-2">
                          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <div className="min-w-0 flex-1 space-y-1">
                            <p className="font-medium">Emulation error</p>
                            <pre className="max-h-44 overflow-y-auto whitespace-pre-wrap break-words font-mono text-[11px] text-rose-200/90">
                              {activeSession.error_message}
                            </pre>
                          </div>
                        </div>
                      </div>
                    )}

                    {logsLoading ? (
                      <div className="flex justify-center py-12">
                        <PixelLoader
                          size="sm"
                          label="Loading session logs."
                          className="text-xs text-muted-foreground"
                        />
                      </div>
                    ) : (
                      <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-foreground/90">
                        {sessionLogs}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            </section>
          ) : (
            <section className="overflow-hidden rounded-xl border border-border bg-card">
              {/* Flush Dot-Matrix Ready Hero */}
              <DotMatrixEmpty
                icon={<TerminalSquare className="h-5 w-5" />}
                title="QEMU emulation ready"
                description="Launch a firmware binary in user mode or boot the full filesystem to open an interactive shell here."
                action={
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setMode('user')
                        setPickerOpen(true)
                      }}
                    >
                      <Search className="h-3.5 w-3.5" />
                      Browse {binaries.length > 0 ? `${binaries.length} executables` : 'executables'}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setMode('system')}
                    >
                      <TerminalSquare className="h-3.5 w-3.5" />
                      Configure system boot
                    </Button>
                  </div>
                }
                className="rounded-none border-none py-14"
              />

              {/* Quick-Launch Firmware Executables */}
              {suggestedBinaries.length > 0 && (
                <div className="border-t border-border">
                  <div className="flex items-center justify-between gap-2 bg-[var(--cui-base-0)]/55 px-5 py-2.5 text-xs">
                    <span className="font-medium text-foreground">Quick-launch binaries</span>
                    <span className="text-[var(--cui-text-tertiary)]">
                      Click to run in user-mode QEMU
                    </span>
                  </div>
                  <div className="divide-y divide-border/70">
                    {suggestedBinaries.map((b) => (
                      <div
                        key={b.path}
                        className="flex items-center justify-between gap-3 px-5 py-2.5 text-xs transition-colors hover:bg-[var(--cui-tint)]/55"
                      >
                        <button
                          type="button"
                          onClick={() => handlePickBinary(b.path)}
                          className="flex min-w-0 flex-1 items-center gap-3 text-left cursor-pointer"
                          title="Load binary path into launch form"
                        >
                          <span className="truncate font-mono font-medium text-foreground">
                            {b.path}
                          </span>
                          <span className="hidden sm:inline shrink-0 text-[11px] text-[var(--cui-text-tertiary)]">
                            {b.architecture} · {formatFileSize(b.size)}
                          </span>
                        </button>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => handlePickBinary(b.path)}
                            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                          >
                            Load
                            <ArrowUpRight className="h-3 w-3" />
                          </button>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            disabled={starting}
                            onClick={() => {
                              setMode('user')
                              setBinaryPath(b.path)
                              void launchEmulation({ mode: 'user', binaryPath: b.path })
                            }}
                          >
                            <Play className="h-2.5 w-2.5" />
                            Run
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Concise Mode Comparison Strip */}
              <div className="grid grid-cols-1 gap-px border-t border-border bg-border sm:grid-cols-2">
                <div className="bg-[var(--cui-base-0)]/65 px-5 py-4 space-y-1">
                  <p className="text-xs font-medium text-foreground">User-mode chroot</p>
                  <p className="text-[11px] leading-relaxed text-[var(--cui-text-tertiary)]">
                    Fast single-binary execution inside the extracted rootfs. Ideal for inspecting CLI utilities, parsers, and standalone daemons.
                  </p>
                </div>
                <div className="bg-[var(--cui-base-0)]/65 px-5 py-4 space-y-1">
                  <p className="text-xs font-medium text-foreground">Full system boot</p>
                  <p className="text-[11px] leading-relaxed text-[var(--cui-text-tertiary)]">
                    Boots Linux in QEMU with custom kernels, LD_PRELOAD hardware stubs, pre-init hooks, and host-to-guest port forwards.
                  </p>
                </div>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  )
}

// ── Embedded terminal component ──

function EmulationTerminal({
  projectId,
  session,
}: {
  projectId: string
  session: EmulationSession
}) {
  const containerRef = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitAddonRef = useRef<FitAddon | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const reconnectAttemptRef = useRef(0)
  const intentionalCloseRef = useRef(false)

  useEffect(() => {
    if (!containerRef.current || session.status !== 'running') return
    intentionalCloseRef.current = false
    reconnectAttemptRef.current = 0

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: '"IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      theme: {
        background: '#121416',
        foreground: '#f2f3f5',
        cursor: '#ff570a',
        selectionBackground: '#242629',
        black: '#121416',
        red: '#f87171',
        green: '#34d399',
        yellow: '#fbbf24',
        blue: '#60a5fa',
        magenta: '#c084fc',
        cyan: '#22d3ee',
        white: '#f2f3f5',
        brightBlack: '#6c7078',
        brightRed: '#fca5a5',
        brightGreen: '#6ee7b7',
        brightYellow: '#fde68a',
        brightBlue: '#93c5fd',
        brightMagenta: '#d8b4fe',
        brightCyan: '#67e8f9',
        brightWhite: '#ffffff',
      },
      scrollback: 5000,
      convertEol: true,
    })

    const fitAddon = new FitAddon()
    term.loadAddon(fitAddon)
    fitAddonRef.current = fitAddon
    termRef.current = term

    term.open(containerRef.current)
    const rafId = requestAnimationFrame(() => {
      if (intentionalCloseRef.current) return
      try {
        fitAddon.fit()
      } catch {
        // ignore zero-dimension container
      }
    })

    const MAX_RECONNECT_ATTEMPTS = 10
    const RECONNECT_BASE_DELAY = 1000

    function connectWebSocket() {
      const url = buildEmulationTerminalURL(projectId, session.id)
      const ws = new WebSocket(url)
      wsRef.current = ws

      ws.onopen = () => {
        reconnectAttemptRef.current = 0
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }

      ws.onmessage = (event) => {
        if (intentionalCloseRef.current) return
        try {
          const msg = JSON.parse(event.data)
          if (msg.type === 'output' && msg.data) {
            term.write(msg.data)
          } else if (msg.type === 'error') {
            term.write(`\r\n\x1b[31mError: ${msg.data}\x1b[0m\r\n`)
          }
        } catch {
          term.write(event.data)
        }
      }

      ws.onclose = (event) => {
        if (intentionalCloseRef.current) return

        if (event.code === 4401) {
          window.dispatchEvent(new Event('fg:unauthorized'))
          return
        }

        if (event.code === 4004) {
          term.write('\r\n\x1b[90m[Emulation session ended]\x1b[0m\r\n')
          return
        }

        const attempt = reconnectAttemptRef.current
        if (attempt < MAX_RECONNECT_ATTEMPTS) {
          const delay = Math.min(RECONNECT_BASE_DELAY * Math.pow(1.5, attempt), 10000)
          term.write(
            `\r\n\x1b[90m[Disconnected — reconnecting in ${Math.round(delay / 1000)}s...]\x1b[0m\r\n`,
          )
          reconnectAttemptRef.current = attempt + 1
          reconnectTimerRef.current = setTimeout(connectWebSocket, delay)
        } else {
          term.write('\r\n\x1b[90m[Session disconnected — max reconnect attempts reached]\x1b[0m\r\n')
          getSessionLogs(projectId, session.id)
            .then((logText) => {
              if (intentionalCloseRef.current || !termRef.current) return
              if (logText && logText !== '(no log available)') {
                term.write('\r\n\x1b[33m--- QEMU Startup Log ---\x1b[0m\r\n')
                term.write(logText.replace(/\n/g, '\r\n'))
                term.write('\r\n\x1b[33m--- End Log ---\x1b[0m\r\n')
              }
            })
            .catch(() => {})
        }
      }

      ws.onerror = () => {}
    }

    connectWebSocket()

    const onData = term.onData((data: string) => {
      const ws = wsRef.current
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }))
      }
    })

    return () => {
      intentionalCloseRef.current = true
      cancelAnimationFrame(rafId)
      onData.dispose()
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current)
        reconnectTimerRef.current = null
      }
      const ws = wsRef.current
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close()
      }
      wsRef.current = null
      termRef.current = null
      fitAddonRef.current = null
      term.dispose()
    }
  }, [projectId, session.id, session.status])

  useEffect(() => {
    if (!containerRef.current) return

    const observer = new ResizeObserver(() => {
      const fitAddon = fitAddonRef.current
      const term = termRef.current
      const ws = wsRef.current
      if (!fitAddon || !term) return
      try {
        fitAddon.fit()
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
        }
      } catch {
        // ignore
      }
    })
    observer.observe(containerRef.current)
    return () => observer.disconnect()
  }, [])

  return <div ref={containerRef} className="min-h-[480px] flex-1 p-2" />
}
