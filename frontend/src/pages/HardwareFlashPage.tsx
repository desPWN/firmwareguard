import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  Cpu,
  Download,
  FolderSearch,
  HardDrive,
  Info,
  Plug,
  Power,
  PowerOff,
  RefreshCw,
  Search,
  Settings2,
  ShieldCheck,
  Square,
  Terminal,
  Usb,
} from 'lucide-react'
import {
  cancelFlashDumpJob,
  getFlashDumpJob,
  getHardwareStatus,
  importFlashDumpJob,
  probeFlashChip,
  startFlashDump,
  stopHardwareBridge,
} from '@/api/hardware'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { PixelLoader, SplitWorkbenchSkeleton } from '@/components/ui/coderabbit-loader'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { formatFileSize } from '@/utils/format'
import { copyToClipboard } from '@/utils/clipboard'
import type {
  ChipProbeResponse,
  FlashDumpJob,
  HardwareBridgeStatus,
  ProgrammerPreset,
} from '@/types'

function extractApiError(err: unknown, fallback: string): string {
  if (typeof err === 'object' && err !== null && 'response' in err) {
    const detail = (err as { response?: { data?: { detail?: string } } }).response?.data?.detail
    if (detail) return detail
  }
  return err instanceof Error ? err.message : fallback
}

function SettingRow({
  label,
  hint,
  control,
}: {
  label: string
  hint: string
  control: React.ReactNode
}) {
  return (
    <div className="flex items-center justify-between gap-3 py-2.5">
      <div className="flex min-w-0 items-center gap-1.5">
        <span className="truncate text-[13px] text-foreground">{label}</span>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              className="inline-flex shrink-0 text-[var(--cui-text-tertiary)] transition-colors hover:text-foreground focus-visible:outline-none"
              aria-label={hint}
            >
              <Info className="h-3.5 w-3.5" />
            </button>
          </TooltipTrigger>
          <TooltipContent side="right" className="max-w-[220px]">
            {hint}
          </TooltipContent>
        </Tooltip>
      </div>
      {control}
    </div>
  )
}

export default function HardwareFlashPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <HardwareFlashPageContent key={projectId} projectId={projectId} />
}

function HardwareFlashPageContent({ projectId }: { projectId: string | undefined }) {
  const [status, setStatus] = useState<HardwareBridgeStatus | null>(null)
  const [loadingStatus, setLoadingStatus] = useState(true)
  const [bridgeUrlInput, setBridgeUrlInput] = useState('')
  const [activeBridgeUrl, setActiveBridgeUrl] = useState<string | undefined>(undefined)
  const [showBridgeUrl, setShowBridgeUrl] = useState(false)
  const [showKitNotes, setShowKitNotes] = useState(false)
  const [showManualCli, setShowManualCli] = useState(false)
  const [cliTab, setCliTab] = useState<'windows' | 'rpi'>('windows')

  // Extraction configuration
  const [programmerId, setProgrammerId] = useState('ch341b')
  const [chip, setChip] = useState('')
  const [optionValues, setOptionValues] = useState<Record<string, string | boolean>>({})
  const [verifyDoubleRead, setVerifyDoubleRead] = useState(true)
  const [autoImport, setAutoImport] = useState(true)
  const [autoUnpack, setAutoUnpack] = useState(true)
  const [versionLabel, setVersionLabel] = useState('')

  // Probe & dump state
  const [probing, setProbing] = useState(false)
  const [probeResult, setProbeResult] = useState<ChipProbeResponse | null>(null)
  const [startingDump, setStartingDump] = useState(false)
  const [activeJob, setActiveJob] = useState<FlashDumpJob | null>(null)
  const [importing, setImporting] = useState(false)
  const [startingBridge, setStartingBridge] = useState(false)
  const [stoppingBridge, setStoppingBridge] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [copiedCmd, setCopiedCmd] = useState(false)

  const logEndRef = useRef<HTMLDivElement>(null)
  const startPollRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const stopTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    return () => {
      if (startPollRef.current) clearInterval(startPollRef.current)
      if (stopTimerRef.current) clearTimeout(stopTimerRef.current)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    }
  }, [])

  const refreshStatus = useCallback(
    async (overrideUrl?: string) => {
      if (!projectId) return
      setLoadingStatus(true)
      try {
        const res = await getHardwareStatus(projectId, overrideUrl)
        setStatus(res)
        if (!bridgeUrlInput && res.bridge_url) {
          setBridgeUrlInput(res.bridge_url)
        }
      } catch (err) {
        setError(extractApiError(err, 'Failed to query hardware bridge'))
      } finally {
        setLoadingStatus(false)
      }
    },
    [projectId, bridgeUrlInput],
  )

  useEffect(() => {
    void refreshStatus(activeBridgeUrl)
  }, [projectId, activeBridgeUrl]) // eslint-disable-line react-hooks/exhaustive-deps

  const selectedPreset: ProgrammerPreset | undefined =
    status?.programmers.find((p) => p.id === programmerId) ?? status?.programmers[0]

  useEffect(() => {
    if (!selectedPreset) return
    const defaults: Record<string, string | boolean> = {}
    for (const opt of selectedPreset.options) {
      defaults[opt.key] = opt.type === 'boolean' ? opt.default === 'true' : opt.default
    }
    setOptionValues(defaults)
    setProbeResult(null)
    setError(null)
  }, [selectedPreset?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  const activeJobId = activeJob?.job_id ?? null
  const activeJobStatus = activeJob?.status ?? null

  useEffect(() => {
    if (!projectId || !activeJobId) return
    if (activeJobStatus !== 'running' && activeJobStatus !== 'verifying') return

    let cancelled = false
    const timer = setInterval(async () => {
      try {
        const updated = await getFlashDumpJob(projectId, activeJobId, activeBridgeUrl)
        if (!cancelled) setActiveJob(updated)
      } catch {
        // Keep polling transiently while bridge streams
      }
    }, 1200)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [projectId, activeJobId, activeJobStatus, activeBridgeUrl])

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [activeJob?.logs, probeResult?.raw_output])

  const handleApplyBridgeUrl = () => {
    const cleaned = bridgeUrlInput.trim() || undefined
    if (cleaned !== activeBridgeUrl) {
      setActiveBridgeUrl(cleaned)
    } else {
      void refreshStatus(cleaned)
    }
  }

  const handleStartBridge = () => {
    if (!projectId) return
    if (startPollRef.current) {
      clearInterval(startPollRef.current)
      startPollRef.current = null
    }
    setStartingBridge(true)
    setError(null)

    const link = document.createElement('a')
    link.href = 'firmwareguard-bridge://start'
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)

    let attempts = 0
    const poll = setInterval(async () => {
      attempts += 1
      try {
        const res = await getHardwareStatus(projectId, activeBridgeUrl)
        setStatus(res)
        if (res.online) {
          clearInterval(poll)
          if (startPollRef.current === poll) startPollRef.current = null
          setStartingBridge(false)
          return
        }
      } catch {
        // continue polling
      }
      if (attempts >= 12) {
        clearInterval(poll)
        if (startPollRef.current === poll) startPollRef.current = null
        setStartingBridge(false)
        setError('Bridge did not respond. Use Manual CLI below if starting for the first time.')
      }
    }, 850)
    startPollRef.current = poll
  }

  const handleStopBridge = async () => {
    if (!projectId) return
    setStoppingBridge(true)
    setError(null)
    try {
      await stopHardwareBridge(projectId, activeBridgeUrl)
      if (stopTimerRef.current) clearTimeout(stopTimerRef.current)
      stopTimerRef.current = setTimeout(() => {
        void refreshStatus(activeBridgeUrl)
        setStoppingBridge(false)
      }, 600)
    } catch (err) {
      setError(extractApiError(err, 'Failed to stop bridge'))
      setStoppingBridge(false)
    }
  }

  const handleProbe = async () => {
    if (!projectId) return
    setProbing(true)
    setError(null)
    setProbeResult(null)
    try {
      const res = await probeFlashChip(projectId, {
        programmer: programmerId,
        chip: chip.trim(),
        options: optionValues,
        bridge_url: activeBridgeUrl,
      })
      setProbeResult(res)
      if (res.detected && res.chip_name && !chip.trim()) {
        setChip(res.chip_name)
      }
    } catch (err) {
      setError(extractApiError(err, 'Chip probe failed'))
    } finally {
      setProbing(false)
    }
  }

  const handleStartDump = async () => {
    if (!projectId) return
    setStartingDump(true)
    setError(null)
    try {
      const job = await startFlashDump(projectId, {
        programmer: programmerId,
        chip: chip.trim(),
        verify_double_read: verifyDoubleRead,
        options: optionValues,
        bridge_url: activeBridgeUrl,
        auto_import: autoImport,
        auto_unpack: autoUnpack,
        version_label: versionLabel.trim() || undefined,
      })
      setActiveJob(job)
    } catch (err) {
      setError(extractApiError(err, 'Failed to start extraction'))
    } finally {
      setStartingDump(false)
    }
  }

  const handleCancelDump = async () => {
    if (!projectId || !activeJob) return
    try {
      const updated = await cancelFlashDumpJob(projectId, activeJob.job_id, activeBridgeUrl)
      setActiveJob(updated)
    } catch (err) {
      setError(extractApiError(err, 'Failed to cancel extraction'))
    }
  }

  const handleManualImport = async () => {
    if (!projectId || !activeJob) return
    setImporting(true)
    setError(null)
    try {
      const updated = await importFlashDumpJob(projectId, activeJob.job_id, {
        bridge_url: activeBridgeUrl,
        version_label: versionLabel.trim() || undefined,
        auto_unpack: autoUnpack,
      })
      setActiveJob(updated)
    } catch (err) {
      setError(extractApiError(err, 'Failed to import dump'))
    } finally {
      setImporting(false)
    }
  }

  const cliCommand =
    cliTab === 'windows'
      ? 'python scripts\\firmwareguard-flash-bridge.py'
      : 'sudo apt install -y flashrom && python3 scripts/firmwareguard-flash-bridge.py --bind 0.0.0.0 --port 9998'

  const copyCli = async () => {
    const ok = await copyToClipboard(cliCommand)
    if (ok) {
      setCopiedCmd(true)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      copyTimerRef.current = setTimeout(() => setCopiedCmd(false), 1600)
    }
  }

  const isRunning = activeJob?.status === 'running' || activeJob?.status === 'verifying'
  const consoleOutput = activeJob?.logs || probeResult?.raw_output || ''
  const isVoltageWarning = Boolean(selectedPreset?.voltage_note.startsWith('WARNING'))

  const booleanOptions = (selectedPreset?.options ?? []).filter((o) => o.type === 'boolean')
  const fieldOptions = (selectedPreset?.options ?? []).filter((o) => o.type !== 'boolean')

  if (loadingStatus && !status) {
    return <SplitWorkbenchSkeleton label="Connecting to hardware bridge." />
  }

  return (
    <TooltipProvider delayDuration={200}>
      <div className="-m-6 flex h-[calc(100vh-4rem-2px)] flex-col">
        {/* Compact Top Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-6 py-3">
          <div className="flex items-center gap-3">
            <h1 className="text-base font-semibold tracking-tight text-foreground">
              Hardware Flash
            </h1>
            {status && (
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  status.online
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-400'
                    : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    status.online ? 'bg-emerald-400' : 'bg-amber-400'
                  }`}
                />
                {status.online ? 'Bridge online' : 'Bridge offline'}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {showBridgeUrl && (
              <Input
                value={bridgeUrlInput}
                onChange={(e) => setBridgeUrlInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleApplyBridgeUrl()}
                placeholder="http://host.docker.internal:9998"
                className="h-8 w-64 font-mono text-xs"
                aria-label="Bridge URL"
              />
            )}
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setShowBridgeUrl((v) => !v)}
              title="Configure remote bridge URL"
            >
              <Settings2 className="h-3.5 w-3.5" />
              Endpoint
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              onClick={handleApplyBridgeUrl}
              disabled={loadingStatus}
              title="Refresh bridge status"
              aria-label="Refresh bridge status"
            >
              {loadingStatus ? (
                <PixelLoader size="xs" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
            </Button>
            {status?.online && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleStopBridge}
                disabled={stoppingBridge || isRunning}
              >
                {stoppingBridge ? (
                  <PixelLoader size="xs" />
                ) : (
                  <PowerOff className="h-3.5 w-3.5" />
                )}
                Stop Bridge
              </Button>
            )}
          </div>
        </div>

        {/* Main Split Workbench */}
        <div className="flex flex-1 flex-col overflow-hidden lg:flex-row">
          {/* Left Configuration Column */}
          <div className="w-full shrink-0 overflow-y-auto border-b border-border px-6 py-5 lg:w-[372px] lg:border-b-0 lg:border-r">
            <div className="space-y-4">
              {/* Programmer Selector */}
              <div className="space-y-1.5">
                <label
                  htmlFor="fg-programmer-select"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  Programmer
                </label>
                <select
                  id="fg-programmer-select"
                  value={programmerId}
                  onChange={(e) => setProgrammerId(e.target.value)}
                  disabled={isRunning}
                  className="flex h-9 w-full rounded-lg border border-border bg-[var(--cui-base-2)] px-3 py-1 text-sm text-foreground elevation-cui-low transition-colors hover:border-white/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--cui-accent)]/40"
                >
                  {(status?.programmers ?? []).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>

              {/* Collapsible Kit Wiring & Voltage Guide */}
              {selectedPreset && (
                <div className="rounded-lg border border-border bg-card overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setShowKitNotes((v) => !v)}
                    className="flex w-full items-center justify-between gap-2 px-3 py-2 text-xs transition-colors hover:bg-[var(--cui-tint)] cursor-pointer"
                  >
                    <span className="flex items-center gap-1.5 font-medium text-muted-foreground">
                      <ChevronRight
                        className={`h-3.5 w-3.5 transition-transform duration-150 ${
                          showKitNotes ? 'rotate-90 text-foreground' : ''
                        }`}
                      />
                      Pinout &amp; voltage notes
                    </span>
                    <Badge
                      variant="outline"
                      className={
                        isVoltageWarning
                          ? 'border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]'
                          : 'text-[10px] text-muted-foreground'
                      }
                    >
                      {isVoltageWarning ? '5V Warning' : selectedPreset.interfaces[0] || '3.3V'}
                    </Badge>
                  </button>
                  {showKitNotes && (
                    <div className="space-y-2 border-t border-border px-3 py-2.5 text-xs leading-relaxed text-muted-foreground">
                      <p>
                        <span className="font-medium text-foreground">Voltage: </span>
                        {selectedPreset.voltage_note}
                      </p>
                      <p>
                        <span className="font-medium text-foreground">Wiring: </span>
                        {selectedPreset.pinout_hint}
                      </p>
                      <p>
                        <span className="font-medium text-foreground">Driver: </span>
                        {selectedPreset.setup_hint}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {/* Flash Chip Input */}
              <div className="space-y-1.5">
                <label
                  htmlFor="fg-chip-input"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  Chip model{selectedPreset?.chip_required ? ' *' : ''}
                </label>
                <Input
                  id="fg-chip-input"
                  value={chip}
                  onChange={(e) => setChip(e.target.value)}
                  disabled={isRunning}
                  placeholder={
                    selectedPreset?.backend === 'minipro'
                      ? 'W25Q64BV@SOIC8'
                      : 'Auto-detect (e.g. S25FL032P)'
                  }
                  className="font-mono text-xs"
                />
              </div>

              {/* Text/Number Kit Options */}
              {fieldOptions.length > 0 && (
                <div className="space-y-3">
                  {fieldOptions.map((opt) => (
                    <div key={opt.key} className="space-y-1.5">
                      <label className="block text-xs font-medium text-muted-foreground">
                        {opt.label}
                      </label>
                      <Input
                        type={opt.type === 'number' ? 'number' : 'text'}
                        value={String(optionValues[opt.key] ?? '')}
                        onChange={(e) =>
                          setOptionValues((prev) => ({ ...prev, [opt.key]: e.target.value }))
                        }
                        disabled={isRunning}
                        placeholder={opt.placeholder}
                        className="font-mono text-xs"
                      />
                    </div>
                  ))}
                </div>
              )}

              {/* Flat Hairline-Separated Toggle Rows (CodeRabbit Style) */}
              <div className="divide-y divide-border border-y border-border">
                {booleanOptions.map((opt) => (
                  <SettingRow
                    key={opt.key}
                    label={opt.key === 'prefer_native' ? 'Native CH341 driver' : opt.label}
                    hint={
                      opt.key === 'prefer_native'
                        ? 'Use built-in Python CH341 driver (WCH DLL / pyusb) instead of flashrom.'
                        : opt.label
                    }
                    control={
                      <Switch
                        checked={Boolean(optionValues[opt.key])}
                        onCheckedChange={(checked) =>
                          setOptionValues((prev) => ({ ...prev, [opt.key]: checked }))
                        }
                        disabled={isRunning}
                        aria-label={opt.label}
                      />
                    }
                  />
                ))}

                <SettingRow
                  label="Double-read verify"
                  hint="Reads the chip twice and compares SHA-256 hashes to catch loose clip contact."
                  control={
                    <Switch
                      checked={verifyDoubleRead}
                      onCheckedChange={setVerifyDoubleRead}
                      disabled={isRunning}
                      aria-label="Double-read verify"
                    />
                  }
                />

                <SettingRow
                  label="Auto-import dump"
                  hint="Streams the verified .bin file directly into this FirmwareGuard project."
                  control={
                    <Switch
                      checked={autoImport}
                      onCheckedChange={setAutoImport}
                      disabled={isRunning}
                      aria-label="Auto-import dump"
                    />
                  }
                />

                {autoImport && (
                  <SettingRow
                    label="Auto-unpack filesystem"
                    hint="Starts filesystem extraction automatically after import."
                    control={
                      <Switch
                        checked={autoUnpack}
                        onCheckedChange={setAutoUnpack}
                        disabled={isRunning}
                        aria-label="Auto-unpack filesystem"
                      />
                    }
                  />
                )}
              </div>

              {/* Version Label */}
              <div className="space-y-1.5">
                <label
                  htmlFor="fg-hw-label"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  Version label
                </label>
                <Input
                  id="fg-hw-label"
                  value={versionLabel}
                  onChange={(e) => setVersionLabel(e.target.value)}
                  disabled={isRunning}
                  placeholder="Optional (e.g. ch341b-dump)"
                  className="font-mono text-xs"
                />
              </div>

              {error && (
                <div
                  className="flex items-start gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-xs text-red-300"
                  role="alert"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              {/* Primary Actions */}
              <div className="flex gap-2 pt-1">
                <Button
                  type="button"
                  variant="outline"
                  onClick={handleProbe}
                  disabled={!status?.online || probing || isRunning}
                  className="flex-1"
                >
                  {probing ? <PixelLoader size="xs" /> : <Search className="h-3.5 w-3.5" />}
                  Detect Chip
                </Button>

                {isRunning ? (
                  <Button
                    type="button"
                    variant="destructive"
                    onClick={handleCancelDump}
                    className="flex-1"
                  >
                    <Square className="h-3.5 w-3.5" />
                    Cancel
                  </Button>
                ) : (
                  <Button
                    type="button"
                    onClick={handleStartDump}
                    disabled={
                      !status?.online ||
                      startingDump ||
                      (Boolean(selectedPreset?.chip_required) && !chip.trim())
                    }
                    className="flex-1"
                  >
                    {startingDump ? <PixelLoader size="xs" /> : <Download className="h-3.5 w-3.5" />}
                    Extract
                  </Button>
                )}
              </div>
            </div>
          </div>

          {/* Right Workspace Column */}
          <div className="flex-1 overflow-y-auto p-6 space-y-5">
            {/* Offline State — Calm CodeRabbit Dotted-Matrix Card */}
            {status && !status.online && (
              <div className="cr-dot-matrix rounded-xl border border-border p-8 text-center">
                <div className="mx-auto flex max-w-md flex-col items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-[var(--cui-base-2)] text-muted-foreground elevation-cui-low">
                    <Plug className="h-4 w-4" />
                  </div>
                  <div className="space-y-1">
                    <h2 className="text-sm font-semibold text-foreground">
                      Hardware bridge is offline
                    </h2>
                    <p className="text-xs text-muted-foreground">
                      Launch the local host bridge to access your USB or SPI programmer.
                    </p>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    onClick={handleStartBridge}
                    disabled={startingBridge}
                    className="mt-1"
                  >
                    {startingBridge ? <PixelLoader size="xs" /> : <Power className="h-3.5 w-3.5" />}
                    {startingBridge ? 'Starting bridge...' : 'Start Bridge'}
                  </Button>

                  <button
                    type="button"
                    onClick={() => setShowManualCli((v) => !v)}
                    className="mt-2 inline-flex items-center gap-1 text-xs text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
                  >
                    <ChevronRight
                      className={`h-3.5 w-3.5 transition-transform duration-150 ${
                        showManualCli ? 'rotate-90' : ''
                      }`}
                    />
                    Manual or Raspberry Pi setup
                  </button>
                </div>

                {showManualCli && (
                  <div className="mx-auto mt-4 max-w-xl rounded-lg border border-border bg-card p-3 text-left space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="inline-flex rounded-md border border-border bg-[var(--cui-base-0)] p-0.5 text-xs">
                        <button
                          type="button"
                          onClick={() => setCliTab('windows')}
                          className={`rounded px-2.5 py-1 transition-colors cursor-pointer ${
                            cliTab === 'windows'
                              ? 'bg-[var(--cui-base-2)] text-foreground elevation-cui-low'
                              : 'text-muted-foreground hover:text-foreground'
                          }`}
                        >
                          Windows
                        </button>
                        <button
                          type="button"
                          onClick={() => setCliTab('rpi')}
                          className={`rounded px-2.5 py-1 transition-colors cursor-pointer ${
                            cliTab === 'rpi'
                              ? 'bg-[var(--cui-base-2)] text-foreground elevation-cui-low'
                              : 'text-muted-foreground hover:text-foreground'
                          }`}
                        >
                          Raspberry Pi
                        </button>
                      </div>
                      <Button type="button" variant="ghost" size="xs" onClick={copyCli}>
                        {copiedCmd ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedCmd ? 'Copied' : 'Copy'}
                      </Button>
                    </div>
                    <pre className="overflow-x-auto rounded-md bg-[var(--cui-base-0)] px-3 py-2 font-mono text-xs text-foreground">
                      {cliCommand}
                    </pre>
                  </div>
                )}
              </div>
            )}

            {/* Online Connected Host Strip */}
            {status?.online && (
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                    <Usb className="h-4 w-4 text-[var(--cui-accent)]" />
                    <span>{status.hostname || 'Local bridge'}</span>
                    <span className="text-xs font-normal text-muted-foreground">
                      {status.os} / {status.arch}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                    {status.tools.ch341_dll && (
                      <Badge variant="outline" className="border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
                        WCH DLL
                      </Badge>
                    )}
                    {status.tools.flashrom && (
                      <Badge variant="outline" className="border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
                        flashrom
                      </Badge>
                    )}
                    {status.tools.minipro && (
                      <Badge variant="outline" className="border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
                        minipro
                      </Badge>
                    )}
                    {!status.tools.ch341_dll && status.tools.pyusb && (
                      <Badge variant="outline" className="border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
                        pyusb
                      </Badge>
                    )}
                  </div>
                </div>

                {status.usb_devices.length > 0 ? (
                  <div className="divide-y divide-border rounded-lg border border-border bg-[var(--cui-base-0)]">
                    {status.usb_devices.map((dev, idx) => (
                      <div
                        key={`${dev.instance_id}-${idx}`}
                        className="flex items-center justify-between gap-3 px-3 py-2 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                          <span className="truncate font-mono font-medium text-foreground">
                            {dev.name}
                          </span>
                        </div>
                        <span className="shrink-0 font-mono text-[11px] text-[var(--cui-text-tertiary)]">
                          {dev.instance_id}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No programmer detected. Plug in your device and click refresh.
                  </p>
                )}
              </div>
            )}

            {/* Probe Result */}
            {probeResult && (
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                    <Cpu className="h-4 w-4 text-[var(--cui-accent)]" />
                    Chip Detection
                  </div>
                  <Badge
                    variant="outline"
                    className={
                      probeResult.detected
                        ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-400'
                        : 'border-red-500/35 bg-red-500/10 text-red-400'
                    }
                  >
                    {probeResult.detected ? 'Detected' : 'Not found'}
                  </Badge>
                </div>

                {probeResult.detected ? (
                  <>
                    <div className="grid grid-cols-2 gap-2.5 font-mono text-xs sm:grid-cols-4">
                      <div className="rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2">
                        <div className="text-[11px] font-sans text-muted-foreground">Chip</div>
                        <div className="mt-0.5 font-semibold text-foreground truncate">
                          {chip || probeResult.chip_name || 'Unknown'}
                        </div>
                      </div>
                      <div className="rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2">
                        <div className="text-[11px] font-sans text-muted-foreground">Vendor</div>
                        <div className="mt-0.5 font-semibold text-foreground truncate">
                          {probeResult.manufacturer || '—'}
                        </div>
                      </div>
                      <div className="rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2">
                        <div className="text-[11px] font-sans text-muted-foreground">Capacity</div>
                        <div className="mt-0.5 font-semibold tabular-nums text-foreground">
                          {probeResult.size_bytes > 0 ? formatFileSize(probeResult.size_bytes) : 'Auto'}
                        </div>
                      </div>
                      <div className="rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2">
                        <div className="text-[11px] font-sans text-muted-foreground">
                          {probeResult.jedec_id ? 'JEDEC ID' : 'Driver'}
                        </div>
                        <div className="mt-0.5 font-semibold text-foreground truncate">
                          {probeResult.jedec_id || probeResult.backend_used}
                        </div>
                      </div>
                    </div>

                    {probeResult.candidates.length > 1 && (
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        <span className="text-xs text-muted-foreground">Compatible profiles:</span>
                        {probeResult.candidates.map((cand) => (
                          <button
                            key={cand}
                            type="button"
                            onClick={() => setChip(cand)}
                            className={`rounded-lg border px-2.5 py-1 font-mono text-xs transition-colors duration-100 cursor-pointer ${
                              chip === cand
                                ? 'border-[var(--cui-accent)] bg-[var(--cui-accent-subtle)] text-foreground'
                                : 'border-border bg-[var(--cui-base-0)] text-muted-foreground hover:border-white/15 hover:text-foreground'
                            }`}
                          >
                            {cand}
                          </button>
                        ))}
                      </div>
                    )}
                  </>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No flash chip responded. Check clip pin 1 alignment and target power.
                  </p>
                )}
              </div>
            )}

            {/* Active / Completed Dump Progress */}
            {activeJob && (
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                    <HardDrive className="h-4 w-4 text-[var(--cui-accent)]" />
                    Extraction <span className="font-mono text-xs text-muted-foreground">#{activeJob.job_id}</span>
                  </div>
                  <Badge
                    variant="outline"
                    className={`font-mono text-[11px] capitalize ${
                      activeJob.status === 'completed'
                        ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-400'
                        : activeJob.status === 'error'
                          ? 'border-red-500/35 bg-red-500/10 text-red-400'
                          : activeJob.status === 'cancelled'
                            ? 'text-muted-foreground'
                            : 'border-[var(--cui-accent-border)] bg-[var(--cui-accent-subtle)] text-[#ff874d]'
                    }`}
                  >
                    {activeJob.status}
                  </Badge>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between font-mono text-xs">
                    <span className="text-muted-foreground">{activeJob.phase}</span>
                    <span className="tabular-nums text-foreground">
                      {activeJob.total_bytes > 0
                        ? `${formatFileSize(activeJob.bytes_read)} / ${formatFileSize(activeJob.total_bytes)} (${activeJob.percent.toFixed(0)}%)`
                        : `${activeJob.percent.toFixed(0)}%`}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--cui-tint)]">
                    <div
                      className={`h-full transition-[width] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                        activeJob.status === 'error'
                          ? 'bg-red-500'
                          : activeJob.status === 'completed'
                            ? 'bg-emerald-500'
                            : 'bg-[var(--cui-accent)]'
                      }`}
                      style={{
                        width: `${Math.max(activeJob.status === 'running' ? 6 : 0, Math.min(100, activeJob.percent))}%`,
                      }}
                    />
                  </div>
                </div>

                {activeJob.sha256 && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 font-mono text-xs">
                    <span className="truncate text-muted-foreground">
                      SHA-256: <span className="text-foreground">{activeJob.sha256}</span>
                    </span>
                    {activeJob.verified_match && (
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <ShieldCheck className="h-3.5 w-3.5" />
                        Verified
                      </span>
                    )}
                  </div>
                )}

                {activeJob.error && (
                  <div className="flex items-start gap-2 rounded-lg border border-destructive/35 bg-destructive/10 p-2.5 text-xs text-red-300">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>{activeJob.error}</span>
                  </div>
                )}

                {activeJob.status === 'completed' && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    {activeJob.imported_firmware_id ? (
                      <>
                        <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
                          <CheckCircle2 className="h-4 w-4" />
                          Imported{activeJob.unpack_started ? ' and unpacking' : ''}
                        </span>
                        <div className="flex items-center gap-2">
                          <Button size="sm" variant="outline" asChild>
                            <Link to={`/projects/${projectId}`}>Overview</Link>
                          </Button>
                          <Button size="sm" asChild>
                            <Link to={`/projects/${projectId}/explore`}>
                              <FolderSearch className="h-3.5 w-3.5" />
                              Explore Files
                            </Link>
                          </Button>
                        </div>
                      </>
                    ) : (
                      <>
                        <span className="text-xs text-muted-foreground">
                          Ready to import ({formatFileSize(activeJob.output_size)})
                        </span>
                        <Button size="sm" onClick={handleManualImport} disabled={importing}>
                          {importing ? <PixelLoader size="xs" /> : <Download className="h-3.5 w-3.5" />}
                          Import &amp; Unpack
                        </Button>
                      </>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Raw Hardware Log Console */}
            <div className="rounded-xl border border-border bg-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-border bg-[var(--cui-base-2)] px-4 py-2.5">
                <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                  <Terminal className="h-3.5 w-3.5" />
                  Output
                </div>
                {consoleOutput && (
                  <span className="font-mono text-[11px] text-[var(--cui-text-tertiary)]">
                    {consoleOutput.split('\n').length} lines
                  </span>
                )}
              </div>
              <pre className="h-60 overflow-auto whitespace-pre-wrap break-words bg-background p-4 font-mono text-xs leading-relaxed text-muted-foreground">
                {consoleOutput || 'No output yet.'}
                <div ref={logEndRef} />
              </pre>
            </div>
          </div>
        </div>
      </div>
    </TooltipProvider>
  )
}
