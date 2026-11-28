import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FolderSearch,
  HardDrive,
  Loader2,
  Plug,
  Power,
  PowerOff,
  Radio,
  RefreshCw,
  Search,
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
import { formatFileSize } from '@/utils/format'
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

export default function HardwareFlashPage() {
  const { projectId } = useParams<{ projectId: string }>()

  const [status, setStatus] = useState<HardwareBridgeStatus | null>(null)
  const [loadingStatus, setLoadingStatus] = useState(true)
  const [bridgeUrlInput, setBridgeUrlInput] = useState('')
  const [activeBridgeUrl, setActiveBridgeUrl] = useState<string | undefined>(undefined)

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
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null)

  const logEndRef = useRef<HTMLDivElement>(null)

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
        setError(extractApiError(err, 'Failed to query hardware flash bridge'))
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

  // Reset per-programmer options when user switches kits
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

  // Poll active dump job every 1.2s while running or verifying
  useEffect(() => {
    if (!projectId || !activeJob) return
    if (activeJob.status !== 'running' && activeJob.status !== 'verifying') return

    const timer = setInterval(async () => {
      try {
        const updated = await getFlashDumpJob(projectId, activeJob.job_id, activeBridgeUrl)
        setActiveJob(updated)
      } catch {
        // Keep polling transiently if bridge is busy
      }
    }, 1200)
    return () => clearInterval(timer)
  }, [projectId, activeJob, activeBridgeUrl])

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
    setStartingBridge(true)
    setError(null)

    // Invoke registered Windows custom URL protocol without navigating away from SPA
    const link = document.createElement('a')
    link.href = 'firmwareguard-bridge://start'
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)

    // Poll until bridge comes online (up to ~10 seconds)
    let attempts = 0
    const poll = setInterval(async () => {
      attempts += 1
      try {
        const res = await getHardwareStatus(projectId, activeBridgeUrl)
        setStatus(res)
        if (res.online) {
          clearInterval(poll)
          setStartingBridge(false)
          return
        }
      } catch {
        // continue polling
      }
      if (attempts >= 12) {
        clearInterval(poll)
        setStartingBridge(false)
        setError(
          'Bridge did not respond within 10s. If this is your first time, run scripts\\register-bridge-protocol.ps1 once on Windows (or start scripts\\start-flash-bridge.bat).',
        )
      }
    }, 850)
  }

  const handleStopBridge = async () => {
    if (!projectId) return
    setStoppingBridge(true)
    setError(null)
    try {
      await stopHardwareBridge(projectId, activeBridgeUrl)
      setTimeout(() => {
        void refreshStatus(activeBridgeUrl)
        setStoppingBridge(false)
      }, 600)
    } catch (err) {
      setError(extractApiError(err, 'Failed to stop Hardware Flash Bridge'))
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
      setError(extractApiError(err, 'Failed to start flash extraction'))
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
      setError(extractApiError(err, 'Failed to import dump into project'))
    } finally {
      setImporting(false)
    }
  }

  const copyCommand = (id: string, cmd: string) => {
    navigator.clipboard.writeText(cmd)
    setCopiedCmd(id)
    setTimeout(() => setCopiedCmd(null), 1600)
  }

  const isRunning = activeJob?.status === 'running' || activeJob?.status === 'verifying'
  const consoleOutput = activeJob?.logs || probeResult?.raw_output || ''

  return (
    <div className="-m-6 flex h-[calc(100vh-3.5rem)] flex-col">
      {/* Header Bar */}
      <div className="border-b border-border px-6 py-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-semibold tracking-tight text-foreground">
                Hardware Flash Extractor
              </h1>
              {status && (
                <Badge
                  variant="outline"
                  className={`font-mono text-[11px] ${
                    status.online
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                  }`}
                >
                  <Radio className="mr-1 h-3 w-3" />
                  {status.online ? 'BRIDGE ONLINE' : 'BRIDGE OFFLINE'}
                </Badge>
              )}
            </div>
            <p className="mt-0.5 text-sm text-muted-foreground">
              Dump SPI/NOR/EEPROM flash directly from CH341B, CH341A, XGecu T48, Raspberry Pi SPI, FTDI, and flashrom kits.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={bridgeUrlInput}
              onChange={(e) => setBridgeUrlInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleApplyBridgeUrl()}
              placeholder="http://host.docker.internal:9998 or Raspberry Pi IP"
              className="h-8 w-64 font-mono text-xs"
              aria-label="Hardware Flash Bridge URL"
            />
            {status?.online ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleStopBridge}
                disabled={stoppingBridge || isRunning}
              >
                {stoppingBridge ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <PowerOff className="h-3.5 w-3.5" />
                )}
                Stop Bridge
              </Button>
            ) : (
              <Button
                type="button"
                size="sm"
                onClick={handleStartBridge}
                disabled={startingBridge}
              >
                {startingBridge ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Power className="h-3.5 w-3.5" />
                )}
                {startingBridge ? 'Starting...' : 'Start Bridge'}
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleApplyBridgeUrl}
              disabled={loadingStatus}
            >
              {loadingStatus ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              Check Bridge
            </Button>
          </div>
        </div>
      </div>

      {/* Main Split Workbench */}
      <div className="flex flex-1 flex-col overflow-hidden lg:flex-row">
        {/* Left Control Column */}
        <div className="w-full shrink-0 overflow-y-auto border-b border-border p-5 space-y-5 lg:w-[420px] lg:border-b-0 lg:border-r">
          <div className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="fg-programmer-select"
                className="block text-xs font-medium text-muted-foreground"
              >
                Programming Kit
              </label>
              <select
                id="fg-programmer-select"
                value={programmerId}
                onChange={(e) => setProgrammerId(e.target.value)}
                disabled={isRunning}
                className="flex h-9 w-full rounded-md border border-border bg-background px-3 py-1 text-sm text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                {(status?.programmers ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Selected Kit Reference & Voltage Notice */}
            {selectedPreset && (
              <div className="space-y-2.5 rounded-md border border-border bg-card p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <span className="font-medium text-foreground">{selectedPreset.vendor_group}</span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {selectedPreset.backend}
                  </span>
                </div>

                <div className="flex flex-wrap gap-1">
                  {selectedPreset.interfaces.map((iface) => (
                    <Badge key={iface} variant="secondary" className="font-mono text-[10px]">
                      {iface}
                    </Badge>
                  ))}
                </div>

                <div
                  className={`rounded border px-2.5 py-2 leading-relaxed ${
                    selectedPreset.voltage_note.startsWith('WARNING')
                      ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                      : 'border-border bg-background/60 text-muted-foreground'
                  }`}
                >
                  <span className="font-medium text-foreground">Voltage: </span>
                  {selectedPreset.voltage_note}
                </div>

                <p className="leading-relaxed text-muted-foreground">
                  <span className="font-medium text-foreground">Wiring: </span>
                  {selectedPreset.pinout_hint}
                </p>
                <p className="leading-relaxed text-muted-foreground">
                  <span className="font-medium text-foreground">Driver: </span>
                  {selectedPreset.setup_hint}
                </p>
              </div>
            )}

            {/* Chip Model */}
            <div className="space-y-1.5">
              <label
                htmlFor="fg-chip-input"
                className="block text-xs font-medium text-muted-foreground"
              >
                Flash Chip Model {selectedPreset?.chip_required ? '*' : '(optional — auto-detected on SPI)'}
              </label>
              <Input
                id="fg-chip-input"
                value={chip}
                onChange={(e) => setChip(e.target.value)}
                disabled={isRunning}
                placeholder={
                  selectedPreset?.backend === 'minipro'
                    ? 'e.g. W25Q64BV@SOIC8 or W25Q128JV@SOIC8'
                    : 'Leave blank to auto-detect (e.g. W25Q128.V)'
                }
                className="font-mono text-xs"
              />
            </div>

            {/* Kit-specific options */}
            {selectedPreset && selectedPreset.options.length > 0 && (
              <div className="space-y-3">
                {selectedPreset.options.map((opt) =>
                  opt.type === 'boolean' ? (
                    <label
                      key={opt.key}
                      className="flex items-center gap-2.5 rounded-md border border-border px-3 py-2 text-xs cursor-pointer hover:border-border/80"
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(optionValues[opt.key])}
                        onChange={(e) =>
                          setOptionValues((prev) => ({ ...prev, [opt.key]: e.target.checked }))
                        }
                        disabled={isRunning}
                        className="rounded border-border"
                      />
                      <span className="text-foreground">{opt.label}</span>
                    </label>
                  ) : (
                    <div key={opt.key} className="space-y-1">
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
                  ),
                )}
              </div>
            )}

            {/* Safety & Pipeline Options */}
            <div className="space-y-2">
              <label className="flex items-start gap-2.5 rounded-md border border-border px-3 py-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={verifyDoubleRead}
                  onChange={(e) => setVerifyDoubleRead(e.target.checked)}
                  disabled={isRunning}
                  className="mt-0.5 rounded border-border"
                />
                <span className="text-xs leading-snug">
                  <span className="font-medium text-foreground">Double-read SHA-256 verification</span>
                  <span className="block text-muted-foreground">
                    Reads flash twice and compares hashes to catch loose SOIC-8 clip pins
                  </span>
                </span>
              </label>

              <label className="flex items-start gap-2.5 rounded-md border border-border px-3 py-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoImport}
                  onChange={(e) => setAutoImport(e.target.checked)}
                  disabled={isRunning}
                  className="mt-0.5 rounded border-border"
                />
                <span className="text-xs leading-snug">
                  <span className="font-medium text-foreground">Auto-import dump into this project</span>
                  <span className="block text-muted-foreground">
                    Streams verified .bin into FirmwareGuard storage on completion
                  </span>
                </span>
              </label>

              {autoImport && (
                <label className="flex items-center gap-2.5 rounded-md border border-border px-3 py-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoUnpack}
                    onChange={(e) => setAutoUnpack(e.target.checked)}
                    disabled={isRunning}
                    className="rounded border-border"
                  />
                  <span className="text-foreground">Unpack filesystem automatically after import</span>
                </label>
              )}
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="fg-hw-label"
                className="block text-xs font-medium text-muted-foreground"
              >
                Version Label (optional)
              </label>
              <Input
                id="fg-hw-label"
                value={versionLabel}
                onChange={(e) => setVersionLabel(e.target.value)}
                disabled={isRunning}
                placeholder="e.g. ch341b-spi-dump"
                className="font-mono text-xs"
              />
            </div>

            {error && (
              <div
                className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2.5 text-xs text-red-300"
                role="alert"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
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
                {probing ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Search className="h-4 w-4" />
                )}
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
                  Cancel Dump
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
                  {startingDump ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Download className="h-4 w-4" />
                  )}
                  Extract Firmware
                </Button>
              )}
            </div>
          </div>
        </div>

        {/* Right Telemetry & Console Column */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* Bridge Offline Setup Guide */}
          {status && !status.online && (
            <div className="rounded-lg border border-amber-500/35 bg-card p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <Plug className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">
                      Start the Hardware Flash Bridge on the machine holding your programmer
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                      Click <strong>Start Bridge</strong> to launch it silently on this Windows PC, or run the command below on another PC / Raspberry Pi.
                    </p>
                  </div>
                </div>
                <Button
                  type="button"
                  size="sm"
                  onClick={handleStartBridge}
                  disabled={startingBridge}
                >
                  {startingBridge ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Power className="h-3.5 w-3.5" />
                  )}
                  {startingBridge ? 'Starting Bridge...' : 'Start Bridge'}
                </Button>
              </div>

              <div className="space-y-3">
                {[
                  {
                    id: 'win-bridge',
                    title: 'Windows PC (CH341B / CH341A / XGecu T48)',
                    cmd: 'python E:\\project\\firmwareguard\\scripts\\firmwareguard-flash-bridge.py',
                    note: 'Or double-click scripts\\start-flash-bridge.bat. For CH341B/A, install either flashrom, WCH CH341PAR driver, or run: pip install pyusb libusb-package (with Zadig WinUSB).',
                  },
                  {
                    id: 'rpi-bridge',
                    title: 'Raspberry Pi / Linux SBC (Remote GPIO SPI over LAN)',
                    cmd: 'sudo apt install -y flashrom && python3 firmwareguard-flash-bridge.py --bind 0.0.0.0 --port 9998',
                    note: 'Enable SPI in raspi-config, run this on the Pi, then enter http://<raspberry-pi-ip>:9998 in the Bridge URL box above.',
                  },
                ].map((item) => (
                  <div
                    key={item.id}
                    className="rounded-md border border-border bg-background/60 p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-foreground">{item.title}</span>
                      <button
                        type="button"
                        onClick={() => copyCommand(item.id, item.cmd)}
                        className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground hover:text-foreground"
                      >
                        {copiedCmd === item.id ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedCmd === item.id ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <pre className="overflow-x-auto rounded bg-card px-2.5 py-2 font-mono text-xs text-foreground">
                      {item.cmd}
                    </pre>
                    <p className="text-[11px] text-muted-foreground">{item.note}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Bridge Online Hardware Inventory */}
          {status?.online && (
            <div className="rounded-lg border border-border bg-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Usb className="h-4 w-4 text-primary" />
                  Connected Host: {status.hostname || 'Bridge'} ({status.os} / {status.arch})
                </div>
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                  <Badge
                    variant="outline"
                    className={
                      status.tools.flashrom
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                        : 'text-muted-foreground'
                    }
                  >
                    flashrom: {status.tools.flashrom ? 'ready' : 'missing'}
                  </Badge>
                  <Badge
                    variant="outline"
                    className={
                      status.tools.minipro
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                        : 'text-muted-foreground'
                    }
                  >
                    minipro: {status.tools.minipro ? 'ready' : 'missing'}
                  </Badge>
                  <Badge
                    variant="outline"
                    className={
                      status.tools.ch341_dll || status.tools.pyusb
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                        : 'text-muted-foreground'
                    }
                  >
                    ch341_native:{' '}
                    {status.tools.ch341_dll
                      ? 'WCH DLL'
                      : status.tools.pyusb
                        ? 'pyusb'
                        : 'needs driver/pyusb'}
                  </Badge>
                </div>
              </div>

              {status.usb_devices.length > 0 ? (
                <div className="divide-y divide-border/60 rounded border border-border bg-background/60">
                  {status.usb_devices.map((dev, idx) => (
                    <div
                      key={`${dev.instance_id}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-medium text-foreground truncate">
                          {dev.name}
                        </div>
                        <div className="text-[11px] text-muted-foreground">{dev.hint}</div>
                      </div>
                      <span className="font-mono text-[10px] text-muted-foreground">
                        {dev.instance_id}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No USB flash programmers or <code className="font-mono">/dev/spidev*</code> devices detected right now. Plug in your CH341B / T48 and click <strong>Check Bridge</strong>.
                </p>
              )}
            </div>
          )}

          {/* Probe Result Readout */}
          {probeResult && (
            <div className="rounded-lg border border-border bg-card p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Cpu className="h-4 w-4 text-primary" />
                  Chip Detection Result
                </div>
                <Badge
                  variant="outline"
                  className={
                    probeResult.detected
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 font-mono text-[11px]'
                      : 'border-red-500/40 bg-red-500/15 text-red-300 font-mono text-[11px]'
                  }
                >
                  {probeResult.detected ? 'CHIP DETECTED' : 'NO CHIP FOUND'}
                </Badge>
              </div>

              {probeResult.detected ? (
                <>
                  <div className="grid grid-cols-2 gap-3 font-mono text-xs sm:grid-cols-4">
                    <div className="rounded border border-border bg-background/60 px-3 py-2">
                      <div className="text-[10px] uppercase text-muted-foreground">Chip</div>
                      <div className="mt-0.5 font-semibold text-foreground truncate">
                        {probeResult.chip_name || 'Unknown'}
                      </div>
                    </div>
                    <div className="rounded border border-border bg-background/60 px-3 py-2">
                      <div className="text-[10px] uppercase text-muted-foreground">Manufacturer</div>
                      <div className="mt-0.5 font-semibold text-foreground truncate">
                        {probeResult.manufacturer || '—'}
                      </div>
                    </div>
                    <div className="rounded border border-border bg-background/60 px-3 py-2">
                      <div className="text-[10px] uppercase text-muted-foreground">Capacity</div>
                      <div className="mt-0.5 font-semibold tabular-nums text-foreground">
                        {probeResult.size_bytes > 0 ? formatFileSize(probeResult.size_bytes) : 'Auto'}
                      </div>
                    </div>
                    <div className="rounded border border-border bg-background/60 px-3 py-2">
                      <div className="text-[10px] uppercase text-muted-foreground">
                        {probeResult.jedec_id ? 'JEDEC ID' : 'Driver'}
                      </div>
                      <div className="mt-0.5 font-semibold text-foreground truncate">
                        {probeResult.jedec_id || probeResult.backend_used}
                      </div>
                    </div>
                  </div>

                  {probeResult.candidates.length > 1 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-muted-foreground">
                        Multiple compatible chip profiles matched — click one to lock it in before dumping:
                      </p>
                      <div className="flex flex-wrap gap-1.5">
                        {probeResult.candidates.map((cand) => (
                          <button
                            key={cand}
                            type="button"
                            onClick={() => setChip(cand)}
                            className={`rounded border px-2 py-1 font-mono text-xs transition-colors ${
                              chip === cand
                                ? 'border-primary bg-primary/15 text-foreground'
                                : 'border-border bg-background text-muted-foreground hover:text-foreground'
                            }`}
                          >
                            {cand}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No flash chip responded. Double-check SOIC-8 clip pin 1 orientation, ensure the board is powered off, and inspect the hardware log below.
                </p>
              )}
            </div>
          )}

          {/* Active / Completed Dump Progress */}
          {activeJob && (
            <div className="rounded-lg border border-border bg-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <HardDrive className="h-4 w-4 text-primary" />
                  Extraction Job <span className="font-mono text-xs text-muted-foreground">#{activeJob.job_id}</span>
                </div>
                <Badge
                  variant="outline"
                  className={`font-mono text-[11px] uppercase ${
                    activeJob.status === 'completed'
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : activeJob.status === 'error'
                        ? 'border-red-500/40 bg-red-500/15 text-red-300'
                        : activeJob.status === 'cancelled'
                          ? 'text-muted-foreground'
                          : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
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
                <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
                  <div
                    className={`h-full transition-all duration-300 ${
                      activeJob.status === 'error'
                        ? 'bg-red-500'
                        : activeJob.status === 'completed'
                          ? 'bg-emerald-500'
                          : 'bg-foreground'
                    }`}
                    style={{ width: `${Math.max(activeJob.status === 'running' ? 6 : 0, Math.min(100, activeJob.percent))}%` }}
                  />
                </div>
              </div>

              {activeJob.sha256 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-background/60 px-3 py-2 font-mono text-xs">
                  <span className="truncate text-muted-foreground">
                    SHA-256: <span className="text-foreground">{activeJob.sha256}</span>
                  </span>
                  {activeJob.verified_match && (
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Pass 1 == Pass 2 Verified
                    </span>
                  )}
                </div>
              )}

              {activeJob.error && (
                <div className="flex items-start gap-2 rounded border border-destructive/40 bg-destructive/10 p-2.5 text-xs text-red-300">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{activeJob.error}</span>
                </div>
              )}

              {activeJob.status === 'completed' && (
                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  {activeJob.imported_firmware_id ? (
                    <>
                      <span className="inline-flex items-center gap-1.5 text-xs text-emerald-300">
                        <CheckCircle2 className="h-4 w-4" />
                        Imported into project{activeJob.unpack_started ? ' and unpacking started' : ''}.
                      </span>
                      <div className="flex items-center gap-2">
                        <Button size="sm" variant="outline" asChild>
                          <Link to={`/projects/${projectId}`}>Project Overview</Link>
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
                        Dump verified on bridge ({formatFileSize(activeJob.output_size)}). Import it into this project to unpack and audit.
                      </span>
                      <Button size="sm" onClick={handleManualImport} disabled={importing}>
                        {importing ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Download className="h-3.5 w-3.5" />
                        )}
                        Import &amp; Unpack
                      </Button>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Raw Hardware Log Console */}
          <div className="rounded-lg border border-border bg-card overflow-hidden">
            <div className="flex items-center justify-between border-b border-border px-4 py-2.5">
              <div className="flex items-center gap-2 font-mono text-xs font-medium text-muted-foreground">
                <Terminal className="h-3.5 w-3.5" />
                Hardware Bridge Output
              </div>
              {consoleOutput && (
                <span className="font-mono text-[10px] text-muted-foreground">
                  {consoleOutput.split('\n').length} lines
                </span>
              )}
            </div>
            <pre className="h-64 overflow-auto bg-background p-4 font-mono text-xs leading-relaxed text-muted-foreground">
              {consoleOutput || 'Run "Detect Chip" or "Extract Firmware" to view live programmer output here.'}
              <div ref={logEndRef} />
            </pre>
          </div>
        </div>
      </div>
    </div>
  )
}
