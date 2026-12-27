import { useCallback, useEffect, useRef, useState } from 'react'
import { useParams } from 'react-router-dom'
import {
  Bug,
  Play,
  Square,
  RefreshCw,
  AlertCircle,
  ShieldAlert,
  Search,
  Target,
  ChevronDown,
  ChevronUp,
  FileText,
  X,
} from 'lucide-react'
import {
  DotMatrixEmpty,
  PixelLoader,
  SplitWorkbenchSkeleton,
} from '@/components/ui/coderabbit-loader'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { formatDate } from '@/utils/format'
import {
  analyzeTarget,
  createCampaign,
  startCampaign,
  stopCampaign,
  listCampaigns,
  getCampaign,
  getCampaignLogs,
  listCrashes,
  triageCrash,
  getCrashDetail,
  linkCrashFinding,
} from '@/api/fuzzing'
import { getBinaryHardening } from '@/api/analysis'
import { createFinding } from '@/api/findings'
import type {
  BinaryHardeningRecord,
  FuzzingCampaign,
  FuzzingCrash,
  FuzzingStatus,
  FuzzingTargetAnalysis,
  CrashExploitability,
  Severity,
} from '@/types'

const STATUS_META: Record<FuzzingStatus, { label: string; dot: string; text: string }> = {
  created: { label: 'Created', dot: 'bg-[#52565e]', text: 'text-muted-foreground' },
  running: { label: 'Running', dot: 'bg-emerald-400/90', text: 'text-emerald-400' },
  stopped: { label: 'Stopped', dot: 'bg-[#52565e]', text: 'text-muted-foreground' },
  completed: { label: 'Completed', dot: 'bg-sky-400/85', text: 'text-sky-300' },
  error: { label: 'Error', dot: 'bg-rose-400/90', text: 'text-rose-300' },
}

const EXPLOIT_META: Record<CrashExploitability, { label: string; dot: string; text: string }> = {
  exploitable: { label: 'Exploitable', dot: 'bg-rose-400/90', text: 'text-rose-300' },
  probably_exploitable: { label: 'Prob. exploitable', dot: 'bg-[var(--cui-accent)]', text: 'text-orange-300' },
  probably_not: { label: 'Prob. not', dot: 'bg-amber-400/85', text: 'text-amber-200' },
  unknown: { label: 'Unknown', dot: 'bg-[#52565e]', text: 'text-muted-foreground' },
}

function extractFuzzError(err: unknown, fallback: string): string {
  if (err && typeof err === 'object' && 'response' in err) {
    const detail = (err as { response?: { data?: { detail?: string } } }).response?.data?.detail
    if (detail) return detail
  }
  return err instanceof Error && err.message ? err.message : fallback
}

export default function FuzzingPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <FuzzingPageContent key={projectId} projectId={projectId} />
}

function FuzzingPageContent({ projectId }: { projectId: string | undefined }) {
  const [campaigns, setCampaigns] = useState<FuzzingCampaign[]>([])
  const [loading, setLoading] = useState(true)
  const [creating, setCreating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // New campaign form
  const [binaryPath, setBinaryPath] = useState('')
  const [arguments_, setArguments] = useState('')
  const [desock, setDesock] = useState(false)
  const [timeoutPerExec, setTimeoutPerExec] = useState(1000)
  const [memoryLimit, setMemoryLimit] = useState(256)
  const [analysis, setAnalysis] = useState<FuzzingTargetAnalysis | null>(null)
  const [analyzing, setAnalyzing] = useState(false)
  const [triagingId, setTriagingId] = useState<string | null>(null)

  // Binary picker dropdown
  const [pickerOpen, setPickerOpen] = useState(false)
  const [binaries, setBinaries] = useState<BinaryHardeningRecord[]>([])
  const [binariesLoading, setBinariesLoading] = useState(false)
  const [binariesLoaded, setBinariesLoaded] = useState(false)
  const [pickerFilter, setPickerFilter] = useState('')

  // Selected campaign
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [crashes, setCrashes] = useState<FuzzingCrash[]>([])
  const [crashesLoading, setCrashesLoading] = useState(false)

  const selectedCampaign = campaigns.find((c) => c.id === selectedId) ?? null

  const loadCampaigns = useCallback(async () => {
    if (!projectId) return
    try {
      const data = await listCampaigns(projectId)
      setCampaigns(data)

      setSelectedId((prev) => {
        if (prev && data.some((c) => c.id === prev)) return prev
        const running = data.find((c) => c.status === 'running')
        return running?.id ?? data[0]?.id ?? null
      })
    } catch (err) {
      setError(extractFuzzError(err, 'Failed to load fuzzing campaigns'))
    } finally {
      setLoading(false)
    }
  }, [projectId])

  useEffect(() => {
    void loadCampaigns()
  }, [loadCampaigns])

  const hasRunningCampaign = campaigns.some((c) => c.status === 'running')
  const selectedIsRunningRef = useRef(false)
  useEffect(() => {
    selectedIsRunningRef.current = Boolean(
      selectedCampaign && selectedCampaign.status === 'running',
    )
  }, [selectedCampaign])

  useEffect(() => {
    if (!projectId || !hasRunningCampaign) return

    const interval = setInterval(async () => {
      await loadCampaigns()
      if (selectedId && selectedIsRunningRef.current) {
        try {
          const crashData = await listCrashes(projectId, selectedId)
          setCrashes(crashData)
        } catch {
          // transient poll failure
        }
      }
    }, 5000)
    return () => clearInterval(interval)
  }, [projectId, hasRunningCampaign, selectedId, loadCampaigns])

  useEffect(() => {
    if (!projectId || !selectedId) {
      setCrashes([])
      return
    }
    let cancelled = false
    setCrashesLoading(true)
    listCrashes(projectId, selectedId)
      .then((data) => {
        if (!cancelled) setCrashes(data)
      })
      .catch(() => {
        if (!cancelled) setCrashes([])
      })
      .finally(() => {
        if (!cancelled) setCrashesLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [projectId, selectedId])

  const handleAnalyze = async (pathOverride?: string) => {
    const targetPath = (pathOverride ?? binaryPath).trim()
    if (!projectId || !targetPath) return
    setAnalyzing(true)
    setError(null)
    setAnalysis(null)
    try {
      const result = await analyzeTarget(projectId, targetPath)
      setAnalysis(result)
      if (result.recommended_strategy === 'network') {
        setDesock(true)
      } else if (result.recommended_strategy === 'file' && !arguments_.trim()) {
        setArguments('@@')
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Analysis failed'
      if (typeof err === 'object' && err !== null && 'response' in err) {
        const resp = (err as { response?: { data?: { detail?: string } } }).response
        setError(resp?.data?.detail || msg)
      } else {
        setError(msg)
      }
    } finally {
      setAnalyzing(false)
    }
  }

  const handleTogglePicker = async () => {
    const nextOpen = !pickerOpen
    setPickerOpen(nextOpen)
    if (nextOpen && !binariesLoaded && projectId) {
      setBinariesLoading(true)
      try {
        const res = await getBinaryHardening(projectId)
        const execs = res.binaries
          .filter((b) => b.binary_type === 'executable')
          .sort((a, b) => a.path.localeCompare(b.path))
        setBinaries(execs)
        setBinariesLoaded(true)
      } catch {
        setError('Could not load firmware executables. Make sure firmware is unpacked.')
      } finally {
        setBinariesLoading(false)
      }
    }
  }

  const handlePickBinary = (path: string) => {
    setBinaryPath(path)
    setPickerOpen(false)
    setPickerFilter('')
    void handleAnalyze(path)
  }

  const filteredBinaries = binaries.filter((b) => {
    const q = pickerFilter.trim().toLowerCase()
    return !q || b.path.toLowerCase().includes(q) || b.filename.toLowerCase().includes(q)
  })

  const handleCreate = async () => {
    if (!projectId || !binaryPath.trim()) return
    setCreating(true)
    setError(null)
    try {
      const campaign = await createCampaign(projectId, {
        binary_path: binaryPath.trim(),
        timeout_per_exec: timeoutPerExec,
        memory_limit: memoryLimit,
        arguments: arguments_.trim() || undefined,
        desock,
      })
      const started = await startCampaign(projectId, campaign.id)
      setSelectedId(started.id)
      await loadCampaigns()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to create campaign'
      if (typeof err === 'object' && err !== null && 'response' in err) {
        const resp = (err as { response?: { data?: { detail?: string } } }).response
        setError(resp?.data?.detail || msg)
      } else {
        setError(msg)
      }
    } finally {
      setCreating(false)
    }
  }

  const handleStartExisting = async (campaignId: string) => {
    if (!projectId) return
    setError(null)
    try {
      const started = await startCampaign(projectId, campaignId)
      setSelectedId(started.id)
      await loadCampaigns()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to start campaign'
      if (typeof err === 'object' && err !== null && 'response' in err) {
        const resp = (err as { response?: { data?: { detail?: string } } }).response
        setError(resp?.data?.detail || msg)
      } else {
        setError(msg)
      }
    }
  }

  const handleStop = async (campaignId: string) => {
    if (!projectId) return
    setError(null)
    try {
      await stopCampaign(projectId, campaignId)
      await loadCampaigns()
    } catch (err) {
      setError(extractFuzzError(err, 'Failed to stop campaign'))
    }
  }

  const handleTriage = async (crashId: string) => {
    if (!projectId || !selectedId) return
    setTriagingId(crashId)
    setError(null)
    try {
      const result = await triageCrash(projectId, selectedId, crashId)
      setCrashes((prev) => prev.map((c) => (c.id === result.id ? result : c)))
    } catch (err) {
      setError(extractFuzzError(err, 'Failed to triage crash'))
    } finally {
      setTriagingId(null)
    }
  }

  if (loading) {
    return <SplitWorkbenchSkeleton fullBleed={false} label="Loading fuzzing campaigns." />
  }

  const runningCount = campaigns.filter((c) => c.status === 'running').length
  const totalCrashes = campaigns.reduce((sum, c) => sum + (c.crashes_count || 0), 0)

  return (
    <div className="w-full space-y-5">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Automated fuzzing
          </h1>
          <p className="text-xs text-muted-foreground">
            AFL++ QEMU-mode fuzzing for cross-architecture firmware binaries
            {campaigns.length > 0
              ? ` · ${campaigns.length} ${campaigns.length === 1 ? 'campaign' : 'campaigns'}`
              : ''}
            {runningCount > 0 ? ` · ${runningCount} running` : ''}
            {totalCrashes > 0 ? ` · ${totalCrashes} crashes` : ''}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button type="button" variant="outline" size="sm" onClick={loadCampaigns}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Main 12-Column Workbench Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12 items-start">
        {/* Left Column: Campaign Builder + Campaign List */}
        <div className="space-y-5 lg:col-span-4">
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
              <h2 className="text-sm font-semibold text-foreground">New campaign</h2>
              {binaryPath.trim() && (
                <button
                  type="button"
                  onClick={() => void handleAnalyze()}
                  disabled={analyzing}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--cui-accent)] transition-opacity hover:opacity-80 disabled:opacity-50 cursor-pointer"
                >
                  <Target className="h-3.5 w-3.5" />
                  {analyzing ? 'Analyzing...' : 'Analyze target'}
                </button>
              )}
            </div>

            <div className="space-y-4 p-5">
              {/* Binary Path + Executable Picker */}
              <div className="space-y-1.5">
                <label htmlFor="fuzz-binary-path" className="block text-xs font-medium text-muted-foreground">
                  Binary path
                </label>
                <div className="flex gap-2">
                  <Input
                    id="fuzz-binary-path"
                    type="text"
                    value={binaryPath}
                    onChange={(e) => setBinaryPath(e.target.value)}
                    placeholder="/usr/sbin/httpd"
                    className="h-8 flex-1 bg-[var(--cui-base-0)] font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={handleTogglePicker}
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
                        placeholder="Filter executables (e.g. httpd, busybox)..."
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

              {/* Target analysis summary */}
              {analyzing && (
                <div className="rounded-lg border border-border bg-[var(--cui-base-0)] px-3.5 py-3">
                  <PixelLoader
                    size="xs"
                    label="Analyzing target inputs and sinks."
                    className="text-xs text-muted-foreground"
                  />
                </div>
              )}

              {analysis && !analyzing && <TargetAnalysisCard analysis={analysis} />}

              {/* Arguments */}
              <div className="space-y-1.5">
                <label htmlFor="fuzz-args" className="block text-xs font-medium text-muted-foreground">
                  Arguments
                </label>
                <Input
                  id="fuzz-args"
                  type="text"
                  value={arguments_}
                  onChange={(e) => setArguments(e.target.value)}
                  placeholder="@@ for file input, blank for stdin"
                  className="h-8 bg-[var(--cui-base-0)] font-mono text-xs"
                />
              </div>

              {/* Desocketing Switch Row */}
              <div className="flex items-center justify-between gap-3 border-y border-border/70 py-3">
                <div className="min-w-0 space-y-0.5">
                  <label
                    htmlFor="fuzz-desock-switch"
                    className="block text-xs font-medium text-foreground cursor-pointer"
                  >
                    Desocketing (LD_PRELOAD)
                  </label>
                  <p className="text-[11px] text-[var(--cui-text-tertiary)]">
                    Redirect socket accept/recv to stdin for network daemons
                  </p>
                </div>
                <Switch
                  id="fuzz-desock-switch"
                  checked={desock}
                  onCheckedChange={setDesock}
                />
              </div>

              {/* Timeout & Memory Limits */}
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label htmlFor="fuzz-timeout" className="block text-xs font-medium text-muted-foreground">
                    Timeout (ms)
                  </label>
                  <Input
                    id="fuzz-timeout"
                    type="number"
                    value={timeoutPerExec}
                    onChange={(e) => setTimeoutPerExec(parseInt(e.target.value) || 1000)}
                    min={100}
                    max={30000}
                    className="h-8 bg-[var(--cui-base-0)] font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="fuzz-memory" className="block text-xs font-medium text-muted-foreground">
                    Memory (MB)
                  </label>
                  <Input
                    id="fuzz-memory"
                    type="number"
                    value={memoryLimit}
                    onChange={(e) => setMemoryLimit(parseInt(e.target.value) || 256)}
                    min={64}
                    max={1024}
                    className="h-8 bg-[var(--cui-base-0)] font-mono text-xs"
                  />
                </div>
              </div>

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
                onClick={handleCreate}
                disabled={creating || !binaryPath.trim()}
                className="w-full"
              >
                <Bug className="h-3.5 w-3.5" />
                {creating ? 'Starting campaign...' : 'Create & start campaign'}
              </Button>
            </div>
          </section>

          {/* Campaigns List Card */}
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
              <h2 className="text-sm font-semibold text-foreground">Campaigns</h2>
              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                {campaigns.length}
              </span>
            </div>

            {campaigns.length === 0 ? (
              <div className="px-5 py-6 text-center text-xs text-muted-foreground">
                No campaigns created yet.
              </div>
            ) : (
              <div className="divide-y divide-border/70">
                {campaigns.map((campaign) => {
                  const meta = STATUS_META[campaign.status] ?? STATUS_META.created
                  const isSelected = selectedId === campaign.id
                  return (
                    <div
                      key={campaign.id}
                      onClick={() => setSelectedId(campaign.id)}
                      className={`px-5 py-3.5 transition-colors duration-100 cursor-pointer ${
                        isSelected ? 'bg-[var(--cui-tint)]' : 'hover:bg-[var(--cui-tint)]/55'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${meta.dot}`} />
                          <span className="truncate font-mono text-xs font-medium text-foreground">
                            {campaign.binary_path}
                          </span>
                        </div>
                        <div onClick={(e) => e.stopPropagation()} className="shrink-0">
                          {campaign.status === 'running' ? (
                            <Button
                              type="button"
                              variant="destructive"
                              size="xs"
                              onClick={() => void handleStop(campaign.id)}
                            >
                              <Square className="h-2.5 w-2.5" />
                              Stop
                            </Button>
                          ) : campaign.status === 'created' || campaign.status === 'stopped' ? (
                            <Button
                              type="button"
                              variant="outline"
                              size="xs"
                              onClick={() => void handleStartExisting(campaign.id)}
                            >
                              <Play className="h-2.5 w-2.5" />
                              Start
                            </Button>
                          ) : null}
                        </div>
                      </div>

                      <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-[var(--cui-text-tertiary)]">
                        <span className={meta.text}>{meta.label}</span>
                        <span>·</span>
                        <span>{formatDate(campaign.created_at)}</span>
                        {campaign.stats && typeof campaign.stats.execs_per_sec === 'number' && (
                          <>
                            <span>·</span>
                            <span className="tabular-nums text-muted-foreground">
                              {campaign.stats.execs_per_sec.toFixed(1)}/s
                            </span>
                          </>
                        )}
                        {campaign.crashes_count > 0 && (
                          <>
                            <span>·</span>
                            <span className="font-medium text-rose-300">
                              {campaign.crashes_count} crash
                              {campaign.crashes_count !== 1 ? 'es' : ''}
                            </span>
                          </>
                        )}
                      </div>

                      {campaign.error_message && (
                        <p className="mt-1.5 truncate text-[11px] text-rose-300/90">
                          {campaign.error_message}
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </section>
        </div>

        {/* Right Column: Campaign Telemetry + Crashes (or Guided Empty State) */}
        <div className="space-y-5 lg:col-span-8 min-w-0">
          {selectedCampaign ? (
            <CampaignDetail
              key={selectedCampaign.id}
              projectId={projectId!}
              campaign={selectedCampaign}
              crashes={crashes}
              crashesLoading={crashesLoading}
              triagingId={triagingId}
              onTriage={handleTriage}
              onCrashUpdate={(updated) =>
                setCrashes((prev) => prev.map((c) => (c.id === updated.id ? updated : c)))
              }
              onRefresh={async () => {
                if (!projectId || !selectedId) return
                try {
                  const updated = await getCampaign(projectId, selectedId)
                  setCampaigns((prev) => prev.map((c) => (c.id === updated.id ? updated : c)))
                  const crashData = await listCrashes(projectId, selectedId)
                  setCrashes(crashData)
                } catch {
                  // ignore
                }
              }}
            />
          ) : (
            <section className="overflow-hidden rounded-xl border border-border bg-card">
              <DotMatrixEmpty
                icon={<Bug className="h-5 w-5" />}
                title="No fuzzing campaign selected"
                description="Pick an unpacked ELF executable on the left, analyze its dangerous sinks and input vectors, and launch an AFL++ QEMU campaign to discover memory-corruption crashes."
                action={
                  <Button type="button" variant="outline" size="sm" onClick={handleTogglePicker}>
                    <Search className="h-3.5 w-3.5" />
                    Browse firmware executables
                  </Button>
                }
                className="rounded-none border-none py-16"
              />

              <div className="grid grid-cols-1 gap-px border-t border-border bg-border sm:grid-cols-3">
                <div className="bg-[var(--cui-base-0)]/65 px-5 py-4 space-y-1">
                  <p className="text-xs font-medium text-foreground">1. Pick ELF target</p>
                  <p className="text-[11px] leading-relaxed text-[var(--cui-text-tertiary)]">
                    Choose a parser or network daemon from unpacked executables.
                  </p>
                </div>
                <div className="bg-[var(--cui-base-0)]/65 px-5 py-4 space-y-1">
                  <p className="text-xs font-medium text-foreground">2. Analyze &amp; configure</p>
                  <p className="text-[11px] leading-relaxed text-[var(--cui-text-tertiary)]">
                    Auto-detect file (@@) vs socket inputs and enable LD_PRELOAD desocketing.
                  </p>
                </div>
                <div className="bg-[var(--cui-base-0)]/65 px-5 py-4 space-y-1">
                  <p className="text-xs font-medium text-foreground">3. Triage crashes</p>
                  <p className="text-[11px] leading-relaxed text-[var(--cui-text-tertiary)]">
                    Inspect stack traces, crash input hex dumps, and promote crashes to Findings.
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

// ── Target Analysis Card ──

function TargetAnalysisCard({ analysis }: { analysis: FuzzingTargetAnalysis }) {
  const score = analysis.fuzzing_score
  const barTone =
    score >= 60 ? 'bg-emerald-400/80' : score >= 30 ? 'bg-amber-400/80' : 'bg-rose-400/80'

  return (
    <div className="space-y-3 rounded-lg border border-border bg-[var(--cui-base-0)] p-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">Target suitability</span>
        <span className="font-mono text-sm font-semibold tabular-nums text-foreground">
          {score} / 100
        </span>
      </div>

      <div className="h-1.5 overflow-hidden rounded-full bg-[var(--cui-tint)]">
        <div className={`h-full rounded-full transition-[width] duration-200 ${barTone}`} style={{ width: `${score}%` }} />
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs">
        <div>
          <span className="text-[var(--cui-text-tertiary)]">Strategy: </span>
          <span className="font-medium text-foreground">{analysis.recommended_strategy}</span>
        </div>
        <div>
          <span className="text-[var(--cui-text-tertiary)]">Functions: </span>
          <span className="font-mono tabular-nums text-foreground">{analysis.function_count}</span>
        </div>
      </div>

      {analysis.dangerous_functions.length > 0 && (
        <div className="text-xs">
          <span className="text-[var(--cui-text-tertiary)]">Sinks: </span>
          <span className="font-mono text-orange-300/90 break-words">
            {analysis.dangerous_functions.join(', ')}
          </span>
        </div>
      )}

      {analysis.input_sources.length > 0 && (
        <div className="text-xs">
          <span className="text-[var(--cui-text-tertiary)]">Inputs: </span>
          <span className="font-mono text-muted-foreground break-words">
            {analysis.input_sources.join(', ')}
          </span>
        </div>
      )}
    </div>
  )
}

// ── Campaign Detail ──

function CampaignDetail({
  projectId,
  campaign,
  crashes,
  crashesLoading,
  triagingId,
  onTriage,
  onRefresh,
  onCrashUpdate,
}: {
  projectId: string
  campaign: FuzzingCampaign
  crashes: FuzzingCrash[]
  crashesLoading: boolean
  triagingId: string | null
  onTriage: (crashId: string) => void
  onRefresh: () => void
  onCrashUpdate: (crash: FuzzingCrash) => void
}) {
  const stats = campaign.stats
  const meta = STATUS_META[campaign.status] ?? STATUS_META.created
  const [expandedCrash, setExpandedCrash] = useState<string | null>(null)
  const [hexDumps, setHexDumps] = useState<Record<string, string | null>>({})
  const [hexLoading, setHexLoading] = useState<Record<string, boolean>>({})
  const [findingCreating, setFindingCreating] = useState<Record<string, boolean>>({})
  const [detailError, setDetailError] = useState<string | null>(null)
  const [showLogs, setShowLogs] = useState(false)
  const [logs, setLogs] = useState<string | null>(null)
  const [logsLoading, setLogsLoading] = useState(false)

  const handleToggleLogs = async () => {
    if (showLogs) {
      setShowLogs(false)
      return
    }
    setShowLogs(true)
    setLogsLoading(true)
    try {
      const text = await getCampaignLogs(projectId, campaign.id)
      setLogs(text)
    } catch {
      setLogs('Failed to fetch AFL++ logs.')
    } finally {
      setLogsLoading(false)
    }
  }

  const loadHexDump = async (crashId: string) => {
    if (hexDumps[crashId] !== undefined) return
    setHexLoading((prev) => ({ ...prev, [crashId]: true }))
    try {
      const detail = await getCrashDetail(projectId, campaign.id, crashId)
      setHexDumps((prev) => ({ ...prev, [crashId]: detail.crash_input_hex }))
    } catch {
      setHexDumps((prev) => ({ ...prev, [crashId]: null }))
    } finally {
      setHexLoading((prev) => ({ ...prev, [crashId]: false }))
    }
  }

  const handleCreateFinding = async (crash: FuzzingCrash) => {
    setFindingCreating((prev) => ({ ...prev, [crash.id]: true }))
    setDetailError(null)
    try {
      const finding = await createFinding(projectId, {
        title: `Fuzzing crash: ${crash.signal || 'unknown signal'} in ${campaign.binary_path}`,
        severity: exploitabilityToSeverity(crash.exploitability),
        description: [
          `AFL++ fuzzing discovered a crash in \`${campaign.binary_path}\`.`,
          '',
          `- **Crash file:** ${crash.crash_filename}`,
          `- **Signal:** ${crash.signal || 'unknown'}`,
          `- **Exploitability:** ${crash.exploitability || 'not triaged'}`,
          crash.crash_size != null ? `- **Input size:** ${crash.crash_size} bytes` : '',
        ]
          .filter(Boolean)
          .join('\n'),
        evidence: crash.triage_output || crash.stack_trace || undefined,
        file_path: campaign.binary_path,
        source: 'fuzzing',
      })
      const linked = await linkCrashFinding(projectId, campaign.id, crash.id, finding.id)
      onCrashUpdate(linked)
    } catch (err) {
      setDetailError(extractFuzzError(err, 'Failed to create or link finding for crash'))
    } finally {
      setFindingCreating((prev) => ({ ...prev, [crash.id]: false }))
    }
  }

  const statCells = stats
    ? [
        {
          label: 'Execs / sec',
          value: typeof stats.execs_per_sec === 'number' ? stats.execs_per_sec.toFixed(1) : '—',
          dot: 'bg-[#52565e]',
        },
        {
          label: 'Total execs',
          value: typeof stats.total_execs === 'number' ? stats.total_execs.toLocaleString() : '—',
          dot: 'bg-[#52565e]',
        },
        {
          label: 'Corpus',
          value: String(stats.corpus_count ?? 0),
          dot: 'bg-[#52565e]',
        },
        {
          label: 'Crashes',
          value: String(stats.saved_crashes ?? 0),
          dot: (stats.saved_crashes ?? 0) > 0 ? 'bg-rose-400/90' : 'bg-[#52565e]',
        },
        {
          label: 'Hangs',
          value: String(stats.saved_hangs ?? 0),
          dot: (stats.saved_hangs ?? 0) > 0 ? 'bg-amber-400/85' : 'bg-[#52565e]',
        },
        {
          label: 'Stability',
          value: String(stats.stability ?? '—'),
          dot: 'bg-[#52565e]',
        },
        {
          label: 'Coverage',
          value: String(stats.bitmap_cvg ?? '—'),
          dot: 'bg-[#52565e]',
        },
        {
          label: 'Run time',
          value: formatDuration(Number(stats.run_time ?? 0)),
          dot: 'bg-[#52565e]',
        },
      ]
    : []

  return (
    <div className="space-y-5">
      {/* Campaign Summary Card */}
      <section className="overflow-hidden rounded-xl border border-border bg-card">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="truncate font-mono text-sm font-semibold text-foreground">
                {campaign.binary_path}
              </h2>
              <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${meta.text}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
                {meta.label}
              </span>
            </div>
            <p className="text-xs text-[var(--cui-text-tertiary)]">
              Created {formatDate(campaign.created_at)}
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <Button type="button" variant="outline" size="sm" onClick={handleToggleLogs}>
              <FileText className="h-3.5 w-3.5" />
              Logs
              {showLogs ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={onRefresh}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        </div>

        {/* Error banner */}
        {campaign.error_message && (
          <div className="border-t border-border px-5 py-3.5">
            <div className="rounded-lg border border-destructive/35 bg-destructive/10 p-3.5 text-xs text-rose-300">
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="font-medium">Campaign error</p>
                  <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap break-words font-mono text-[11px] text-rose-200/90">
                    {campaign.error_message}
                  </pre>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Expandable AFL++ Logs */}
        {showLogs && (
          <div className="border-t border-border bg-[var(--cui-base-0)] p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">AFL++ output log</span>
              <button
                type="button"
                onClick={async () => {
                  setLogsLoading(true)
                  try {
                    setLogs(await getCampaignLogs(projectId, campaign.id))
                  } catch {
                    setLogs('Failed to fetch AFL++ logs.')
                  } finally {
                    setLogsLoading(false)
                  }
                }}
                className="text-xs font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
              >
                Reload
              </button>
            </div>
            {logsLoading ? (
              <div className="py-4">
                <PixelLoader size="xs" label="Loading AFL++ logs." className="text-xs text-muted-foreground" />
              </div>
            ) : (
              <pre className="max-h-64 overflow-y-auto whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-foreground/90">
                {logs || 'No logs available.'}
              </pre>
            )}
          </div>
        )}

        {/* Unified 4x2 Telemetry Strip */}
        {statCells.length > 0 && (
          <div className="border-t border-border bg-border">
            <div className="grid grid-cols-2 gap-px sm:grid-cols-4">
              {statCells.map((cell) => (
                <div key={cell.label} className="flex flex-col justify-between gap-2 bg-card px-4 py-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">{cell.label}</span>
                    <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${cell.dot}`} />
                  </div>
                  <div className="text-lg font-semibold tracking-tight tabular-nums text-foreground">
                    {cell.value}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {!stats && campaign.status === 'running' && (
          <div className="border-t border-border px-5 py-4">
            <PixelLoader
              size="xs"
              label="Waiting for AFL++ telemetry."
              className="text-xs text-muted-foreground"
            />
          </div>
        )}
      </section>

      {/* Crashes Card */}
      <section className="overflow-hidden rounded-xl border border-border bg-card">
        <div className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
          <h3 className="text-sm font-semibold text-foreground">Crashes</h3>
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {crashes.length}
          </span>
        </div>

        {detailError && (
          <div
            role="alert"
            className="mx-5 mt-3 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-xs text-rose-300"
          >
            {detailError}
          </div>
        )}

        {crashesLoading ? (
          <div className="px-5 py-6">
            <PixelLoader size="xs" label="Loading crashes." className="text-xs text-muted-foreground" />
          </div>
        ) : crashes.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-muted-foreground">
            {campaign.status === 'running'
              ? 'No crashes discovered yet — fuzzer is running.'
              : 'No crashes found for this campaign.'}
          </div>
        ) : (
          <div className="divide-y divide-border/70">
            {crashes.map((crash) => {
              const isExpanded = expandedCrash === crash.id
              const exploitMeta = crash.exploitability
                ? EXPLOIT_META[crash.exploitability] ?? EXPLOIT_META.unknown
                : null

              return (
                <div key={crash.id}>
                  <div className="flex w-full items-center justify-between gap-3 px-5 py-3 transition-colors duration-100 hover:bg-[var(--cui-tint)]/55">
                    <button
                      type="button"
                      aria-expanded={isExpanded}
                      onClick={() => {
                        const next = isExpanded ? null : crash.id
                        setExpandedCrash(next)
                        if (next) void loadHexDump(crash.id)
                      }}
                      className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1 text-left text-xs cursor-pointer"
                    >
                      <span className="truncate font-mono font-medium text-foreground">
                        {crash.crash_filename}
                      </span>
                      {crash.signal && (
                        <span className="font-mono text-muted-foreground">{crash.signal}</span>
                      )}
                      {exploitMeta && (
                        <span className={`inline-flex items-center gap-1.5 font-medium ${exploitMeta.text}`}>
                          <span className={`h-1.5 w-1.5 rounded-full ${exploitMeta.dot}`} />
                          {exploitMeta.label}
                        </span>
                      )}
                      {crash.crash_size != null && (
                        <span className="text-[var(--cui-text-tertiary)] tabular-nums">
                          {crash.crash_size} bytes
                        </span>
                      )}
                    </button>

                    <div className="flex items-center gap-2 shrink-0">
                      {!crash.triage_output && (
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          disabled={triagingId === crash.id}
                          onClick={() => onTriage(crash.id)}
                        >
                          {triagingId === crash.id ? 'Triaging...' : 'Triage'}
                        </Button>
                      )}
                      <button
                        type="button"
                        aria-label={isExpanded ? 'Collapse crash details' : 'Expand crash details'}
                        aria-expanded={isExpanded}
                        onClick={() => {
                          const next = isExpanded ? null : crash.id
                          setExpandedCrash(next)
                          if (next) void loadHexDump(crash.id)
                        }}
                        className="rounded p-1 text-muted-foreground hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                      >
                        {isExpanded ? (
                          <ChevronUp className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="space-y-4 border-t border-border/60 bg-[var(--cui-base-0)]/70 px-5 py-4">
                      {crash.stack_trace && (
                        <div className="space-y-1.5">
                          <p className="text-xs font-medium text-[var(--cui-text-tertiary)]">
                            Stack trace
                          </p>
                          <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border bg-[var(--cui-canvas)] p-3 font-mono text-xs text-foreground/90">
                            {crash.stack_trace}
                          </pre>
                        </div>
                      )}

                      {crash.triage_output && !crash.stack_trace && (
                        <div className="space-y-1.5">
                          <p className="text-xs font-medium text-[var(--cui-text-tertiary)]">
                            Triage output
                          </p>
                          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border bg-[var(--cui-canvas)] p-3 font-mono text-xs text-foreground/90">
                            {crash.triage_output}
                          </pre>
                        </div>
                      )}

                      <div className="space-y-1.5">
                        <p className="text-xs font-medium text-[var(--cui-text-tertiary)]">
                          Crash input
                        </p>
                        {hexLoading[crash.id] ? (
                          <PixelLoader
                            size="xs"
                            label="Loading crash input."
                            className="text-xs text-muted-foreground"
                          />
                        ) : hexDumps[crash.id] ? (
                          <pre className="max-h-48 overflow-auto rounded-lg border border-border bg-[var(--cui-canvas)] p-3 font-mono text-xs text-foreground/90">
                            {formatHexDump(hexDumps[crash.id]!)}
                          </pre>
                        ) : hexDumps[crash.id] === null ? (
                          <p className="text-xs text-[var(--cui-text-tertiary)]">
                            Crash input not available.
                          </p>
                        ) : null}
                      </div>

                      {crash.triage_output && !crash.finding_id && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={findingCreating[crash.id]}
                          onClick={() => void handleCreateFinding(crash)}
                        >
                          <ShieldAlert className="h-3.5 w-3.5" />
                          {findingCreating[crash.id] ? 'Creating finding...' : 'Create finding'}
                        </Button>
                      )}

                      {crash.finding_id && (
                        <div className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Recorded in Findings
                        </div>
                      )}

                      {!crash.triage_output && !crash.finding_id && (
                        <p className="text-xs text-muted-foreground">
                          Run Triage to reproduce this crash and assess exploitability.
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </section>
    </div>
  )
}

function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  return `${h}h ${m}m`
}

function formatHexDump(hex: string): string {
  const bytes: number[] = []
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.slice(i, i + 2), 16))
  }
  const lines: string[] = []
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const chunk = bytes.slice(offset, offset + 16)
    const addr = offset.toString(16).padStart(8, '0')
    const hexPart = chunk.map((b) => b.toString(16).padStart(2, '0')).join(' ')
    const ascii = chunk
      .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
      .join('')
    lines.push(`${addr}  ${hexPart.padEnd(48)}  |${ascii}|`)
  }
  return lines.join('\n')
}

function exploitabilityToSeverity(e: CrashExploitability | null): Severity {
  switch (e) {
    case 'exploitable':
      return 'critical'
    case 'probably_exploitable':
      return 'high'
    case 'probably_not':
      return 'medium'
    default:
      return 'medium'
  }
}
