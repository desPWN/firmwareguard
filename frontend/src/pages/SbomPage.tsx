import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useParams } from 'react-router-dom'
import {
  Package,
  ShieldAlert,
  RefreshCw,
  Download,
  Search,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  Bot,
  MoreHorizontal,
  X,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
} from 'lucide-react'
import {
  DotMatrixEmpty,
  PageLoadingSkeleton,
  PixelLoader,
  TabPanelTransition,
} from '@/components/ui/coderabbit-loader'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { formatDate } from '@/utils/format'
import {
  generateSbom,
  getSbomComponents,
  exportSbom,
  runVulnerabilityScan,
  getVulnerabilities,
  getVulnerabilitySummary,
  updateVulnerability,
} from '@/api/sbom'
import type {
  SbomComponent,
  SbomVulnerability,
  SbomSummary,
  Severity,
  VulnerabilityResolutionStatus,
  VulnerabilityScanResult,
} from '@/types'

// ── Quiet severity & confidence display config ──

const SEVERITY_META: Record<Severity, { dot: string; text: string; label: string }> = {
  critical: { dot: 'bg-rose-400/90', text: 'text-rose-300/95', label: 'Critical' },
  high: { dot: 'bg-[var(--cui-accent)]', text: 'text-orange-300/90', label: 'High' },
  medium: { dot: 'bg-amber-400/85', text: 'text-amber-200/90', label: 'Medium' },
  low: { dot: 'bg-sky-400/80', text: 'text-sky-300/85', label: 'Low' },
  info: { dot: 'bg-[#52565e]', text: 'text-muted-foreground', label: 'Info' },
}

const CONFIDENCE_DOT: Record<string, string> = {
  high: 'bg-emerald-400/80',
  medium: 'bg-amber-400/80',
  low: 'bg-rose-400/80',
}

const CONFIDENCE_DESCRIPTION: Record<string, string> = {
  high: 'High confidence — identified from package manager database, ELF SONAME, or kernel module directory',
  medium: 'Medium confidence — identified from version strings found in the binary',
  low: 'Low confidence — identified from config files or heuristic matching',
}

const RESOLUTION_META: Record<VulnerabilityResolutionStatus, { label: string; tone: string }> = {
  open: { label: 'Open', tone: 'text-foreground/90' },
  resolved: { label: 'Resolved', tone: 'text-emerald-400/90' },
  ignored: { label: 'Ignored', tone: 'text-muted-foreground' },
  false_positive: { label: 'False positive', tone: 'text-muted-foreground' },
}

type ResolutionFilter = VulnerabilityResolutionStatus | 'all'
type Tab = 'components' | 'vulnerabilities'

function SeverityLabel({ severity }: { severity: Severity }) {
  const meta = SEVERITY_META[severity] ?? SEVERITY_META.medium
  return (
    <span className={`inline-flex items-center gap-2 text-xs font-medium ${meta.text}`}>
      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${meta.dot}`} />
      {meta.label}
    </span>
  )
}

function extractSbomError(err: unknown, fallback: string): string {
  if (err && typeof err === 'object' && 'response' in err) {
    const detail = (err as { response?: { data?: { detail?: string } } }).response?.data?.detail
    if (detail) return detail
  }
  return err instanceof Error && err.message ? err.message : fallback
}

export default function SbomPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <SbomPageContent key={projectId} projectId={projectId} />
}

function SbomPageContent({ projectId }: { projectId: string | undefined }) {
  const [tab, setTab] = useState<Tab>('components')
  const [components, setComponents] = useState<SbomComponent[]>([])
  const [vulnerabilities, setVulnerabilities] = useState<SbomVulnerability[]>([])
  const [summary, setSummary] = useState<SbomSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [vulnsLoading, setVulnsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const loadedProjectRef = useRef<string | null>(null)
  const loadSeqRef = useRef(0)
  const [generating, setGenerating] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [scanResult, setScanResult] = useState<VulnerabilityScanResult | null>(null)
  const [typeFilter, setTypeFilter] = useState<string | null>(null)
  const [nameSearch, setNameSearch] = useState('')
  const [sevFilter, setSevFilter] = useState<string | null>(null)
  const [resolutionFilter, setResolutionFilter] = useState<ResolutionFilter>('open')
  const [expandedComp, setExpandedComp] = useState<string | null>(null)
  const [justificationDialog, setJustificationDialog] = useState<{
    vulnId: string
    status: VulnerabilityResolutionStatus
  } | null>(null)
  const [justificationText, setJustificationText] = useState('')

  const loadData = useCallback(async () => {
    if (!projectId) return
    const seq = ++loadSeqRef.current
    const isInitial = loadedProjectRef.current !== projectId
    if (isInitial) setLoading(true)
    else setVulnsLoading(true)
    setError(null)
    try {
      if (isInitial) {
        const [comps, sbomSummary] = await Promise.all([
          getSbomComponents(projectId),
          getVulnerabilitySummary(projectId).catch(() => null),
        ])
        if (seq !== loadSeqRef.current) return
        setComponents(comps)
        setSummary(sbomSummary)

        if (sbomSummary && sbomSummary.total_vulnerabilities > 0) {
          const filters: { resolution_status?: string } = {}
          if (resolutionFilter !== 'all') {
            filters.resolution_status = resolutionFilter
          }
          const vulns = await getVulnerabilities(projectId, filters)
          if (seq !== loadSeqRef.current) return
          setVulnerabilities(vulns)
        } else {
          setVulnerabilities([])
        }
        loadedProjectRef.current = projectId
      } else {
        const filters: { resolution_status?: string } = {}
        if (resolutionFilter !== 'all') {
          filters.resolution_status = resolutionFilter
        }
        const vulns = await getVulnerabilities(projectId, filters)
        if (seq !== loadSeqRef.current) return
        setVulnerabilities(vulns)
      }
    } catch (err) {
      if (seq !== loadSeqRef.current) return
      setError(extractSbomError(err, 'Failed to load SBOM data'))
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false)
        setVulnsLoading(false)
      }
    }
  }, [projectId, resolutionFilter])

  useEffect(() => {
    void loadData()
  }, [loadData])

  const reloadVulns = useCallback(async () => {
    if (!projectId) return
    const filters: { resolution_status?: string } = {}
    if (resolutionFilter !== 'all') {
      filters.resolution_status = resolutionFilter
    }
    const [vulns, s] = await Promise.all([
      getVulnerabilities(projectId, filters),
      getVulnerabilitySummary(projectId).catch(() => null),
    ])
    setVulnerabilities(vulns)
    setSummary(s)
  }, [projectId, resolutionFilter])

  const handleResolve = useCallback(
    async (vulnId: string, status: VulnerabilityResolutionStatus, justification?: string) => {
      if (!projectId) return
      setError(null)
      try {
        await updateVulnerability(projectId, vulnId, {
          resolution_status: status,
          resolution_justification: justification,
        })
        await reloadVulns()
      } catch (err) {
        setError(extractSbomError(err, 'Failed to update vulnerability status'))
      }
      setJustificationDialog(null)
      setJustificationText('')
    },
    [projectId, reloadVulns],
  )

  const handleGenerate = useCallback(
    async (force = false) => {
      if (!projectId) return
      setGenerating(true)
      setError(null)
      try {
        const result = await generateSbom(projectId, force)
        setComponents(result.components)
        loadedProjectRef.current = projectId
        const s = await getVulnerabilitySummary(projectId).catch(() => null)
        setSummary(s)
      } catch (err) {
        setError(extractSbomError(err, 'SBOM generation failed'))
      } finally {
        setGenerating(false)
      }
    },
    [projectId],
  )

  const handleScan = useCallback(
    async (force = false) => {
      if (!projectId) return
      setScanning(true)
      setScanResult(null)
      setError(null)
      try {
        const result = await runVulnerabilityScan(projectId, force)
        setScanResult(result)
        const filters = resolutionFilter !== 'all' ? { resolution_status: resolutionFilter } : undefined
        const [vulns, comps, s] = await Promise.all([
          getVulnerabilities(projectId, filters),
          getSbomComponents(projectId),
          getVulnerabilitySummary(projectId),
        ])
        setVulnerabilities(vulns)
        setComponents(comps)
        setSummary(s)
      } catch (err) {
        setError(extractSbomError(err, 'Vulnerability scan failed'))
      } finally {
        setScanning(false)
      }
    },
    [projectId, resolutionFilter],
  )

  const handleExport = useCallback(async () => {
    if (!projectId) return
    setError(null)
    try {
      const blob = await exportSbom(projectId)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `sbom-${projectId}.cdx.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(extractSbomError(err, 'SBOM export failed'))
    }
  }, [projectId])

  const filteredComponents = components.filter((c) => {
    if (typeFilter && c.type !== typeFilter) return false
    if (nameSearch && !c.name.toLowerCase().includes(nameSearch.toLowerCase())) return false
    return true
  })

  const filteredVulns = vulnerabilities.filter((v) => {
    const effectiveSev = v.effective_severity ?? v.severity
    if (sevFilter && effectiveSev !== sevFilter) return false
    return true
  })

  if (loading) {
    return <PageLoadingSkeleton label="Loading SBOM data." />
  }

  const hasComponents = components.length > 0
  const hasVulns = vulnerabilities.length > 0
  const critCount = summary?.vulns_by_severity['critical'] ?? 0
  const highCount = summary?.vulns_by_severity['high'] ?? 0

  const summaryCells =
    summary && summary.total_components > 0
      ? [
          {
            label: 'Components',
            value: String(summary.total_components),
            meta:
              Object.entries(summary.components_by_type)
                .map(([k, v]) => {
                  const shortType =
                    k === 'application'
                      ? 'app'
                      : k === 'library'
                        ? 'lib'
                        : k === 'operating-system'
                          ? 'OS'
                          : k
                  return `${v} ${shortType}`
                })
                .join(' · ') || 'No breakdown',
            dot: 'bg-[#52565e]',
            active: tab === 'components',
            onClick: () => setTab('components'),
          },
          {
            label: 'Vulnerabilities',
            value: String(summary.total_vulnerabilities),
            meta:
              summary.total_vulnerabilities > 0
                ? `${summary.components_with_vulns} affected components`
                : 'No CVEs matched',
            dot: summary.total_vulnerabilities > 0 ? 'bg-[var(--cui-accent)]' : 'bg-emerald-400/80',
            active: tab === 'vulnerabilities',
            onClick: () => setTab('vulnerabilities'),
          },
          {
            label: 'Critical / High',
            value: String(critCount + highCount),
            meta: `${critCount} critical · ${highCount} high`,
            dot:
              critCount > 0
                ? 'bg-rose-400/80'
                : highCount > 0
                  ? 'bg-[var(--cui-accent)]'
                  : 'bg-[#52565e]',
            active: false,
            onClick: () => setTab('vulnerabilities'),
          },
          {
            label: 'Open triage',
            value: String(summary.open_count),
            meta: `${summary.open_count} open · ${summary.resolved_count} resolved`,
            dot: summary.open_count > 0 ? 'bg-[var(--cui-accent)]' : 'bg-emerald-400/80',
            active: false,
            onClick: () => setTab('vulnerabilities'),
          },
        ]
      : []

  return (
    <TooltipProvider delayDuration={200}>
    <div className="w-full space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Software Bill of Materials
          </h1>
          <p className="text-xs text-muted-foreground">
            {hasComponents
              ? `${components.length} components identified`
              : 'Generate an SBOM to identify firmware components'}
            {summary?.scan_date && ` · Last scanned ${formatDate(summary.scan_date)}`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {hasComponents ? (
            <>
              <Button
                type="button"
                variant={hasVulns ? 'outline' : 'default'}
                size="sm"
                onClick={() => handleScan(hasVulns)}
                disabled={scanning}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                {scanning ? 'Scanning NVD...' : hasVulns ? 'Rescan CVEs' : 'Scan for CVEs'}
              </Button>
              <Button type="button" variant="outline" size="sm" onClick={handleExport}>
                <Download className="h-3.5 w-3.5" />
                Export CycloneDX
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => handleGenerate(true)}
                disabled={generating}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${generating ? 'animate-spin' : ''}`} />
                Regenerate
              </Button>
            </>
          ) : (
            <Button type="button" size="sm" onClick={() => handleGenerate(false)} disabled={generating}>
              <Package className="h-3.5 w-3.5" />
              {generating ? 'Generating...' : 'Generate SBOM'}
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 rounded-xl border border-destructive/35 bg-destructive/10 px-4 py-2.5 text-xs text-rose-300"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-rose-300/80 hover:text-rose-200 cursor-pointer"
            aria-label="Dismiss error"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Live Scan Status (only visible while scanning or right after scan completes) */}
      {scanning && (
        <div className="flex items-center gap-3 rounded-xl border border-border bg-card px-4 py-3 text-xs text-muted-foreground">
          <PixelLoader
            size="xs"
            label="Querying NVD for each component — this may take 30–60 seconds."
          />
        </div>
      )}

      {scanResult && !scanning && (
        <div
          role="status"
          className="flex items-center justify-between gap-2 rounded-xl border border-border bg-card px-4 py-2.5 text-xs text-muted-foreground"
        >
          <span>
            Found <span className="font-mono text-foreground">{scanResult.total_vulnerabilities_found}</span>{' '}
            CVEs across <span className="font-mono text-foreground">{scanResult.total_components_scanned}</span>{' '}
            components
            {scanResult.findings_created > 0 && ` · ${scanResult.findings_created} findings created`}
          </span>
          <button
            type="button"
            onClick={() => setScanResult(null)}
            className="text-muted-foreground hover:text-foreground cursor-pointer"
            aria-label="Dismiss scan summary"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Empty state when no SBOM generated yet */}
      {!hasComponents && (
        <div className="rounded-xl border border-border bg-card py-14">
          <DotMatrixEmpty
            title="No SBOM generated yet"
            description="Scan the unpacked firmware filesystem to inventory packages, libraries, and kernel components."
            action={
              <Button type="button" size="sm" onClick={() => handleGenerate(false)} disabled={generating}>
                <Package className="h-3.5 w-3.5" />
                {generating ? 'Generating...' : 'Generate SBOM'}
              </Button>
            }
          />
        </div>
      )}

      {/* Unified Calm Summary Strip */}
      {summaryCells.length > 0 && (
        <div className="overflow-hidden rounded-xl border border-border bg-border">
          <div className="grid grid-cols-2 gap-px lg:grid-cols-4">
            {summaryCells.map((cell) => (
              <button
                key={cell.label}
                type="button"
                onClick={cell.onClick}
                className={`flex flex-col justify-between gap-2 px-5 py-4 text-left transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer ${
                  cell.active ? 'bg-[var(--cui-tint)]' : 'bg-card hover:bg-[var(--cui-tint)]/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-medium text-muted-foreground">
                    {cell.label}
                  </span>
                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${cell.dot}`} />
                </div>
                <div className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                  {cell.value}
                </div>
                <div className="truncate text-xs text-[var(--cui-text-tertiary)]">{cell.meta}</div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* CodeRabbit Orange Underline Tabs */}
      {hasComponents && (
        <>
          <div role="tablist" aria-label="SBOM views" className="flex items-center gap-6 border-b border-border">
            <TabButton
              active={tab === 'components'}
              onClick={() => setTab('components')}
              label="Components"
              count={components.length}
            />
            <TabButton
              active={tab === 'vulnerabilities'}
              onClick={() => setTab('vulnerabilities')}
              label="Vulnerabilities"
              count={vulnerabilities.length}
            />
          </div>

          <TabPanelTransition
            activeKey={tab}
            variant={tab === 'components' ? 'list' : 'table'}
            loading={tab === 'vulnerabilities' && vulnsLoading}
          >
            {(visibleTab) => (
              <>
                {visibleTab === 'components' && (
                  <ComponentsTab
                    components={filteredComponents}
                    typeFilter={typeFilter}
                    nameSearch={nameSearch}
                    onTypeFilter={setTypeFilter}
                    onNameSearch={setNameSearch}
                    expandedComp={expandedComp}
                    onToggleExpand={(id) => setExpandedComp((prev) => (prev === id ? null : id))}
                    allTypes={[...new Set(components.map((c) => c.type))]}
                  />
                )}

                {visibleTab === 'vulnerabilities' && (
                  <VulnerabilitiesTab
                    vulnerabilities={filteredVulns}
                    sevFilter={sevFilter}
                    onSevFilter={setSevFilter}
                    resolutionFilter={resolutionFilter}
                    onResolutionFilter={setResolutionFilter}
                    onResolve={handleResolve}
                    justificationDialog={justificationDialog}
                    onJustificationDialog={setJustificationDialog}
                    justificationText={justificationText}
                    onJustificationText={setJustificationText}
                  />
                )}
              </>
            )}
          </TabPanelTransition>
        </>
      )}
    </div>
    </TooltipProvider>
  )
}

// ── Sub-components ──

function TabButton({
  active,
  onClick,
  label,
  count,
}: {
  active: boolean
  onClick: () => void
  label: string
  count: number
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={`-mb-px inline-flex items-center gap-2 border-b-2 pb-2.5 pt-1 text-[13px] font-medium transition-colors cursor-pointer focus-visible:outline-none ${
        active
          ? 'border-[var(--cui-accent)] text-foreground'
          : 'border-transparent text-muted-foreground hover:text-foreground'
      }`}
    >
      <span>{label}</span>
      <span className="rounded-md bg-[var(--cui-tint)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
        {count}
      </span>
    </button>
  )
}

// ── Components Tab ──

function ComponentsTab({
  components,
  typeFilter,
  nameSearch,
  onTypeFilter,
  onNameSearch,
  expandedComp,
  onToggleExpand,
  allTypes,
}: {
  components: SbomComponent[]
  typeFilter: string | null
  nameSearch: string
  onTypeFilter: (t: string | null) => void
  onNameSearch: (s: string) => void
  expandedComp: string | null
  onToggleExpand: (id: string) => void
  allTypes: string[]
}) {
  const sortedTypes = useMemo(() => [...allTypes].sort(), [allTypes])

  return (
    <div className="space-y-4">
      {/* Calm Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="text"
            placeholder="Search components..."
            value={nameSearch}
            onChange={(e) => onNameSearch(e.target.value)}
            className="h-8 w-56 bg-card pl-8 pr-7 text-xs"
          />
          {nameSearch && (
            <button
              type="button"
              aria-label="Clear search"
              onClick={() => onNameSearch('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="inline-flex rounded-lg border border-border bg-card p-0.5">
          <button
            type="button"
            onClick={() => onTypeFilter(null)}
            className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
              typeFilter === null
                ? 'bg-[var(--cui-tint)] text-foreground'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            All
          </button>
          {sortedTypes.map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => onTypeFilter(typeFilter === t ? null : t)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                typeFilter === t
                  ? 'bg-[var(--cui-tint)] text-foreground'
                  : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              {t}
            </button>
          ))}
        </div>

        <span className="ml-auto text-xs text-muted-foreground tabular-nums">
          {components.length} {components.length === 1 ? 'component' : 'components'}
        </span>
      </div>

      {/* Unified Component List Card */}
      {components.length === 0 ? (
        <div className="rounded-xl border border-border bg-card py-10">
          <DotMatrixEmpty
            title="No matching components"
            description="Adjust your search query or component type filter."
          />
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-border bg-card divide-y divide-border/70">
          {components.map((comp) => {
            const isExpanded = expandedComp === comp.id
            const confidence = comp.detection_confidence ?? 'low'
            const confDot = CONFIDENCE_DOT[confidence] ?? 'bg-[#52565e]'
            return (
              <div key={comp.id}>
                <button
                  type="button"
                  onClick={() => onToggleExpand(comp.id)}
                  className="flex w-full items-center justify-between gap-4 px-5 py-3.5 text-left transition-colors duration-100 hover:bg-[var(--cui-tint)]/55 cursor-pointer"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    {isExpanded ? (
                      <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--cui-text-tertiary)]" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className="text-[13px] font-medium text-foreground">{comp.name}</span>
                        {comp.version && (
                          <span className="font-mono text-xs text-muted-foreground tabular-nums">
                            {comp.version}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 truncate text-xs text-[var(--cui-text-tertiary)]">
                        {comp.type} · detected via {comp.detection_source.replace(/_/g, ' ')}
                        {comp.cpe && ' · CPE'}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-5">
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <span
                          onClick={(e) => e.stopPropagation()}
                          className="hidden sm:inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-help"
                        >
                          <span className={`h-1.5 w-1.5 rounded-full ${confDot}`} />
                          {comp.detection_confidence ?? 'unknown'}
                        </span>
                      </TooltipTrigger>
                      <TooltipContent side="top" className="max-w-64 text-xs">
                        {CONFIDENCE_DESCRIPTION[confidence] ??
                          'Detection confidence level'}
                      </TooltipContent>
                    </Tooltip>

                    <span
                      className={`min-w-[72px] text-right font-mono text-xs tabular-nums ${
                        comp.vulnerability_count > 0
                          ? 'font-medium text-rose-300/95'
                          : 'text-[var(--cui-text-tertiary)]'
                      }`}
                    >
                      {comp.vulnerability_count > 0
                        ? `${comp.vulnerability_count} CVE${comp.vulnerability_count !== 1 ? 's' : ''}`
                        : '0 CVEs'}
                    </span>
                  </div>
                </button>

                {isExpanded && (
                  <div className="space-y-2 border-t border-border/60 bg-[var(--cui-base-0)]/65 px-11 py-3.5 text-xs">
                    {comp.cpe && (
                      <div className="flex flex-wrap gap-2">
                        <span className="w-16 shrink-0 text-[var(--cui-text-tertiary)]">CPE</span>
                        <span className="font-mono text-foreground/90 break-all">{comp.cpe}</span>
                      </div>
                    )}
                    {comp.purl && (
                      <div className="flex flex-wrap gap-2">
                        <span className="w-16 shrink-0 text-[var(--cui-text-tertiary)]">PURL</span>
                        <span className="font-mono text-foreground/90 break-all">{comp.purl}</span>
                      </div>
                    )}
                    {comp.supplier && (
                      <div className="flex flex-wrap gap-2">
                        <span className="w-16 shrink-0 text-[var(--cui-text-tertiary)]">Supplier</span>
                        <span className="text-foreground/90">{comp.supplier}</span>
                      </div>
                    )}
                    {comp.file_paths && comp.file_paths.length > 0 && (
                      <div className="flex flex-wrap gap-2">
                        <span className="w-16 shrink-0 text-[var(--cui-text-tertiary)]">Files</span>
                        <span className="font-mono text-muted-foreground break-all">
                          {comp.file_paths.join(', ')}
                        </span>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ── Sorting helpers ──

type SortColumn = 'cve' | 'component' | 'cvss' | 'severity'
type SortDirection = 'asc' | 'desc'

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

function parseCveId(cveId: string): [number, number] {
  const m = cveId.match(/CVE-(\d{4})-(\d+)/)
  return m ? [parseInt(m[1]), parseInt(m[2])] : [9999, 9999]
}

function SortIcon({
  column,
  sortColumn,
  sortDirection,
}: {
  column: SortColumn
  sortColumn: SortColumn
  sortDirection: SortDirection
}) {
  if (sortColumn !== column) return <ArrowUpDown className="h-3 w-3 opacity-35" />
  return sortDirection === 'asc' ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />
}

// ── Vulnerabilities Tab ──

function VulnerabilitiesTab({
  vulnerabilities,
  sevFilter,
  onSevFilter,
  resolutionFilter,
  onResolutionFilter,
  onResolve,
  justificationDialog,
  onJustificationDialog,
  justificationText,
  onJustificationText,
}: {
  vulnerabilities: SbomVulnerability[]
  sevFilter: string | null
  onSevFilter: (s: string | null) => void
  resolutionFilter: ResolutionFilter
  onResolutionFilter: (f: ResolutionFilter) => void
  onResolve: (vulnId: string, status: VulnerabilityResolutionStatus, justification?: string) => void
  justificationDialog: { vulnId: string; status: VulnerabilityResolutionStatus } | null
  onJustificationDialog: (d: { vulnId: string; status: VulnerabilityResolutionStatus } | null) => void
  justificationText: string
  onJustificationText: (t: string) => void
}) {
  const [selectedVuln, setSelectedVuln] = useState<string | null>(null)
  const [sortColumn, setSortColumn] = useState<SortColumn>('severity')
  const [sortDirection, setSortDirection] = useState<SortDirection>('asc')

  const handleSort = (col: SortColumn) => {
    if (sortColumn === col) {
      setSortDirection((d) => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortColumn(col)
      setSortDirection('asc')
    }
  }

  const componentCveCounts = useMemo(() => {
    const counts: Record<string, number> = {}
    for (const v of vulnerabilities) {
      const key = v.component_name ?? ''
      counts[key] = (counts[key] ?? 0) + 1
    }
    return counts
  }, [vulnerabilities])

  const sortedVulns = useMemo(() => {
    const arr = [...vulnerabilities]
    const dir = sortDirection === 'asc' ? 1 : -1

    arr.sort((a, b) => {
      switch (sortColumn) {
        case 'severity': {
          const sevA = SEVERITY_ORDER[a.effective_severity ?? a.severity] ?? 3
          const sevB = SEVERITY_ORDER[b.effective_severity ?? b.severity] ?? 3
          if (sevA !== sevB) return (sevA - sevB) * dir
          const cvssA = a.effective_cvss_score ?? a.cvss_score ?? 0
          const cvssB = b.effective_cvss_score ?? b.cvss_score ?? 0
          return (cvssB - cvssA) * dir
        }
        case 'cvss': {
          const cvssA = a.effective_cvss_score ?? a.cvss_score ?? 0
          const cvssB = b.effective_cvss_score ?? b.cvss_score ?? 0
          return (cvssB - cvssA) * dir
        }
        case 'component': {
          const countA = componentCveCounts[a.component_name ?? ''] ?? 0
          const countB = componentCveCounts[b.component_name ?? ''] ?? 0
          if (countA !== countB) return (countB - countA) * dir
          const nameCompare = (a.component_name ?? '').localeCompare(b.component_name ?? '')
          if (nameCompare !== 0) return nameCompare
          const cvssA = a.effective_cvss_score ?? a.cvss_score ?? 0
          const cvssB = b.effective_cvss_score ?? b.cvss_score ?? 0
          return cvssB - cvssA
        }
        case 'cve': {
          const [yearA, seqA] = parseCveId(a.cve_id)
          const [yearB, seqB] = parseCveId(b.cve_id)
          if (yearA !== yearB) return (yearA - yearB) * dir
          return (seqA - seqB) * dir
        }
        default:
          return 0
      }
    })

    return arr
  }, [vulnerabilities, sortColumn, sortDirection, componentCveCounts])

  return (
    <div className="space-y-4">
      {/* Unified Filter Row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-lg border border-border bg-card p-0.5">
            {(['open', 'resolved', 'ignored', 'false_positive', 'all'] as ResolutionFilter[]).map((f) => {
              const active = resolutionFilter === f
              const label =
                f === 'all'
                  ? 'All'
                  : f === 'false_positive'
                    ? 'False positive'
                    : f.charAt(0).toUpperCase() + f.slice(1)
              return (
                <button
                  key={f}
                  type="button"
                  onClick={() => onResolutionFilter(f)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--cui-tint)] text-foreground'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {label}
                </button>
              )
            })}
          </div>

          <div className="inline-flex rounded-lg border border-border bg-card p-0.5">
            {(['critical', 'high', 'medium', 'low'] as Severity[]).map((sev) => {
              const meta = SEVERITY_META[sev]
              const active = sevFilter === sev
              return (
                <button
                  key={sev}
                  type="button"
                  onClick={() => onSevFilter(active ? null : sev)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--cui-tint)] text-foreground'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
                  {meta.label}
                </button>
              )
            })}
          </div>
        </div>

        <span className="text-xs text-muted-foreground tabular-nums">
          {vulnerabilities.length} {vulnerabilities.length === 1 ? 'vulnerability' : 'vulnerabilities'}
        </span>
      </div>

      {/* Justification dialog (Radix Dialog for Escape, focus trap & ARIA) */}
      <Dialog
        open={Boolean(justificationDialog)}
        onOpenChange={(open) => {
          if (!open) {
            onJustificationDialog(null)
            onJustificationText('')
          }
        }}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="text-sm">
              {justificationDialog?.status === 'resolved'
                ? 'Resolve vulnerability'
                : justificationDialog?.status === 'ignored'
                  ? 'Ignore vulnerability'
                  : 'Mark as false positive'}
            </DialogTitle>
          </DialogHeader>
          <textarea
            value={justificationText}
            onChange={(e) => onJustificationText(e.target.value)}
            placeholder="Justification (optional)..."
            aria-label="Resolution justification"
            className="w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            rows={3}
          />
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                onJustificationDialog(null)
                onJustificationText('')
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={() => {
                if (!justificationDialog) return
                onResolve(
                  justificationDialog.vulnId,
                  justificationDialog.status,
                  justificationText || undefined,
                )
              }}
            >
              Confirm
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Calm Vulnerability Table */}
      {vulnerabilities.length === 0 ? (
        <div className="rounded-xl border border-border bg-card py-10">
          <DotMatrixEmpty
            title="No vulnerabilities found"
            description={
              sevFilter || resolutionFilter !== 'open'
                ? 'Try clearing the status or severity filters.'
                : 'Run a CVE scan to match identified components against NVD.'
            }
          />
        </div>
      ) : (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-border bg-[var(--cui-base-0)]/55 text-xs font-medium text-muted-foreground">
                  <th
                    className="py-2.5 pl-5 pr-4 font-medium cursor-pointer select-none hover:text-foreground"
                    onClick={() => handleSort('cve')}
                  >
                    <span className="inline-flex items-center gap-1">
                      CVE <SortIcon column="cve" sortColumn={sortColumn} sortDirection={sortDirection} />
                    </span>
                  </th>
                  <th
                    className="py-2.5 px-4 font-medium cursor-pointer select-none hover:text-foreground"
                    onClick={() => handleSort('component')}
                  >
                    <span className="inline-flex items-center gap-1">
                      Component <SortIcon column="component" sortColumn={sortColumn} sortDirection={sortDirection} />
                    </span>
                  </th>
                  <th
                    className="py-2.5 px-4 font-medium cursor-pointer select-none hover:text-foreground"
                    onClick={() => handleSort('cvss')}
                  >
                    <span className="inline-flex items-center gap-1">
                      CVSS <SortIcon column="cvss" sortColumn={sortColumn} sortDirection={sortDirection} />
                    </span>
                  </th>
                  <th
                    className="py-2.5 px-4 font-medium cursor-pointer select-none hover:text-foreground"
                    onClick={() => handleSort('severity')}
                  >
                    <span className="inline-flex items-center gap-1">
                      Severity <SortIcon column="severity" sortColumn={sortColumn} sortDirection={sortDirection} />
                    </span>
                  </th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Description</th>
                  <th className="py-2.5 pl-2 pr-5 w-10" />
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {sortedVulns.map((v) => {
                  const effectiveSev = v.effective_severity ?? v.severity
                  const hasAdjustment = v.adjusted_severity && v.adjusted_severity !== v.severity
                  const hasScoreAdjustment =
                    v.adjusted_cvss_score != null && v.adjusted_cvss_score !== v.cvss_score
                  const resMeta = RESOLUTION_META[v.resolution_status] ?? RESOLUTION_META.open
                  return (
                    <tr
                      key={v.id}
                      className="cursor-pointer transition-colors duration-100 hover:bg-[var(--cui-tint)]/55"
                      onClick={() => setSelectedVuln(v.id)}
                    >
                      <td className="py-2.5 pl-5 pr-4 whitespace-nowrap">
                        <a
                          href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-mono text-xs font-medium text-foreground hover:text-[var(--cui-accent)] hover:underline"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {v.cve_id}
                          <ExternalLink className="h-2.5 w-2.5 text-muted-foreground" />
                        </a>
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span className="font-medium text-foreground">{v.component_name}</span>
                        {v.component_version && (
                          <span className="ml-1.5 font-mono text-muted-foreground">
                            {v.component_version}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-foreground whitespace-nowrap">
                        {hasScoreAdjustment ? (
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <span>
                                {v.effective_cvss_score != null
                                  ? v.effective_cvss_score.toFixed(1)
                                  : '—'}
                                <span className="ml-1 text-[10px] text-muted-foreground/60 line-through">
                                  {v.cvss_score != null ? v.cvss_score.toFixed(1) : ''}
                                </span>
                              </span>
                            </TooltipTrigger>
                            <TooltipContent side="top" className="max-w-72 text-xs">
                              {v.adjustment_rationale ?? 'AI-adjusted score'}
                            </TooltipContent>
                          </Tooltip>
                        ) : v.cvss_score != null ? (
                          v.cvss_score.toFixed(1)
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        {hasAdjustment ? (
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <span className="inline-flex items-center gap-1.5">
                                <SeverityLabel severity={effectiveSev} />
                                <span className="text-[10px] text-muted-foreground/60 line-through">
                                  {v.severity}
                                </span>
                              </span>
                            </TooltipTrigger>
                            <TooltipContent side="top" className="max-w-72 text-xs">
                              {v.adjustment_rationale ?? 'AI-adjusted severity'}
                            </TooltipContent>
                          </Tooltip>
                        ) : (
                          <SeverityLabel severity={effectiveSev} />
                        )}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1 text-xs ${resMeta.tone}`}>
                          {v.resolved_by === 'ai' && <Bot className="h-3 w-3 text-muted-foreground" />}
                          {resMeta.label}
                        </span>
                      </td>
                      <td className="max-w-sm xl:max-w-lg 2xl:max-w-2xl truncate py-2.5 px-4 text-xs text-muted-foreground">
                        {v.description ?? '—'}
                      </td>
                      <td
                        className="py-2.5 pl-2 pr-5 text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <button
                              type="button"
                              className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                              aria-label="Vulnerability actions"
                            >
                              <MoreHorizontal className="h-3.5 w-3.5" />
                            </button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end" className="w-44">
                            {v.resolution_status === 'open' ? (
                              <>
                                <DropdownMenuItem
                                  onClick={() =>
                                    onJustificationDialog({ vulnId: v.id, status: 'resolved' })
                                  }
                                >
                                  Mark as resolved
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() =>
                                    onJustificationDialog({ vulnId: v.id, status: 'ignored' })
                                  }
                                >
                                  Mark as ignored
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() =>
                                    onJustificationDialog({ vulnId: v.id, status: 'false_positive' })
                                  }
                                >
                                  Mark as false positive
                                </DropdownMenuItem>
                              </>
                            ) : (
                              <DropdownMenuItem onClick={() => onResolve(v.id, 'open')}>
                                Reopen
                              </DropdownMenuItem>
                            )}
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Detail modal */}
      {selectedVuln &&
        (() => {
          const v = sortedVulns.find((x) => x.id === selectedVuln)
          if (!v) return null
          return (
            <VulnerabilityDetailModal
              vuln={v}
              onClose={() => setSelectedVuln(null)}
              onResolve={onResolve}
            />
          )
        })()}
    </div>
  )
}

// ── Vulnerability Detail Modal ──

function VulnerabilityDetailModal({
  vuln: v,
  onClose,
  onResolve,
}: {
  vuln: SbomVulnerability
  onClose: () => void
  onResolve: (vulnId: string, status: VulnerabilityResolutionStatus, justification?: string) => void
}) {
  const [pendingAction, setPendingAction] = useState<VulnerabilityResolutionStatus | null>(null)
  const [justification, setJustification] = useState('')

  const effectiveSev = v.effective_severity ?? v.severity
  const hasAdjustment = v.adjusted_severity && v.adjusted_severity !== v.severity
  const hasScoreAdjustment =
    v.adjusted_cvss_score != null && v.adjusted_cvss_score !== v.cvss_score
  const resMeta = RESOLUTION_META[v.resolution_status] ?? RESOLUTION_META.open

  const handleAction = (status: VulnerabilityResolutionStatus) => {
    if (status === 'open') {
      onResolve(v.id, 'open')
      return
    }
    setPendingAction(status)
  }

  const confirmAction = () => {
    if (!pendingAction) return
    onResolve(v.id, pendingAction, justification || undefined)
    setPendingAction(null)
    setJustification('')
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogContent className="max-h-[82vh] max-w-2xl overflow-y-auto p-0 gap-0">
        {/* Header */}
        <DialogHeader className="sticky top-0 z-10 flex flex-row items-center justify-between border-b border-border bg-card px-5 py-3.5 pr-12">
          <DialogTitle className="flex items-center gap-3 text-sm">
            <a
              href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 font-mono text-sm font-semibold text-foreground hover:text-[var(--cui-accent)] hover:underline"
            >
              {v.cve_id}
              <ExternalLink className="h-3 w-3 text-muted-foreground" />
            </a>
            <SeverityLabel severity={effectiveSev} />
            {hasAdjustment && (
              <span className="text-xs font-normal text-muted-foreground/60 line-through">{v.severity}</span>
            )}
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-5 px-5 py-4">
          {/* Summary row */}
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div>
              <p className="text-xs text-[var(--cui-text-tertiary)]">CVSS score</p>
              <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-foreground">
                {v.effective_cvss_score != null
                  ? v.effective_cvss_score.toFixed(1)
                  : v.cvss_score != null
                    ? v.cvss_score.toFixed(1)
                    : '—'}
                {hasScoreAdjustment && (
                  <span className="ml-1.5 text-xs font-normal text-muted-foreground/60 line-through">
                    {v.cvss_score != null ? v.cvss_score.toFixed(1) : ''}
                  </span>
                )}
              </p>
            </div>
            <div>
              <p className="text-xs text-[var(--cui-text-tertiary)]">Status</p>
              <p className="mt-1">
                <span className={`inline-flex items-center gap-1 text-xs font-medium ${resMeta.tone}`}>
                  {v.resolved_by === 'ai' && <Bot className="h-3 w-3 text-muted-foreground" />}
                  {resMeta.label}
                </span>
              </p>
            </div>
            <div>
              <p className="text-xs text-[var(--cui-text-tertiary)]">Component</p>
              <p className="mt-1 text-xs text-foreground">
                <span className="font-medium">{v.component_name}</span>
                {v.component_version && (
                  <span className="ml-1 font-mono text-muted-foreground">
                    {v.component_version}
                  </span>
                )}
              </p>
            </div>
            <div>
              <p className="text-xs text-[var(--cui-text-tertiary)]">Published</p>
              <p className="mt-1 text-xs text-muted-foreground">
                {v.published_date ? formatDate(v.published_date) : '—'}
              </p>
            </div>
          </div>

          {/* CVSS Vector */}
          {v.cvss_vector && (
            <div>
              <p className="text-xs text-[var(--cui-text-tertiary)]">CVSS vector</p>
              <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                {v.cvss_vector}
              </p>
            </div>
          )}

          {/* Description */}
          <div>
            <p className="text-xs text-[var(--cui-text-tertiary)]">Description</p>
            <p className="mt-1 text-sm leading-relaxed text-foreground/90">
              {v.description ?? 'No description available.'}
            </p>
          </div>

          {/* AI Assessment */}
          {(hasAdjustment || hasScoreAdjustment || v.adjustment_rationale) && (
            <div className="rounded-lg border border-border bg-[var(--cui-base-0)]/65 p-4">
              <div className="mb-2 flex items-center gap-2">
                <Bot className="h-3.5 w-3.5 text-muted-foreground" />
                <p className="text-xs font-medium text-foreground">AI assessment</p>
              </div>
              {(hasAdjustment || hasScoreAdjustment) && (
                <div className="mb-2 flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                  {hasAdjustment && (
                    <span>
                      Severity:{' '}
                      <span className="line-through">{v.severity}</span> →{' '}
                      <span className="font-medium text-foreground">{v.adjusted_severity}</span>
                    </span>
                  )}
                  {hasScoreAdjustment && (
                    <span>
                      CVSS:{' '}
                      <span className="line-through">{v.cvss_score?.toFixed(1)}</span> →{' '}
                      <span className="font-medium text-foreground">
                        {v.adjusted_cvss_score?.toFixed(1)}
                      </span>
                    </span>
                  )}
                </div>
              )}
              {v.adjustment_rationale && (
                <p className="text-xs leading-relaxed text-muted-foreground">
                  {v.adjustment_rationale}
                </p>
              )}
            </div>
          )}

          {/* Resolution details */}
          {v.resolution_status !== 'open' && (
            <div className="rounded-lg border border-border bg-[var(--cui-base-0)]/65 p-4">
              <p className="mb-2 text-xs font-medium text-foreground">Resolution</p>
              <div className="space-y-1.5 text-xs">
                <div className="flex gap-2">
                  <span className="w-24 shrink-0 text-[var(--cui-text-tertiary)]">Status</span>
                  <span className="text-foreground">{resMeta.label}</span>
                </div>
                {v.resolved_by && (
                  <div className="flex gap-2">
                    <span className="w-24 shrink-0 text-[var(--cui-text-tertiary)]">Resolved by</span>
                    <span className="text-foreground">
                      {v.resolved_by === 'ai' ? 'AI assistant' : 'User'}
                    </span>
                  </div>
                )}
                {v.resolved_at && (
                  <div className="flex gap-2">
                    <span className="w-24 shrink-0 text-[var(--cui-text-tertiary)]">Resolved at</span>
                    <span className="text-muted-foreground">{formatDate(v.resolved_at)}</span>
                  </div>
                )}
                {v.resolution_justification && (
                  <div className="pt-1">
                    <span className="text-[var(--cui-text-tertiary)]">Justification</span>
                    <p className="mt-1 text-xs leading-relaxed text-foreground/90">
                      {v.resolution_justification}
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Actions */}
          <div className="border-t border-border pt-4">
            {pendingAction ? (
              <div className="space-y-3">
                <p className="text-xs font-medium text-foreground">
                  {pendingAction === 'resolved'
                    ? 'Resolve vulnerability'
                    : pendingAction === 'ignored'
                      ? 'Ignore vulnerability'
                      : 'Mark as false positive'}
                </p>
                <textarea
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  placeholder="Justification (optional)..."
                  className="w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
                  rows={2}
                  autoFocus
                />
                <div className="flex justify-end gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setPendingAction(null)
                      setJustification('')
                    }}
                  >
                    Cancel
                  </Button>
                  <Button type="button" size="sm" onClick={confirmAction}>
                    Confirm
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
                {v.resolution_status === 'open' ? (
                  <>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => handleAction('resolved')}
                    >
                      Mark as resolved
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => handleAction('ignored')}
                    >
                      Mark as ignored
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => handleAction('false_positive')}
                    >
                      Mark as false positive
                    </Button>
                  </>
                ) : (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => handleAction('open')}
                  >
                    Reopen
                  </Button>
                )}
              </div>
            )}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}
