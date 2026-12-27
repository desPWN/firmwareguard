import { useEffect, useState, useCallback, useMemo } from 'react'
import { useParams } from 'react-router-dom'
import { Search, X, ArrowUp, ArrowDown, AlertCircle } from 'lucide-react'
import { DotMatrixEmpty, PageLoadingSkeleton } from '@/components/ui/coderabbit-loader'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { listFindings, updateFinding, deleteFinding } from '@/api/findings'
import type { Finding, FindingUpdate, Severity, FindingStatus, FindingSource } from '@/types'
import FindingsList from '@/components/findings/FindingsList'
import FindingDetail from '@/components/findings/FindingDetail'
import ReportExport from '@/components/findings/ReportExport'

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

type SortField = 'severity' | 'created_at'
type SortDir = 'asc' | 'desc'

export default function FindingsPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <FindingsPageContent key={projectId} projectId={projectId} />
}

function FindingsPageContent({ projectId }: { projectId: string | undefined }) {
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [statusFilter, setStatusFilter] = useState<FindingStatus | 'all'>('all')
  const [sourceFilter, setSourceFilter] = useState<FindingSource | 'all'>('all')
  const [sortField, setSortField] = useState<SortField>('severity')
  const [sortDir, setSortDir] = useState<SortDir>('asc')

  const fetchFindings = useCallback(async (isCancelled?: () => boolean) => {
    if (!projectId) return
    setLoading(true)
    setError(null)
    try {
      const data = await listFindings(projectId)
      if (!isCancelled?.()) {
        setFindings(data)
      }
    } catch (err) {
      if (!isCancelled?.()) {
        const msg =
          (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
          (err instanceof Error ? err.message : 'Failed to load findings')
        setError(msg)
      }
    } finally {
      if (!isCancelled?.()) setLoading(false)
    }
  }, [projectId])

  useEffect(() => {
    let cancelled = false
    void fetchFindings(() => cancelled)
    return () => {
      cancelled = true
    }
  }, [fetchFindings])

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return findings
      .filter((f) => {
        if (severityFilter !== 'all' && f.severity !== severityFilter) return false
        if (statusFilter !== 'all' && f.status !== statusFilter) return false
        if (sourceFilter !== 'all' && f.source !== sourceFilter) return false
        if (!q) return true
        return (
          f.title.toLowerCase().includes(q) ||
          (f.file_path && f.file_path.toLowerCase().includes(q)) ||
          (f.description && f.description.toLowerCase().includes(q)) ||
          (f.cve_ids && f.cve_ids.some((c) => c.toLowerCase().includes(q))) ||
          (f.cwe_ids && f.cwe_ids.some((c) => c.toLowerCase().includes(q)))
        )
      })
      .sort((a, b) => {
        let cmp: number
        if (sortField === 'severity') {
          cmp = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
          if (cmp === 0) {
            cmp = new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
          }
        } else {
          cmp = new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
        }
        return sortDir === 'asc' ? cmp : -cmp
      })
  }, [findings, searchQuery, severityFilter, statusFilter, sourceFilter, sortField, sortDir])

  const effectiveSelectedId = useMemo(() => {
    if (filteredFindings.length === 0) return null
    if (selectedId && filteredFindings.some((f) => f.id === selectedId)) {
      return selectedId
    }
    return filteredFindings[0].id
  }, [filteredFindings, selectedId])

  const handleSelect = useCallback((finding: Finding) => {
    setSelectedId(finding.id)
  }, [])

  const handleUpdate = useCallback(
    async (findingId: string, updates: FindingUpdate) => {
      if (!projectId) return
      const updated = await updateFinding(projectId, findingId, updates)
      setFindings((prev) => prev.map((f) => (f.id === findingId ? updated : f)))
    },
    [projectId],
  )

  const handleDelete = useCallback(
    async (findingId: string) => {
      if (!projectId) return
      await deleteFinding(projectId, findingId)
      setFindings((prev) => prev.filter((f) => f.id !== findingId))
      setSelectedId((prev) => (prev === findingId ? null : prev))
    },
    [projectId],
  )

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortField(field)
      setSortDir('asc')
    }
  }

  const clearFilters = () => {
    setSearchQuery('')
    setSeverityFilter('all')
    setStatusFilter('all')
    setSourceFilter('all')
  }

  const hasFilters =
    searchQuery.trim().length > 0 ||
    severityFilter !== 'all' ||
    statusFilter !== 'all' ||
    sourceFilter !== 'all'

  const selectedFinding = filteredFindings.find((f) => f.id === effectiveSelectedId) ?? null

  if (loading) {
    return <PageLoadingSkeleton label="Loading findings." />
  }

  if (error) {
    return (
      <div
        role="alert"
        className="rounded-xl border border-destructive/35 bg-destructive/10 p-5 space-y-3"
      >
        <div className="flex items-center gap-2 text-sm font-medium text-rose-300">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>Failed to load security findings</span>
        </div>
        <p className="text-xs text-muted-foreground">{error}</p>
        <Button type="button" variant="outline" size="sm" onClick={() => void fetchFindings()}>
          Retry
        </Button>
      </div>
    )
  }

  const critCount = findings.filter((f) => f.severity === 'critical').length
  const highCount = findings.filter((f) => f.severity === 'high').length
  const openCount = findings.filter((f) => f.status === 'open').length

  const summaryParts = [
    `${findings.length} ${findings.length === 1 ? 'finding' : 'findings'}`,
    critCount > 0 ? `${critCount} critical` : null,
    highCount > 0 ? `${highCount} high` : null,
    findings.length > 0 ? `${openCount} open` : null,
  ].filter(Boolean)

  return (
    <div className="w-full space-y-5">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Security findings
          </h1>
          <p className="text-xs text-muted-foreground">
            {findings.length > 0
              ? summaryParts.join(' · ')
              : 'Recorded vulnerabilities, exposed credentials, and triage evidence for this firmware target.'}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {projectId && <ReportExport projectId={projectId} />}
        </div>
      </div>

      {/* Compact Filter & Sort Toolbar */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-1 flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px] max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label="Search findings"
              type="text"
              placeholder="Search title, file, CVE, CWE..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="h-8 bg-card pl-8 pr-7 text-xs"
            />
            {searchQuery && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => setSearchQuery('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
            className="h-8 rounded-lg border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as FindingStatus | 'all')}
            className="h-8 rounded-lg border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <option value="all">All statuses</option>
            <option value="open">Open</option>
            <option value="confirmed">Confirmed</option>
            <option value="false_positive">False positive</option>
            <option value="fixed">Fixed</option>
          </select>

          <select
            aria-label="Filter by source"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as FindingSource | 'all')}
            className="h-8 rounded-lg border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <option value="all">All sources</option>
            <option value="sbom_scan">SBOM scan</option>
            <option value="secrets_harvester">Secrets</option>
            <option value="ai_discovered">AI discovered</option>
            <option value="security_review">Security review</option>
            <option value="fuzzing">Fuzzing</option>
            <option value="manual">Manual</option>
          </select>

          {hasFilters && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={clearFilters}
              className="h-8 px-2 text-xs text-muted-foreground"
            >
              Reset
            </Button>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span className="text-xs text-muted-foreground">Sort</span>
          <div className="inline-flex rounded-lg border border-border bg-card p-0.5">
            {([
              { id: 'severity' as SortField, label: 'Severity' },
              { id: 'created_at' as SortField, label: 'Date' },
            ]).map((opt) => {
              const active = sortField === opt.id
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => toggleSort(opt.id)}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--cui-tint)] text-foreground'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  <span>{opt.label}</span>
                  {active &&
                    (sortDir === 'asc' ? (
                      <ArrowUp className="h-3 w-3 text-muted-foreground" />
                    ) : (
                      <ArrowDown className="h-3 w-3 text-muted-foreground" />
                    ))}
                </button>
              )
            })}
          </div>
        </div>
      </div>

      {/* Master-Detail Split Card */}
      {findings.length === 0 ? (
        <div className="rounded-xl border border-border bg-card py-14">
          <DotMatrixEmpty
            title="No findings recorded yet"
            description="Run an SBOM CVE scan, export secrets from Secrets & Creds, or record findings via MCP."
          />
        </div>
      ) : (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="grid grid-cols-1 lg:grid-cols-12 lg:min-h-[600px]">
            {/* Left list pane */}
            <div className="flex flex-col border-b border-border lg:col-span-5 xl:col-span-4 lg:border-b-0 lg:border-r lg:max-h-[calc(100vh-14.5rem)]">
              <div className="flex items-center justify-between border-b border-border bg-[var(--cui-base-0)]/55 px-4 py-2.5 text-xs text-muted-foreground">
                <span className="font-medium text-foreground">Findings</span>
                <span className="font-mono tabular-nums">
                  {filteredFindings.length} of {findings.length}
                </span>
              </div>

              <div className="flex-1 overflow-y-auto">
                <FindingsList
                  findings={filteredFindings}
                  selectedId={effectiveSelectedId}
                  onSelect={handleSelect}
                  hasFilters={hasFilters}
                  onClearFilters={clearFilters}
                />
              </div>
            </div>

            {/* Right detail pane */}
            <div className="flex flex-col lg:col-span-7 xl:col-span-8 lg:max-h-[calc(100vh-14.5rem)]">
              {selectedFinding ? (
                <div className="flex-1 overflow-y-auto p-6">
                  <FindingDetail
                    key={selectedFinding.id}
                    finding={selectedFinding}
                    onUpdate={handleUpdate}
                    onDelete={handleDelete}
                  />
                </div>
              ) : (
                <div className="flex flex-1 items-center justify-center p-10">
                  <DotMatrixEmpty
                    title="No matching findings"
                    description="Clear or adjust the filters to inspect recorded findings."
                    action={
                      hasFilters ? (
                        <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                          Clear filters
                        </Button>
                      ) : undefined
                    }
                  />
                </div>
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
