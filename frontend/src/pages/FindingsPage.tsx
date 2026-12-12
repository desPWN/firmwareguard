import { useEffect, useState, useCallback, useMemo } from 'react'
import { useParams } from 'react-router-dom'
import { Search, X, ArrowUp, ArrowDown } from 'lucide-react'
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

  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [statusFilter, setStatusFilter] = useState<FindingStatus | 'all'>('all')
  const [sourceFilter, setSourceFilter] = useState<FindingSource | 'all'>('all')
  const [sortField, setSortField] = useState<SortField>('severity')
  const [sortDir, setSortDir] = useState<SortDir>('asc')

  const fetchFindings = useCallback(async () => {
    if (!projectId) return
    try {
      const data = await listFindings(projectId)
      setFindings(data)
    } catch (err) {
      console.error('Failed to load findings:', err)
    } finally {
      setLoading(false)
    }
  }, [projectId])

  useEffect(() => {
    fetchFindings()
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

  // Auto-select first visible finding so the detail pane is immediately useful
  useEffect(() => {
    if (filteredFindings.length === 0) {
      if (selectedId !== null) setSelectedId(null)
      return
    }
    if (!selectedId || !filteredFindings.some((f) => f.id === selectedId)) {
      setSelectedId(filteredFindings[0].id)
    }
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
      if (selectedId === findingId) setSelectedId(null)
    },
    [projectId, selectedId],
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

  const selectedFinding = filteredFindings.find((f) => f.id === selectedId) ?? null

  if (loading) {
    return <PageLoadingSkeleton label="Loading findings." />
  }

  const critCount = findings.filter((f) => f.severity === 'critical').length
  const highCount = findings.filter((f) => f.severity === 'high').length
  const openCount = findings.filter((f) => f.status === 'open').length
  const confirmedCount = findings.filter((f) => f.status === 'confirmed').length
  const fixedCount = findings.filter((f) => f.status === 'fixed').length

  const summaryCells = [
    {
      label: 'Total findings',
      value: String(findings.length),
      meta: `${confirmedCount} confirmed · ${openCount} open`,
      dot: 'bg-[#52565e]',
      active: !hasFilters,
      onClick: clearFilters,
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
      active: severityFilter === 'critical' || severityFilter === 'high',
      onClick: () => {
        const target: Severity = critCount > 0 ? 'critical' : 'high'
        setSeverityFilter((prev) => (prev === target ? 'all' : target))
      },
    },
    {
      label: 'Open triage',
      value: String(openCount),
      meta: `${openCount} open · ${fixedCount} fixed`,
      dot: openCount > 0 ? 'bg-[var(--cui-accent)]' : 'bg-emerald-400/80',
      active: statusFilter === 'open',
      onClick: () => setStatusFilter((prev) => (prev === 'open' ? 'all' : 'open')),
    },
    {
      label: 'Confirmed / Fixed',
      value: String(confirmedCount + fixedCount),
      meta: `${confirmedCount} confirmed · ${fixedCount} resolved`,
      dot: confirmedCount > 0 ? 'bg-rose-400/80' : fixedCount > 0 ? 'bg-emerald-400/80' : 'bg-[#52565e]',
      active: statusFilter === 'confirmed' || statusFilter === 'fixed',
      onClick: () => {
        const target: FindingStatus = confirmedCount > 0 ? 'confirmed' : 'fixed'
        setStatusFilter((prev) => (prev === target ? 'all' : target))
      },
    },
  ]

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Security findings
          </h1>
          <p className="text-xs text-muted-foreground">
            Recorded vulnerabilities, exposed credentials, and triage evidence for this firmware target.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {projectId && <ReportExport projectId={projectId} />}
        </div>
      </div>

      {/* Unified Calm Summary Strip */}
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
          <div className="grid grid-cols-1 lg:grid-cols-12 lg:min-h-[540px]">
            {/* Left list pane */}
            <div className="flex flex-col border-b border-border lg:col-span-5 lg:border-b-0 lg:border-r lg:max-h-[680px]">
              <div className="flex items-center justify-between border-b border-border bg-[var(--cui-base-0)]/55 px-4 py-2.5 text-xs text-muted-foreground">
                <span className="font-medium text-foreground">Findings</span>
                <span className="font-mono tabular-nums">
                  {filteredFindings.length} of {findings.length}
                </span>
              </div>

              <div className="flex-1 overflow-y-auto">
                <FindingsList
                  findings={filteredFindings}
                  selectedId={selectedId}
                  onSelect={handleSelect}
                  hasFilters={hasFilters}
                  onClearFilters={clearFilters}
                />
              </div>
            </div>

            {/* Right detail pane */}
            <div className="flex flex-col lg:col-span-7 lg:max-h-[680px]">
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
