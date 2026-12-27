import { useCallback, useEffect, useMemo, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import {
  ShieldAlert,
  RefreshCw,
  Search,
  ExternalLink,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  FileCode,
  Binary,
  X,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { DotMatrixEmpty, PageLoadingSkeleton } from '@/components/ui/coderabbit-loader'
import { formatFileSize } from '@/utils/format'
import { getBinaryHardening } from '@/api/analysis'
import { listFirmware } from '@/api/firmware'
import type { FirmwareHardeningResponse, FirmwareDetail } from '@/types'

type SortField = 'score' | 'path' | 'size' | 'architecture'
type SortOrder = 'asc' | 'desc'
type TypeFilter = 'all' | 'executable' | 'shared_library'
type RiskFilter = 'all' | 'missing_nx' | 'missing_canary' | 'no_pie' | 'no_relro' | 'low_score'

function pctDot(pct: number, goodAt: number, warnAt: number): string {
  if (pct >= goodAt) return 'bg-emerald-400/80'
  if (pct >= warnAt) return 'bg-amber-400/80'
  return 'bg-rose-400/80'
}

function scoreDot(score: number): string {
  if (score >= 3.5) return 'bg-emerald-400/80'
  if (score >= 2.0) return 'bg-amber-400/80'
  return 'bg-rose-400/80'
}

export default function HardeningPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <HardeningPageContent key={projectId} projectId={projectId} />
}

function HardeningPageContent({ projectId }: { projectId: string | undefined }) {
  const [data, setData] = useState<FirmwareHardeningResponse | null>(null)
  const [firmwareList, setFirmwareList] = useState<FirmwareDetail[]>([])
  const [selectedFirmwareId, setSelectedFirmwareId] = useState<string | undefined>()
  const [firmwareResolved, setFirmwareResolved] = useState(false)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [searchQuery, setSearchQuery] = useState('')
  const [typeFilter, setTypeFilter] = useState<TypeFilter>('all')
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all')
  const [sortField, setSortField] = useState<SortField>('score')
  const [sortOrder, setSortOrder] = useState<SortOrder>('asc')

  useEffect(() => {
    if (!projectId) return
    let cancelled = false
    listFirmware(projectId)
      .then((fws) => {
        if (cancelled) return
        const unpacked = fws.filter((fw) => fw.extracted_path)
        setFirmwareList(unpacked)
        setSelectedFirmwareId(unpacked[0]?.id)
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setFirmwareResolved(true)
      })
    return () => {
      cancelled = true
    }
  }, [projectId])

  const fetchData = useCallback(
    async (bypassCache = false, signal?: AbortSignal) => {
      if (!projectId) return
      if (bypassCache) setRefreshing(true)
      else setLoading(true)
      setError(null)

      try {
        const res = await getBinaryHardening(projectId, selectedFirmwareId, bypassCache, signal)
        if (!signal?.aborted) {
          setData(res)
        }
      } catch (err: unknown) {
        if (signal?.aborted) return
        const msg =
          (err as { response?: { data?: { detail?: string } }; message?: string })?.response?.data
            ?.detail ||
          (err as Error)?.message ||
          'Failed to load binary hardening matrix'
        setError(msg)
      } finally {
        if (!signal?.aborted) {
          setLoading(false)
          setRefreshing(false)
        }
      }
    },
    [projectId, selectedFirmwareId],
  )

  useEffect(() => {
    if (!firmwareResolved) return
    const controller = new AbortController()
    void fetchData(false, controller.signal)
    return () => controller.abort()
  }, [firmwareResolved, fetchData])

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortField(field)
      setSortOrder('asc')
    }
  }

  const toggleRiskFilter = (target: RiskFilter) => {
    setRiskFilter((prev) => (prev === target ? 'all' : target))
  }

  const filteredBinaries = useMemo(() => {
    if (!data?.binaries) return []

    return data.binaries
      .filter((b) => {
        if (searchQuery.trim()) {
          const q = searchQuery.toLowerCase().trim()
          const matchPath = b.path.toLowerCase().includes(q)
          const matchFile = b.filename.toLowerCase().includes(q)
          if (!matchPath && !matchFile) return false
        }

        if (typeFilter !== 'all' && b.binary_type !== typeFilter) {
          return false
        }

        if (riskFilter === 'missing_nx' && b.nx) return false
        if (riskFilter === 'missing_canary' && b.canary) return false
        if (riskFilter === 'no_pie' && (b.pie || b.pie_status !== 'No PIE')) return false
        if (riskFilter === 'no_relro' && b.relro !== 'none') return false
        if (riskFilter === 'low_score' && b.score >= 2.5) return false

        return true
      })
      .sort((a, b) => {
        let cmp = 0
        if (sortField === 'score') cmp = a.score - b.score
        else if (sortField === 'path') cmp = a.path.localeCompare(b.path)
        else if (sortField === 'size') cmp = a.size - b.size
        else if (sortField === 'architecture') cmp = a.architecture.localeCompare(b.architecture)

        return sortOrder === 'asc' ? cmp : -cmp
      })
  }, [data?.binaries, searchQuery, typeFilter, riskFilter, sortField, sortOrder])

  const summary = data?.summary
  const hasFilters = Boolean(searchQuery.trim()) || typeFilter !== 'all' || riskFilter !== 'all'

  const summaryCells = summary
    ? [
        {
          label: 'Total binaries',
          value: String(summary.total_binaries),
          meta: `${summary.executable_count} exec · ${summary.library_count} libs`,
          dot: 'bg-[#52565e]',
          active: riskFilter === 'all',
          onClick: () => setRiskFilter('all'),
        },
        {
          label: 'NX protection',
          value: `${summary.nx_percentage}%`,
          meta: `${summary.nx_count} / ${summary.total_binaries} protected`,
          dot: pctDot(summary.nx_percentage, 70, 40),
          active: riskFilter === 'missing_nx',
          onClick: () => toggleRiskFilter('missing_nx'),
        },
        {
          label: 'Stack canaries',
          value: `${summary.canary_percentage}%`,
          meta: `${summary.canary_count} / ${summary.total_binaries} protected`,
          dot: pctDot(summary.canary_percentage, 50, 1),
          active: riskFilter === 'missing_canary',
          onClick: () => toggleRiskFilter('missing_canary'),
        },
        {
          label: 'PIE / ASLR',
          value: `${summary.pie_percentage}%`,
          meta: `${summary.pie_count} / ${summary.total_binaries} randomized`,
          dot: pctDot(summary.pie_percentage, 50, 20),
          active: riskFilter === 'no_pie',
          onClick: () => toggleRiskFilter('no_pie'),
        },
        {
          label: 'Full RELRO',
          value: `${summary.full_relro_percentage}%`,
          meta: `${summary.partial_relro_count} part · ${summary.no_relro_count} none`,
          dot:
            summary.full_relro_percentage >= 50
              ? 'bg-emerald-400/80'
              : summary.partial_relro_count > 0
                ? 'bg-amber-400/80'
                : 'bg-rose-400/80',
          active: riskFilter === 'no_relro',
          onClick: () => toggleRiskFilter('no_relro'),
        },
        {
          label: 'Hardening score',
          value: `${summary.average_score.toFixed(1)} / 5`,
          meta: summary.average_score >= 3.5 ? 'Moderate posture' : 'High risk posture',
          dot: scoreDot(summary.average_score),
          active: riskFilter === 'low_score',
          onClick: () => toggleRiskFilter('low_score'),
        },
      ]
    : []

  const sortLabel: Record<SortField, string> = {
    score: 'score',
    path: 'path',
    size: 'size',
    architecture: 'architecture',
  }

  return (
    <div className="w-full space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Binary hardening
          </h1>
          <p className="text-xs text-muted-foreground">
            ELF executables and shared libraries audited for exploit mitigations (checksec).
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {firmwareList.length > 1 && (
            <select
              aria-label="Select firmware image"
              value={selectedFirmwareId}
              onChange={(e) => setSelectedFirmwareId(e.target.value)}
              className="h-8 rounded-lg border border-border bg-card px-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {firmwareList.map((fw) => (
                <option key={fw.id} value={fw.id}>
                  {fw.original_filename || fw.id.slice(0, 8)}
                </option>
              ))}
            </select>
          )}

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => fetchData(true)}
            disabled={loading || refreshing}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Rescan
          </Button>
        </div>
      </div>

      {/* Loading */}
      {loading && <PageLoadingSkeleton label="Auditing ELF binaries." />}

      {/* Error */}
      {!loading && error && (
        <div
          role="alert"
          className="rounded-xl border border-destructive/35 bg-destructive/10 p-5 space-y-3"
        >
          <div className="flex items-center gap-2 text-sm font-medium text-rose-300">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>Failed to load hardening matrix</span>
          </div>
          <p className="text-xs text-muted-foreground">{error}</p>
          <Button type="button" variant="outline" size="sm" onClick={() => fetchData(false)}>
            Retry
          </Button>
        </div>
      )}

      {/* Main Content */}
      {!loading && !error && data && summary && (
        <>
          {/* Unified Calm Summary Strip */}
          <div className="overflow-hidden rounded-xl border border-border bg-border">
            <div className="grid grid-cols-2 gap-px sm:grid-cols-3 lg:grid-cols-6">
              {summaryCells.map((cell) => (
                <button
                  key={cell.label}
                  type="button"
                  onClick={cell.onClick}
                  className={`flex flex-col justify-between gap-2 px-4 py-4 text-left transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer ${
                    cell.active
                      ? 'bg-[var(--cui-tint)]'
                      : 'bg-card hover:bg-[var(--cui-tint)]/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-muted-foreground truncate">
                      {cell.label}
                    </span>
                    <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${cell.dot}`} />
                  </div>
                  <div className="text-xl font-semibold tracking-tight tabular-nums text-foreground">
                    {cell.value}
                  </div>
                  <div className="truncate text-xs text-[var(--cui-text-tertiary)]">
                    {cell.meta}
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Filter & Search Row */}
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-1 flex-wrap items-center gap-2.5">
              <div className="relative flex-1 min-w-[200px] max-w-xs">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  type="text"
                  placeholder="Filter by path or binary name..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="h-8 bg-card pl-8 pr-7 text-xs"
                />
                {searchQuery && (
                  <button
                    type="button"
                    aria-label="Clear search"
                    onClick={() => setSearchQuery('')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="inline-flex rounded-lg border border-border bg-card p-0.5">
                {[
                  { id: 'all' as TypeFilter, label: 'All', count: summary.total_binaries },
                  { id: 'executable' as TypeFilter, label: 'Execs', count: summary.executable_count },
                  { id: 'shared_library' as TypeFilter, label: 'Libs', count: summary.library_count },
                ].map((opt) => {
                  const active = typeFilter === opt.id
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setTypeFilter(opt.id)}
                      className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                        active
                          ? 'bg-[var(--cui-tint)] text-foreground'
                          : 'text-muted-foreground hover:text-foreground'
                      }`}
                    >
                      <span>{opt.label}</span>
                      <span className="font-mono text-[11px] tabular-nums text-[var(--cui-text-tertiary)]">
                        {opt.count}
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <label htmlFor="hardening-risk-filter" className="text-xs text-muted-foreground">
                Risk
              </label>
              <select
                id="hardening-risk-filter"
                aria-label="Filter by mitigation risk"
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value as RiskFilter)}
                className="h-8 rounded-lg border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="all">All binaries</option>
                <option value="missing_nx">
                  Missing NX ({summary.total_binaries - summary.nx_count})
                </option>
                <option value="missing_canary">
                  Missing canary ({summary.total_binaries - summary.canary_count})
                </option>
                <option value="no_pie">
                  No PIE ({summary.total_binaries - summary.pie_count})
                </option>
                <option value="no_relro">No RELRO ({summary.no_relro_count})</option>
                <option value="low_score">Score &lt; 2.5</option>
              </select>

              {hasFilters && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setSearchQuery('')
                    setTypeFilter('all')
                    setRiskFilter('all')
                  }}
                  className="h-8 px-2 text-xs text-muted-foreground"
                >
                  Reset
                </Button>
              )}
            </div>
          </div>

          {/* Calm ELF Matrix Table */}
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5">
              <h2 className="text-sm font-semibold text-foreground">ELF binaries</h2>
              <span className="text-xs text-muted-foreground tabular-nums">
                {filteredBinaries.length} of {summary.total_binaries} · sorted by {sortLabel[sortField]} (
                {sortOrder})
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-[11px] 2xl:text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-border bg-[var(--cui-base-0)]/55 text-[11px] 2xl:text-xs font-medium text-muted-foreground">
                    <th
                      className="py-2.5 pl-4 pr-2 cursor-pointer hover:text-foreground select-none"
                      onClick={() => handleSort('path')}
                    >
                      <div className="inline-flex items-center gap-1">
                        Path
                        {sortField === 'path' ? (
                          sortOrder === 'asc' ? (
                            <ArrowUp className="h-3 w-3" />
                          ) : (
                            <ArrowDown className="h-3 w-3" />
                          )
                        ) : (
                          <ArrowUpDown className="h-3 w-3 opacity-35" />
                        )}
                      </div>
                    </th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 font-medium">Type</th>
                    <th
                      className="py-2.5 px-1.5 2xl:px-2.5 font-medium cursor-pointer hover:text-foreground select-none"
                      onClick={() => handleSort('architecture')}
                    >
                      <div className="inline-flex items-center gap-1">
                        Arch
                        {sortField === 'architecture' &&
                          (sortOrder === 'asc' ? (
                            <ArrowUp className="h-3 w-3" />
                          ) : (
                            <ArrowDown className="h-3 w-3" />
                          ))}
                      </div>
                    </th>
                    <th
                      className="py-2.5 px-1.5 2xl:px-2.5 font-medium cursor-pointer hover:text-foreground select-none"
                      onClick={() => handleSort('size')}
                    >
                      <div className="inline-flex items-center gap-1">
                        Size
                        {sortField === 'size' &&
                          (sortOrder === 'asc' ? (
                            <ArrowUp className="h-3 w-3" />
                          ) : (
                            <ArrowDown className="h-3 w-3" />
                          ))}
                      </div>
                    </th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 text-center font-medium">NX</th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 text-center font-medium">Canary</th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 text-center font-medium">PIE</th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 text-center font-medium">RELRO</th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 text-center font-medium">Fortify</th>
                    <th className="py-2.5 px-1.5 2xl:px-2.5 text-center font-medium">Symbols</th>
                    <th
                      className="py-2.5 px-2 2xl:px-3 text-right font-medium cursor-pointer hover:text-foreground select-none"
                      onClick={() => handleSort('score')}
                    >
                      <div className="inline-flex items-center justify-end gap-1">
                        Score
                        {sortField === 'score' ? (
                          sortOrder === 'asc' ? (
                            <ArrowUp className="h-3 w-3" />
                          ) : (
                            <ArrowDown className="h-3 w-3" />
                          )
                        ) : (
                          <ArrowUpDown className="h-3 w-3 opacity-35" />
                        )}
                      </div>
                    </th>
                    <th className="py-2.5 pl-1.5 pr-4 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/70">
                  {filteredBinaries.length === 0 ? (
                    <tr>
                      <td colSpan={12} className="py-10">
                        <DotMatrixEmpty
                          title="No matching binaries"
                          description="Try clearing the search query or risk filter."
                          action={
                            hasFilters ? (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() => {
                                  setSearchQuery('')
                                  setTypeFilter('all')
                                  setRiskFilter('all')
                                }}
                              >
                                Clear filters
                              </Button>
                            ) : undefined
                          }
                        />
                      </td>
                    </tr>
                  ) : (
                    filteredBinaries.map((b) => {
                      const pieTone = b.pie
                        ? b.pie_status === 'DSO'
                          ? 'text-sky-400/85 font-medium'
                          : 'text-emerald-400/90 font-medium'
                        : 'text-[var(--cui-text-tertiary)]'

                      const relroTone =
                        b.relro === 'full'
                          ? 'text-emerald-400/90 font-medium'
                          : b.relro === 'partial'
                            ? 'text-amber-300/85 font-medium'
                            : 'text-[var(--cui-text-tertiary)]'

                      return (
                        <tr
                          key={b.path}
                          className="transition-colors duration-100 hover:bg-[var(--cui-tint)]/55"
                        >
                          {/* Path */}
                          <td className="py-2.5 pl-4 pr-2 font-mono" title={b.path}>
                            <div className="flex max-w-[180px] 2xl:max-w-[440px] items-center gap-1.5 overflow-hidden">
                              {b.binary_type === 'executable' ? (
                                <Binary className="h-3.5 w-3.5 shrink-0 text-[var(--cui-text-tertiary)]" />
                              ) : (
                                <FileCode className="h-3.5 w-3.5 shrink-0 text-[var(--cui-text-tertiary)]" />
                              )}
                              <span className="truncate text-foreground">{b.path}</span>
                            </div>
                          </td>

                          {/* Type */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 whitespace-nowrap text-muted-foreground">
                            {b.binary_type === 'executable' ? 'Exec' : 'Lib'}
                          </td>

                          {/* Arch */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 whitespace-nowrap text-muted-foreground">
                            {b.architecture} ({b.bits}b)
                          </td>

                          {/* Size */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 whitespace-nowrap font-mono text-muted-foreground tabular-nums">
                            {formatFileSize(b.size)}
                          </td>

                          {/* NX */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 text-center whitespace-nowrap">
                            <span
                              className={
                                b.nx
                                  ? 'text-emerald-400/90 font-medium'
                                  : 'text-[var(--cui-text-tertiary)]'
                              }
                            >
                              {b.nx ? 'Enabled' : 'Disabled'}
                            </span>
                          </td>

                          {/* Canary */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 text-center whitespace-nowrap">
                            <span
                              className={
                                b.canary
                                  ? 'text-emerald-400/90 font-medium'
                                  : 'text-[var(--cui-text-tertiary)]'
                              }
                            >
                              {b.canary ? 'Enabled' : 'Missing'}
                            </span>
                          </td>

                          {/* PIE */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 text-center whitespace-nowrap">
                            <span className={pieTone}>{b.pie_status}</span>
                          </td>

                          {/* RELRO */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 text-center whitespace-nowrap">
                            <span className={relroTone}>
                              {b.relro === 'full' ? 'Full' : b.relro === 'partial' ? 'Partial' : 'None'}
                            </span>
                          </td>

                          {/* Fortify */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 text-center whitespace-nowrap">
                            <span
                              className={
                                b.fortify
                                  ? 'text-emerald-400/90 font-medium'
                                  : 'text-[var(--cui-text-tertiary)]'
                              }
                            >
                              {b.fortify ? 'Yes' : 'No'}
                            </span>
                          </td>

                          {/* Symbols / Stripped */}
                          <td className="py-2.5 px-1.5 2xl:px-2.5 text-center whitespace-nowrap">
                            <span
                              className={
                                b.stripped
                                  ? 'text-[var(--cui-text-tertiary)]'
                                  : 'text-muted-foreground'
                              }
                            >
                              {b.stripped ? 'Stripped' : 'Present'}
                            </span>
                          </td>

                          {/* Score */}
                          <td className="py-2.5 px-2 2xl:px-3 text-right whitespace-nowrap">
                            <span className="inline-flex items-center justify-end gap-1.5 font-mono font-medium tabular-nums text-foreground">
                              <span className={`h-1.5 w-1.5 rounded-full ${scoreDot(b.score)}`} />
                              {b.score.toFixed(1)}
                            </span>
                          </td>

                          {/* Actions */}
                          <td className="py-2.5 pl-1.5 pr-4 text-right whitespace-nowrap">
                            <Link
                              to={`/projects/${projectId}/explore?path=${encodeURIComponent(b.path)}`}
                              title="Inspect in File Explorer"
                              className="inline-flex items-center gap-1 rounded-md px-1.5 py-1 text-[11px] 2xl:text-xs font-medium text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground"
                            >
                              <ExternalLink className="h-3 w-3" />
                              <span className="hidden 2xl:inline">Inspect</span>
                            </Link>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  )
}
