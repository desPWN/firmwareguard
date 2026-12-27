import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  FileText,
  ExternalLink,
  Pencil,
  Check,
  X,
  Trash2,
  Package,
  Bot,
  User,
  Search,
  Bug,
  KeyRound,
  ShieldAlert,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import type { Finding, FindingUpdate, FindingStatus, Severity, FindingSource } from '@/types'
import { formatDate } from '@/utils/format'
import { getCweDescription, getCweMitreUrl } from '@/utils/cwe'

const SEVERITY_META: Record<Severity, { dot: string; text: string; label: string }> = {
  critical: { dot: 'bg-rose-400/90', text: 'text-rose-300/95', label: 'Critical' },
  high: { dot: 'bg-[var(--cui-accent)]', text: 'text-orange-300/90', label: 'High' },
  medium: { dot: 'bg-amber-400/85', text: 'text-amber-200/90', label: 'Medium' },
  low: { dot: 'bg-sky-400/80', text: 'text-sky-300/85', label: 'Low' },
  info: { dot: 'bg-[#52565e]', text: 'text-muted-foreground', label: 'Info' },
}

const STATUS_OPTIONS: { value: FindingStatus; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'confirmed', label: 'Confirmed' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'fixed', label: 'Fixed' },
]

const SOURCE_CONFIG: Record<FindingSource, { icon: React.ElementType; label: string }> = {
  manual: { icon: User, label: 'Manual' },
  ai_discovered: { icon: Bot, label: 'AI discovered' },
  sbom_scan: { icon: Package, label: 'Inherited vulnerability' },
  fuzzing: { icon: Bug, label: 'Fuzzing' },
  security_review: { icon: Search, label: 'Security review' },
  secrets_harvester: { icon: KeyRound, label: 'Secrets harvester' },
}

interface StructuredEvidenceItem {
  severity: Severity
  cveId: string
  cvss: string | null
  summary: string
}

interface ParsedEvidence {
  items: StructuredEvidenceItem[]
  notes: string[]
}

const CVE_EVIDENCE_RE =
  /^\s*-\s*\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\s*(CVE-\d{4}-\d+)(?:\s*\((CVSS\s*[\d.]+)\))?:\s*(.+)$/i

function parseStructuredEvidence(raw: string): ParsedEvidence | null {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
  if (lines.length === 0) return null

  const items: StructuredEvidenceItem[] = []
  const notes: string[] = []

  for (const line of lines) {
    const match = line.match(CVE_EVIDENCE_RE)
    if (match) {
      const sev = match[1].toLowerCase() as Severity
      items.push({
        severity: sev in SEVERITY_META ? sev : 'info',
        cveId: match[2].toUpperCase(),
        cvss: match[3] ?? null,
        summary: match[4].trim(),
      })
    } else if (/^\.\.\.\s*and\s+\d+\s+more/i.test(line)) {
      notes.push(line.replace(/^\.\.\.\s*/, ''))
    } else {
      return null
    }
  }

  return items.length > 0 ? { items, notes } : null
}

interface FindingDetailProps {
  finding: Finding
  onUpdate: (findingId: string, updates: FindingUpdate) => Promise<void>
  onDelete: (findingId: string) => Promise<void>
}

export default function FindingDetail({ finding, onUpdate, onDelete }: FindingDetailProps) {
  const { projectId } = useParams<{ projectId: string }>()
  const navigate = useNavigate()
  const [editing, setEditing] = useState(false)
  const [editDesc, setEditDesc] = useState(finding.description ?? '')
  const [editEvidence, setEditEvidence] = useState(finding.evidence ?? '')
  const [saving, setSaving] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [showAllCves, setShowAllCves] = useState(false)
  const [showRawEvidence, setShowRawEvidence] = useState(false)

  const parsedEvidence = finding.evidence ? parseStructuredEvidence(finding.evidence) : null

  const sevMeta = SEVERITY_META[finding.severity] ?? SEVERITY_META.info
  const srcConfig = finding.source
    ? SOURCE_CONFIG[finding.source as FindingSource] ?? {
        icon: ShieldAlert,
        label: finding.source,
      }
    : null
  const SrcIcon = srcConfig?.icon

  const handleStatusChange = async (status: FindingStatus) => {
    setActionError(null)
    try {
      await onUpdate(finding.id, { status })
    } catch (err) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        (err instanceof Error ? err.message : 'Failed to update finding status')
      setActionError(msg)
    }
  }

  const handleSaveEdit = async () => {
    setSaving(true)
    setActionError(null)
    try {
      await onUpdate(finding.id, {
        description: editDesc.trim() ? editDesc : null,
        evidence: editEvidence.trim() ? editEvidence : null,
      })
      setEditing(false)
    } catch (err) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        (err instanceof Error ? err.message : 'Failed to save changes')
      setActionError(msg)
    } finally {
      setSaving(false)
    }
  }

  const handleDeleteClick = async () => {
    if (!window.confirm('Delete this finding?')) return
    setActionError(null)
    try {
      await onDelete(finding.id)
    } catch (err) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        (err instanceof Error ? err.message : 'Failed to delete finding')
      setActionError(msg)
    }
  }

  const handleCancelEdit = () => {
    setEditDesc(finding.description ?? '')
    setEditEvidence(finding.evidence ?? '')
    setEditing(false)
  }

  const handleNavigateToFile = () => {
    if (finding.file_path && projectId) {
      navigate(`/projects/${projectId}/explore?path=${encodeURIComponent(finding.file_path)}`)
    }
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <h2 className="text-base font-semibold leading-snug tracking-tight text-foreground">
            {finding.title}
          </h2>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span className={`inline-flex items-center gap-1.5 font-medium ${sevMeta.text}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${sevMeta.dot}`} />
              {sevMeta.label}
            </span>
            {srcConfig && SrcIcon && (
              <>
                <span className="text-[var(--cui-text-tertiary)]">·</span>
                <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                  <SrcIcon className="h-3.5 w-3.5 text-[var(--cui-text-tertiary)]" />
                  {srcConfig.label}
                </span>
              </>
            )}
            <span className="text-[var(--cui-text-tertiary)]">·</span>
            <span>{formatDate(finding.created_at)}</span>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {!editing && (
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              onClick={() => setEditing(true)}
              title="Edit finding"
              aria-label="Edit finding"
            >
              <Pencil className="h-3.5 w-3.5" />
            </Button>
          )}
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            onClick={() => void handleDeleteClick()}
            title="Delete finding"
            aria-label="Delete finding"
            className="text-muted-foreground hover:text-rose-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {actionError && (
        <div
          role="alert"
          className="rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-xs text-rose-300"
        >
          {actionError}
        </div>
      )}

      {/* Status + File Path */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-y border-border/70 py-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-[var(--cui-text-tertiary)]">Status</span>
          <div className="inline-flex rounded-lg border border-border bg-[var(--cui-base-0)] p-0.5">
            {STATUS_OPTIONS.map((opt) => {
              const active = finding.status === opt.value
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => handleStatusChange(opt.value)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--cui-tint)] text-foreground'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {opt.label}
                </button>
              )
            })}
          </div>
        </div>

        {finding.file_path && (
          <button
            type="button"
            onClick={handleNavigateToFile}
            className="inline-flex max-w-full items-center gap-1.5 rounded-lg border border-border bg-[var(--cui-base-0)] px-2.5 py-1 font-mono text-xs text-foreground/90 transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
            title="Inspect in File Explorer"
          >
            <FileText className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            <span className="truncate">
              {finding.file_path}
              {finding.line_number != null && `:${finding.line_number}`}
            </span>
            <ExternalLink className="h-3 w-3 shrink-0 text-muted-foreground" />
          </button>
        )}
      </div>

      {/* CVEs & CWEs */}
      {((finding.cve_ids && finding.cve_ids.length > 0) ||
        (finding.cwe_ids && finding.cwe_ids.length > 0)) && (
        <div className="space-y-2.5">
          {finding.cve_ids && finding.cve_ids.length > 0 && (() => {
            const maxVisible = 8
            const visibleCves = showAllCves
              ? finding.cve_ids
              : finding.cve_ids.slice(0, maxVisible)
            const hiddenCount = finding.cve_ids.length - visibleCves.length
            return (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-[var(--cui-text-tertiary)]">
                    CVEs ({finding.cve_ids.length})
                  </span>
                  {finding.cve_ids.length > maxVisible && (
                    <button
                      type="button"
                      onClick={() => setShowAllCves((v) => !v)}
                      className="text-xs font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
                    >
                      {showAllCves ? 'Show fewer' : `Show all ${finding.cve_ids.length}`}
                    </button>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {visibleCves.map((cve) => (
                    <a
                      key={cve}
                      href={`https://nvd.nist.gov/vuln/detail/${cve}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-[var(--cui-base-0)] px-2 py-0.5 font-mono text-xs text-foreground/90 transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground"
                    >
                      {cve}
                      <ExternalLink className="h-2.5 w-2.5 text-muted-foreground" />
                    </a>
                  ))}
                  {!showAllCves && hiddenCount > 0 && (
                    <button
                      type="button"
                      onClick={() => setShowAllCves(true)}
                      className="rounded-md border border-border bg-card px-2 py-0.5 font-mono text-xs text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                    >
                      +{hiddenCount} more
                    </button>
                  )}
                </div>
              </div>
            )
          })()}

          {finding.cwe_ids && finding.cwe_ids.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-xs text-[var(--cui-text-tertiary)]">CWEs</span>
              <TooltipProvider>
                {finding.cwe_ids.map((cwe) => {
                  const desc = getCweDescription(cwe)
                  const url = getCweMitreUrl(cwe)
                  return (
                    <Tooltip key={cwe}>
                      <TooltipTrigger asChild>
                        <a
                          href={url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 rounded-md border border-border bg-[var(--cui-base-0)] px-2 py-0.5 font-mono text-xs text-foreground/90 transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground"
                        >
                          {cwe}
                          <ExternalLink className="h-2.5 w-2.5 text-muted-foreground" />
                        </a>
                      </TooltipTrigger>
                      <TooltipContent side="bottom" className="max-w-72 text-left text-xs">
                        <p className="font-semibold">{cwe}</p>
                        <p className="mt-0.5">{desc ?? 'View details on MITRE'}</p>
                      </TooltipContent>
                    </Tooltip>
                  )
                })}
              </TooltipProvider>
            </div>
          )}
        </div>
      )}

      {/* Description */}
      <div className="space-y-1.5">
        <h3 className="text-xs font-medium text-[var(--cui-text-tertiary)]">Description</h3>
        {editing ? (
          <textarea
            value={editDesc}
            onChange={(e) => setEditDesc(e.target.value)}
            rows={5}
            className="w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        ) : (
          <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground/90">
            {finding.description || 'No description provided.'}
          </p>
        )}
      </div>

      {/* Evidence */}
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-medium text-[var(--cui-text-tertiary)]">
            Evidence
            {parsedEvidence && !editing ? ` (${parsedEvidence.items.length})` : ''}
          </h3>
          {parsedEvidence && !editing && (
            <button
              type="button"
              onClick={() => setShowRawEvidence((v) => !v)}
              className="text-xs font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
            >
              {showRawEvidence ? 'Formatted' : 'Raw text'}
            </button>
          )}
        </div>

        {editing ? (
          <textarea
            value={editEvidence}
            onChange={(e) => setEditEvidence(e.target.value)}
            rows={8}
            className="w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        ) : finding.evidence ? (
          parsedEvidence && !showRawEvidence ? (
            <div className="overflow-hidden rounded-lg border border-border bg-[var(--cui-base-0)] divide-y divide-border/60">
              {parsedEvidence.items.map((item, idx) => {
                const itemSev = SEVERITY_META[item.severity] ?? SEVERITY_META.info
                return (
                  <div key={`${item.cveId}-${idx}`} className="px-3.5 py-3 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${itemSev.text}`}>
                          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${itemSev.dot}`} />
                          {itemSev.label}
                        </span>
                        <a
                          href={`https://nvd.nist.gov/vuln/detail/${item.cveId}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-mono text-xs font-medium text-foreground transition-colors hover:text-[var(--cui-accent)] hover:underline"
                        >
                          {item.cveId}
                          <ExternalLink className="h-2.5 w-2.5 text-muted-foreground" />
                        </a>
                      </div>
                      {item.cvss && (
                        <span className="font-mono text-[11px] tabular-nums text-[var(--cui-text-tertiary)]">
                          {item.cvss}
                        </span>
                      )}
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground break-words">
                      {item.summary}
                    </p>
                  </div>
                )
              })}

              {parsedEvidence.notes.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs text-[var(--cui-text-tertiary)]">
                  <span>{parsedEvidence.notes.join(' · ')}</span>
                  {projectId && (
                    <Link
                      to={`/projects/${projectId}/sbom`}
                      className="font-medium text-[var(--cui-accent)] hover:underline"
                    >
                      Open in SBOM &amp; CVEs
                    </Link>
                  )}
                </div>
              )}
            </div>
          ) : (
            <pre className="max-h-80 overflow-y-auto overflow-x-hidden whitespace-pre-wrap break-words rounded-lg border border-border bg-[var(--cui-base-0)] p-3.5 font-mono text-xs leading-relaxed text-foreground/90">
              {finding.evidence}
            </pre>
          )
        ) : (
          <p className="text-xs text-muted-foreground">No evidence provided.</p>
        )}
      </div>

      {/* Edit actions */}
      {editing && (
        <div className="flex items-center gap-2 pt-1">
          <Button type="button" size="sm" onClick={() => void handleSaveEdit()} disabled={saving}>
            <Check className="h-3.5 w-3.5" />
            {saving ? 'Saving...' : 'Save changes'}
          </Button>
          <Button type="button" size="sm" variant="outline" onClick={handleCancelEdit} disabled={saving}>
            <X className="h-3.5 w-3.5" />
            Cancel
          </Button>
        </div>
      )}
    </div>
  )
}
