import { useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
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
  const [showAllCves, setShowAllCves] = useState(false)

  const sevMeta = SEVERITY_META[finding.severity] ?? SEVERITY_META.info
  const srcConfig = finding.source
    ? SOURCE_CONFIG[finding.source as FindingSource] ?? {
        icon: ShieldAlert,
        label: finding.source,
      }
    : null
  const SrcIcon = srcConfig?.icon

  const handleStatusChange = async (status: FindingStatus) => {
    await onUpdate(finding.id, { status })
  }

  const handleSaveEdit = async () => {
    await onUpdate(finding.id, {
      description: editDesc || undefined,
      evidence: editEvidence || undefined,
    })
    setEditing(false)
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
            onClick={() => {
              if (window.confirm('Delete this finding?')) onDelete(finding.id)
            }}
            title="Delete finding"
            aria-label="Delete finding"
            className="text-muted-foreground hover:text-rose-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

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
      <div className="space-y-1.5">
        <h3 className="text-xs font-medium text-[var(--cui-text-tertiary)]">Evidence</h3>
        {editing ? (
          <textarea
            value={editEvidence}
            onChange={(e) => setEditEvidence(e.target.value)}
            rows={8}
            className="w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        ) : finding.evidence ? (
          <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-[var(--cui-base-0)] p-3.5 font-mono text-xs leading-relaxed text-foreground/90">
            {finding.evidence}
          </pre>
        ) : (
          <p className="text-xs text-muted-foreground">No evidence provided.</p>
        )}
      </div>

      {/* Edit actions */}
      {editing && (
        <div className="flex items-center gap-2 pt-1">
          <Button type="button" size="sm" onClick={handleSaveEdit}>
            <Check className="h-3.5 w-3.5" />
            Save changes
          </Button>
          <Button type="button" size="sm" variant="outline" onClick={handleCancelEdit}>
            <X className="h-3.5 w-3.5" />
            Cancel
          </Button>
        </div>
      )}
    </div>
  )
}
