import { Button } from '@/components/ui/button'
import { DotMatrixEmpty } from '@/components/ui/coderabbit-loader'
import type { Finding, Severity, FindingStatus, FindingSource } from '@/types'
import { formatDate } from '@/utils/format'

const SEVERITY_DOT: Record<Severity, string> = {
  critical: 'bg-rose-400/90',
  high: 'bg-[var(--cui-accent)]',
  medium: 'bg-amber-400/85',
  low: 'bg-sky-400/80',
  info: 'bg-[#52565e]',
}

const STATUS_LABEL: Record<FindingStatus, { label: string; tone: string }> = {
  open: { label: 'Open', tone: 'text-muted-foreground' },
  confirmed: { label: 'Confirmed', tone: 'text-rose-300/90' },
  false_positive: { label: 'False positive', tone: 'text-[var(--cui-text-tertiary)]' },
  fixed: { label: 'Fixed', tone: 'text-emerald-400/90' },
}

const SOURCE_LABEL: Record<FindingSource, string> = {
  manual: 'Manual',
  ai_discovered: 'AI',
  sbom_scan: 'SBOM scan',
  fuzzing: 'Fuzzing',
  security_review: 'Review',
  secrets_harvester: 'Secrets',
}

interface FindingsListProps {
  findings: Finding[]
  selectedId: string | null
  onSelect: (finding: Finding) => void
  hasFilters: boolean
  onClearFilters: () => void
}

export default function FindingsList({
  findings,
  selectedId,
  onSelect,
  hasFilters,
  onClearFilters,
}: FindingsListProps) {
  if (findings.length === 0) {
    return (
      <div className="p-8">
        <DotMatrixEmpty
          title="No matching findings"
          description="Try clearing the search query or filters."
          action={
            hasFilters ? (
              <Button type="button" variant="outline" size="sm" onClick={onClearFilters}>
                Clear filters
              </Button>
            ) : undefined
          }
        />
      </div>
    )
  }

  return (
    <div className="divide-y divide-border/70">
      {findings.map((f) => {
        const isSelected = selectedId === f.id
        const statusMeta = STATUS_LABEL[f.status] ?? STATUS_LABEL.open
        const sourceText =
          f.source && f.source !== 'manual'
            ? SOURCE_LABEL[f.source as FindingSource] ?? f.source
            : null

        return (
          <button
            key={f.id}
            type="button"
            onClick={() => onSelect(f)}
            className={`flex w-full items-start gap-3 px-4 py-3.5 text-left transition-colors duration-100 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--cui-accent)]/50 ${
              isSelected ? 'bg-[var(--cui-tint)]' : 'hover:bg-[var(--cui-tint)]/50'
            }`}
          >
            <span
              className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${SEVERITY_DOT[f.severity]}`}
              title={f.severity}
            />
            <div className="min-w-0 flex-1 space-y-1">
              <div className="line-clamp-2 text-[13px] font-medium leading-snug text-foreground">
                {f.title}
              </div>
              <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-[var(--cui-text-tertiary)]">
                {f.file_path && (
                  <>
                    <span className="max-w-[180px] xl:max-w-[280px] truncate font-mono text-muted-foreground">
                      {f.file_path}
                    </span>
                    <span>·</span>
                  </>
                )}
                <span className={statusMeta.tone}>{statusMeta.label}</span>
                {sourceText && (
                  <>
                    <span>·</span>
                    <span>{sourceText}</span>
                  </>
                )}
                <span>·</span>
                <span className="shrink-0">{formatDate(f.created_at)}</span>
              </div>
            </div>
          </button>
        )
      })}
    </div>
  )
}
