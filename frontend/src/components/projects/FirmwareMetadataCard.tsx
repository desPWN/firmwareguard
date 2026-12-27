import { useEffect, useState } from 'react'
import { ChevronRight, HardDrive } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { PixelLoader } from '@/components/ui/coderabbit-loader'
import { getFirmwareMetadata } from '@/api/firmware'
import { formatFileSize } from '@/utils/format'
import type { FirmwareMetadata } from '@/types'

interface Props {
  projectId: string
  firmwareId: string
}

export default function FirmwareMetadataCard({ projectId, firmwareId }: Props) {
  const requestKey = `${projectId}:${firmwareId}`
  const [state, setState] = useState<{
    key: string
    metadata: FirmwareMetadata | null
    error: string | null
  }>({ key: '', metadata: null, error: null })
  const [expanded, setExpanded] = useState(false)
  const [envExpanded, setEnvExpanded] = useState(false)

  useEffect(() => {
    let cancelled = false
    getFirmwareMetadata(projectId, firmwareId)
      .then((data) => {
        if (!cancelled) setState({ key: requestKey, metadata: data, error: null })
      })
      .catch((e) => {
        if (!cancelled) {
          setState({
            key: requestKey,
            metadata: null,
            error: e?.response?.data?.detail || e.message || 'Failed to load metadata',
          })
        }
      })
    return () => {
      cancelled = true
    }
  }, [projectId, firmwareId, requestKey])

  const loading = state.key !== requestKey
  const metadata = state.key === requestKey ? state.metadata : null
  const error = state.key === requestKey ? state.error : null

  if (loading) {
    return (
      <div className="rounded-xl border border-border bg-card px-5 py-3.5 text-muted-foreground">
        <PixelLoader size="xs" label="Loading image structure." className="text-xs" />
      </div>
    )
  }

  if (error || !metadata) return null

  const hasSections = metadata.sections.length > 0
  const hasUboot = !!metadata.uboot_header
  const hasEnv = Object.keys(metadata.uboot_env).length > 0
  const hasMtd = metadata.mtd_partitions.length > 0

  if (!hasSections && !hasUboot && !hasEnv && !hasMtd) return null

  const summaryBits: string[] = []
  if (hasSections) summaryBits.push(`${metadata.sections.length} sections`)
  if (hasUboot) summaryBits.push('U-Boot header')
  if (hasMtd) summaryBits.push(`${metadata.mtd_partitions.length} partitions`)

  return (
    <section className="rounded-xl border border-border bg-card overflow-hidden">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left transition-colors duration-100 hover:bg-[var(--cui-tint)]/55 cursor-pointer"
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <ChevronRight
            className={`h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-150 ${
              expanded ? 'rotate-90 text-foreground' : ''
            }`}
          />
          <HardDrive className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="text-sm font-semibold text-foreground">Image structure</span>
          {summaryBits.length > 0 && (
            <span className="hidden truncate text-xs text-muted-foreground sm:inline">
              · {summaryBits.join(' · ')}
            </span>
          )}
        </div>
        <span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground">
          {formatFileSize(metadata.file_size)}
        </span>
      </button>

      {expanded && (
        <div className="border-t border-border px-5 py-4 space-y-5">
          {hasSections && (
            <div>
              <h4 className="mb-2 text-xs font-medium text-muted-foreground">
                Sections ({metadata.sections.length})
              </h4>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-border text-left text-muted-foreground">
                      <th className="pb-2 pr-4 font-medium">Offset</th>
                      <th className="pb-2 pr-4 font-medium">Size</th>
                      <th className="pb-2 font-medium">Type</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {metadata.sections.map((s, i) => (
                      <tr key={i}>
                        <td className="py-2 pr-4 font-mono text-foreground/90">
                          0x{s.offset.toString(16).toUpperCase().padStart(8, '0')}
                        </td>
                        <td className="py-2 pr-4 tabular-nums text-muted-foreground">
                          {s.size != null ? formatFileSize(s.size) : '—'}
                        </td>
                        <td className="py-2">
                          <Badge variant="secondary">{s.type}</Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {hasUboot && metadata.uboot_header && (
            <div>
              <h4 className="mb-2 text-xs font-medium text-muted-foreground">U-Boot header</h4>
              <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">Name</dt>
                  <dd className="font-medium text-foreground">{metadata.uboot_header.name || '(empty)'}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">OS</dt>
                  <dd className="font-medium text-foreground">{metadata.uboot_header.os_type}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">Architecture</dt>
                  <dd className="font-medium text-foreground">{metadata.uboot_header.architecture}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">Compression</dt>
                  <dd className="font-medium text-foreground">{metadata.uboot_header.compression}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">Load address</dt>
                  <dd className="font-mono text-foreground">{metadata.uboot_header.load_address}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted-foreground">Entry point</dt>
                  <dd className="font-mono text-foreground">{metadata.uboot_header.entry_point}</dd>
                </div>
              </dl>
            </div>
          )}

          {hasEnv && (
            <div>
              <button
                type="button"
                onClick={() => setEnvExpanded((v) => !v)}
                className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
              >
                <ChevronRight className={`h-3.5 w-3.5 transition-transform ${envExpanded ? 'rotate-90' : ''}`} />
                U-Boot environment ({Object.keys(metadata.uboot_env).length} variables)
              </button>
              {envExpanded && (
                <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
                  {Object.entries(metadata.uboot_env)
                    .sort(([a], [b]) => a.localeCompare(b))
                    .map(([k, v]) => `${k}=${v}`)
                    .join('\n')}
                </pre>
              )}
            </div>
          )}

          {hasMtd && (
            <div>
              <h4 className="mb-2 text-xs font-medium text-muted-foreground">
                MTD partitions ({metadata.mtd_partitions.length})
              </h4>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-border text-left text-muted-foreground">
                      <th className="pb-2 pr-4 font-medium">Name</th>
                      <th className="pb-2 pr-4 font-medium">Offset</th>
                      <th className="pb-2 font-medium">Size</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {metadata.mtd_partitions.map((p, i) => (
                      <tr key={i}>
                        <td className="py-2 pr-4 font-medium text-foreground">{p.name}</td>
                        <td className="py-2 pr-4 font-mono text-muted-foreground">
                          {p.offset != null ? `0x${p.offset.toString(16).toUpperCase().padStart(8, '0')}` : 'auto'}
                        </td>
                        <td className="py-2 tabular-nums text-muted-foreground">
                          {p.size === 0 ? '(rest)' : formatFileSize(p.size)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
