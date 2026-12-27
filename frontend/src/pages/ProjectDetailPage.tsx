import { useEffect, useRef, useState } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import {
  Trash2,
  FolderSearch,
  FileText,
  AlertCircle,
  Plus,
  Tag,
  Download,
  Pencil,
  Check,
  X,
  Copy,
  GitCompareArrows,
  LockKeyhole,
  MoreHorizontal,
  ArrowUpRight,
} from 'lucide-react'
import { useProjectStore } from '@/stores/projectStore'
import { listFirmware, deleteFirmware, updateFirmware } from '@/api/firmware'
import { getBinaryHardening } from '@/api/analysis'
import { getSecretsHarvest } from '@/api/secrets'
import { getVulnerabilitySummary } from '@/api/sbom'
import { listFindings } from '@/api/findings'
import type {
  FirmwareDetail,
  FirmwareHardeningResponse,
  SecretsHarvestResponse,
  SbomSummary,
  Finding,
} from '@/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { PageLoadingSkeleton, PixelLoader } from '@/components/ui/coderabbit-loader'
import { formatFileSize, formatDate } from '@/utils/format'
import { copyToClipboard } from '@/utils/clipboard'
import FirmwareUpload from '@/components/projects/FirmwareUpload'
import FirmwareDecryptDialog from '@/components/projects/FirmwareDecryptDialog'
import FirmwareMetadataCard from '@/components/projects/FirmwareMetadataCard'
import DocumentsCard from '@/components/projects/DocumentsCard'
import McpConnectionCard from '@/components/projects/McpConnectionCard'
import { exportProject } from '@/api/exportImport'

interface PriorityItem {
  id: string
  severity: 'critical' | 'high' | 'medium'
  title: string
  detail: string
  location: string
  to: string
}

const SEV_DOT: Record<'critical' | 'high' | 'medium', string> = {
  critical: 'bg-rose-400/90',
  high: 'bg-[var(--cui-accent)]',
  medium: 'bg-amber-400/80',
}

const SEV_LABEL: Record<'critical' | 'high' | 'medium', string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
}

export default function ProjectDetailPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <ProjectDetailContent key={projectId} projectId={projectId} />
}

function ProjectDetailContent({ projectId }: { projectId: string | undefined }) {
  const navigate = useNavigate()
  const {
    currentProject: project,
    loading,
    unpacking,
    error: storeError,
    fetchProject,
    removeProject,
    unpackFirmware,
    clearCurrentProject,
  } = useProjectStore()

  const [firmwareList, setFirmwareList] = useState<FirmwareDetail[]>([])
  const [secretsData, setSecretsData] = useState<SecretsHarvestResponse | null>(null)
  const [hardeningData, setHardeningData] = useState<FirmwareHardeningResponse | null>(null)
  const [sbomSummary, setSbomSummary] = useState<SbomSummary | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [telemetryLoading, setTelemetryLoading] = useState(false)

  const [showUpload, setShowUpload] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [editingVersionLabel, setEditingVersionLabel] = useState<string | null>(null)
  const [versionLabelDraft, setVersionLabelDraft] = useState('')
  const [copiedSha, setCopiedSha] = useState<string | null>(null)
  const [decryptTarget, setDecryptTarget] = useState<{ id: string; filename: string } | null>(null)
  const versionInputRef = useRef<HTMLInputElement>(null)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    if (projectId) {
      void fetchProject(projectId)
      listFirmware(projectId)
        .then((list) => {
          if (!cancelled) setFirmwareList(list)
        })
        .catch(() => {})
    }
    return () => {
      cancelled = true
      clearCurrentProject()
    }
  }, [projectId, fetchProject, clearCurrentProject])

  useEffect(() => {
    if (!projectId || project?.status !== 'unpacking') return
    let cancelled = false
    const interval = setInterval(() => {
      void fetchProject(projectId, { silent: true })
      listFirmware(projectId)
        .then((list) => {
          if (!cancelled) setFirmwareList(list)
        })
        .catch(() => {})
    }, 2000)
    return () => {
      cancelled = true
      clearInterval(interval)
    }
  }, [projectId, project?.status, fetchProject])

  const hasUnpacked = firmwareList.some((fw) => fw.extracted_path)

  useEffect(() => {
    if (!projectId || !hasUnpacked) return
    let cancelled = false
    const startTimer = window.setTimeout(() => {
      if (!cancelled) setTelemetryLoading(true)
    }, 0)
    Promise.all([
      getSecretsHarvest(projectId).catch(() => null),
      getBinaryHardening(projectId).catch(() => null),
      getVulnerabilitySummary(projectId).catch(() => null),
      listFindings(projectId).catch(() => []),
    ])
      .then(([sec, hard, sbom, fnds]) => {
        if (cancelled) return
        setSecretsData(sec)
        setHardeningData(hard)
        setSbomSummary(sbom)
        setFindings(fnds)
      })
      .finally(() => {
        window.clearTimeout(startTimer)
        if (!cancelled) setTelemetryLoading(false)
      })
    return () => {
      cancelled = true
      window.clearTimeout(startTimer)
    }
  }, [projectId, hasUnpacked])

  if (loading && !project) {
    return <PageLoadingSkeleton label="Loading firmware target." />
  }

  if (!project) {
    return (
      <div className="mx-auto max-w-md py-12">
        <div
          role="alert"
          className="rounded-xl border border-destructive/35 bg-card p-6 space-y-4"
        >
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div className="space-y-1">
              <h1 className="text-sm font-semibold text-foreground">
                Failed to load project
              </h1>
              <p className="text-xs text-muted-foreground">
                {storeError || 'The requested firmware project could not be found.'}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {projectId && (
              <Button type="button" size="sm" onClick={() => void fetchProject(projectId)}>
                Retry
              </Button>
            )}
            <Button type="button" size="sm" variant="outline" asChild>
              <Link to="/projects">Back to projects</Link>
            </Button>
          </div>
        </div>
      </div>
    )
  }

  const firmware = project.firmware ?? []
  const status = project.status
  const unpackedCount = firmwareList.filter((fw) => fw.extracted_path).length
  const primaryFw = firmware[0]

  const handleDelete = async () => {
    if (!window.confirm('Delete this project and all its data? This cannot be undone.')) return
    setActionError(null)
    try {
      await removeProject(project.id)
      navigate('/projects')
    } catch (err) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        (err instanceof Error ? err.message : 'Failed to delete project')
      setActionError(msg)
    }
  }

  const handleUnpack = async (firmwareId: string) => {
    if (projectId) {
      setActionError(null)
      try {
        await unpackFirmware(projectId, firmwareId)
        listFirmware(projectId).then(setFirmwareList).catch(() => {})
      } catch (err) {
        const msg =
          (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
          (err instanceof Error ? err.message : 'Failed to start unpack')
        setActionError(msg)
      }
    }
  }

  const handleDeleteFirmware = async (firmwareId: string) => {
    if (!projectId) return
    if (!window.confirm('Delete this firmware version? This cannot be undone.')) return
    setActionError(null)
    try {
      await deleteFirmware(projectId, firmwareId)
      void fetchProject(projectId, { silent: true })
      listFirmware(projectId).then(setFirmwareList).catch(() => {})
    } catch (err) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        (err instanceof Error ? err.message : 'Failed to delete firmware')
      setActionError(msg)
    }
  }

  const handleExport = async () => {
    if (!projectId) return
    setExporting(true)
    setExportError(null)
    try {
      const blob = await exportProject(projectId)
      const safeName = project.name.replace(/\s+/g, '_').replace(/\//g, '_')
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${safeName}.firmwareguard`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Export failed')
    } finally {
      setExporting(false)
    }
  }

  const startEditingVersionLabel = (fwId: string, current: string | null) => {
    setEditingVersionLabel(fwId)
    setVersionLabelDraft(current ?? '')
    setTimeout(() => versionInputRef.current?.focus(), 0)
  }

  const saveVersionLabel = async (fwId: string) => {
    if (!projectId) return
    const label = versionLabelDraft.trim() || null
    try {
      await updateFirmware(projectId, fwId, { version_label: label })
      void fetchProject(projectId, { silent: true })
      listFirmware(projectId).then(setFirmwareList).catch(() => {})
    } catch {
      // ignore
    }
    setEditingVersionLabel(null)
  }

  const handleUploadComplete = () => {
    setShowUpload(false)
    if (projectId) {
      void fetchProject(projectId, { silent: true })
      listFirmware(projectId).then(setFirmwareList).catch(() => {})
    }
  }

  const copySha = async (sha: string) => {
    const ok = await copyToClipboard(sha)
    if (ok) {
      setCopiedSha(sha)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      copyTimerRef.current = setTimeout(() => setCopiedSha(null), 1800)
    }
  }

  const secSum = secretsData?.summary
  const exposedSecretsCount = secSum
    ? secSum.unencrypted_private_keys +
      secSum.cracked_accounts +
      secSum.empty_password_accounts +
      secSum.router_default_credentials +
      secSum.high_entropy_secrets
    : 0
  const hardSum = hardeningData?.summary
  const openFindingsCount = findings.filter((f) => f.status === 'open').length
  const criticalFindingsCount = findings.filter((f) => f.severity === 'critical').length
  const critCves = sbomSummary?.vulns_by_severity?.['critical'] ?? 0
  const highCves = sbomSummary?.vulns_by_severity?.['high'] ?? 0

  const priorityItems: PriorityItem[] = []
  if (secretsData) {
    for (const k of secretsData.private_keys) {
      if (!k.encrypted) {
        priorityItems.push({
          id: `pk-${k.path}-${k.line_number ?? 0}`,
          severity: 'critical',
          title: `Unencrypted ${k.key_type} private key`,
          detail: k.format,
          location: k.line_number ? `${k.path}:${k.line_number}` : k.path,
          to: `/projects/${project.id}/secrets`,
        })
      }
    }
    for (const a of secretsData.accounts) {
      if (a.cracked_password) {
        priorityItems.push({
          id: `acc-c-${a.username}`,
          severity: 'critical',
          title: `Cracked account: ${a.username}`,
          detail: `password "${a.cracked_password}" (${a.hash_type})`,
          location: `${a.source_file}:${a.line_number}`,
          to: `/projects/${project.id}/secrets`,
        })
      } else if (a.status === 'empty' && a.severity === 'critical') {
        priorityItems.push({
          id: `acc-e-${a.username}`,
          severity: 'critical',
          title: `Empty password: ${a.username}`,
          detail: a.shell || '/bin/sh',
          location: `${a.source_file}:${a.line_number}`,
          to: `/projects/${project.id}/secrets`,
        })
      }
    }
    for (const r of secretsData.router_credentials) {
      priorityItems.push({
        id: `rc-${r.service}-${r.matched_rule}-${r.line_number ?? 0}`,
        severity: r.severity === 'critical' ? 'critical' : 'high',
        title: `Default ${r.service.toUpperCase()} credential`,
        detail: r.username ? `${r.username} · ${r.matched_rule}` : r.matched_rule,
        location: r.line_number ? `${r.source_file}:${r.line_number}` : r.source_file,
        to: `/projects/${project.id}/secrets`,
      })
    }
    for (const g of secretsData.generic_secrets) {
      priorityItems.push({
        id: `gen-${g.path}-${g.line_number}`,
        severity: g.severity === 'critical' ? 'critical' : g.severity === 'high' ? 'high' : 'medium',
        title: `Hardcoded ${g.category.replace(/_/g, ' ')}`,
        detail: `${g.entropy.toFixed(1)} bits entropy`,
        location: `${g.path}:${g.line_number}`,
        to: `/projects/${project.id}/secrets`,
      })
    }
  }
  const topPriority = priorityItems.slice(0, 5)

  const summaryCells = [
    {
      label: 'Exposed secrets',
      value: secSum ? String(exposedSecretsCount) : telemetryLoading ? '—' : '0',
      meta: secSum
        ? `${secSum.cracked_accounts} cracked · ${secSum.empty_password_accounts} empty`
        : 'Scanning rootfs',
      dot:
        secSum && (secSum.unencrypted_private_keys > 0 || secSum.cracked_accounts > 0)
          ? 'bg-rose-400/80'
          : exposedSecretsCount > 0
            ? 'bg-[var(--cui-accent)]'
            : 'bg-emerald-400/80',
      to: `/projects/${project.id}/secrets`,
    },
    {
      label: 'Open CVEs',
      value: sbomSummary ? String(sbomSummary.open_count) : telemetryLoading ? '—' : '0',
      meta:
        sbomSummary && sbomSummary.total_components > 0
          ? `${critCves} critical · ${highCves} high`
          : 'Run SBOM scan',
      dot:
        critCves > 0
          ? 'bg-rose-400/80'
          : highCves > 0
            ? 'bg-[var(--cui-accent)]'
            : 'bg-[#52565e]',
      to: `/projects/${project.id}/sbom`,
    },
    {
      label: 'Hardening score',
      value: hardSum ? `${hardSum.average_score.toFixed(1)} / 5` : telemetryLoading ? '—' : '—',
      meta: hardSum
        ? `${hardSum.total_binaries} ELFs · ${hardSum.pie_percentage}% PIE`
        : 'Auditing binaries',
      dot: !hardSum
        ? 'bg-[#52565e]'
        : hardSum.average_score >= 3.5
          ? 'bg-emerald-400/80'
          : hardSum.average_score >= 2.0
            ? 'bg-[var(--cui-accent)]'
            : 'bg-rose-400/80',
      to: `/projects/${project.id}/hardening`,
    },
    {
      label: 'Tracked findings',
      value: String(findings.length),
      meta:
        findings.length > 0
          ? `${criticalFindingsCount} critical · ${openFindingsCount} open`
          : 'No findings yet',
      dot:
        criticalFindingsCount > 0
          ? 'bg-rose-400/80'
          : openFindingsCount > 0
            ? 'bg-[var(--cui-accent)]'
            : 'bg-[#52565e]',
      to: `/projects/${project.id}/findings`,
    },
  ]

  return (
    <div className="w-full space-y-6">
      {/* Calm Page Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground truncate">
            {project.name}
          </h1>
          <p className="text-xs text-muted-foreground truncate">
            {primaryFw ? (
              <>
                <span className="font-mono text-foreground/80">{primaryFw.original_filename}</span>
                {primaryFw.architecture ? ` · ${primaryFw.architecture}` : ''}
                {primaryFw.endianness ? ` (${primaryFw.endianness})` : ''}
                {primaryFw.file_size != null ? ` · ${formatFileSize(primaryFw.file_size)}` : ''}
                {' · '}
              </>
            ) : null}
            {status !== 'ready' ? `${status} · ` : ''}
            Created {formatDate(project.created_at)}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {hasUnpacked && (
            <Button size="sm" asChild>
              <Link to={`/projects/${project.id}/explore`}>
                <FolderSearch className="h-3.5 w-3.5" />
                Explore Files
              </Link>
            </Button>
          )}
          <Button type="button" variant="outline" size="sm" onClick={() => setShowUpload((v) => !v)}>
            <Plus className="h-3.5 w-3.5" />
            Upload
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="outline" size="icon-sm" aria-label="Project actions">
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {unpackedCount >= 2 && (
                <DropdownMenuItem onClick={() => navigate(`/projects/${project.id}/compare`)}>
                  <GitCompareArrows className="h-3.5 w-3.5" />
                  Compare versions
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onClick={handleExport} disabled={exporting}>
                <Download className="h-3.5 w-3.5" />
                {exporting ? 'Exporting...' : 'Export archive'}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onClick={handleDelete}>
                <Trash2 className="h-3.5 w-3.5" />
                Delete project
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {exportError && (
        <div
          role="alert"
          className="rounded-lg border border-destructive/35 bg-destructive/10 px-3.5 py-2.5 text-xs text-red-300"
        >
          Export failed: {exportError}
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="rounded-lg border border-destructive/35 bg-destructive/10 px-3.5 py-2.5 text-xs text-red-300"
        >
          {actionError}
        </div>
      )}

      {/* Upload Dropzone */}
      {(showUpload || (status === 'created' && firmware.length === 0)) && (
        <div className="rounded-xl border border-border bg-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-foreground">Upload firmware image</h2>
            {firmware.length > 0 && (
              <Button type="button" variant="ghost" size="icon-xs" onClick={() => setShowUpload(false)}>
                <X className="h-3.5 w-3.5" />
              </Button>
            )}
          </div>
          <FirmwareUpload
            projectId={project.id}
            onComplete={handleUploadComplete}
            showVersionLabel
          />
        </div>
      )}

      {/* Unified Calm Summary Strip (Neutral White Figures, Subtle Indicator Dots) */}
      {hasUnpacked && (
        <div className="grid grid-cols-2 divide-y divide-border overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          {summaryCells.map((cell) => (
            <button
              key={cell.label}
              type="button"
              onClick={() => navigate(cell.to)}
              className="group flex flex-col justify-between gap-2 px-5 py-4 text-left transition-colors duration-100 hover:bg-[var(--cui-tint)]/65 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-muted-foreground">{cell.label}</span>
                <span className={`h-1.5 w-1.5 rounded-full ${cell.dot}`} />
              </div>
              <div className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                {cell.value}
              </div>
              <div className="truncate text-xs text-[var(--cui-text-tertiary)]">{cell.meta}</div>
            </button>
          ))}
        </div>
      )}

      {/* Calm 2-Column Main Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        {/* Left Column (8/12): Priority Risks + Firmware Images + Collapsible Structure */}
        <div className="space-y-6 lg:col-span-8 min-w-0">
          {/* Priority Risks */}
          {hasUnpacked && (
            <section className="rounded-xl border border-border bg-card overflow-hidden">
              <div className="flex items-center justify-between gap-3 px-5 py-4">
                <div>
                  <h2 className="text-sm font-semibold text-foreground">Priority risks</h2>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    Highest-severity credentials and keys found in the extracted filesystem
                  </p>
                </div>
                <Link
                  to={`/projects/${project.id}/secrets`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground shrink-0"
                >
                  View all
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              {telemetryLoading && !secretsData ? (
                <div className="border-t border-border px-5 py-6">
                  <PixelLoader size="xs" label="Scanning credentials and keys." className="text-xs text-muted-foreground" />
                </div>
              ) : topPriority.length === 0 ? (
                <div className="border-t border-border px-5 py-5 text-xs text-muted-foreground">
                  No exposed private keys, cracked accounts, or default credentials found.
                </div>
              ) : (
                <div className="border-t border-border divide-y divide-border/70">
                  {topPriority.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => navigate(item.to)}
                      className="flex w-full items-center justify-between gap-4 px-5 py-3 text-left transition-colors duration-100 hover:bg-[var(--cui-tint)]/55 cursor-pointer"
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <span
                          className={`h-1.5 w-1.5 shrink-0 rounded-full ${SEV_DOT[item.severity]}`}
                          title={SEV_LABEL[item.severity]}
                        />
                        <div className="min-w-0">
                          <div className="truncate text-[13px] font-medium text-foreground">
                            {item.title}
                          </div>
                          <div className="truncate text-xs text-muted-foreground">
                            {item.detail}
                          </div>
                        </div>
                      </div>
                      <span className="shrink-0 font-mono text-xs text-[var(--cui-text-tertiary)]">
                        {item.location}
                      </span>
                    </button>
                  ))}
                  {priorityItems.length > topPriority.length && (
                    <div className="flex items-center justify-between px-5 py-2.5 text-xs text-muted-foreground">
                      <span>+{priorityItems.length - topPriority.length} more exposed items</span>
                      <Link
                        to={`/projects/${project.id}/secrets`}
                        className="font-medium text-[var(--cui-accent)] hover:underline"
                      >
                        Inspect all {priorityItems.length}
                      </Link>
                    </div>
                  )}
                </div>
              )}
            </section>
          )}

          {/* Firmware Images */}
          {firmware.length > 0 && (
            <section className="rounded-xl border border-border bg-card overflow-hidden">
              <div className="flex items-center justify-between gap-3 px-5 py-4">
                <h2 className="text-sm font-semibold text-foreground">
                  Firmware images <span className="font-normal text-muted-foreground">({firmware.length})</span>
                </h2>
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => setShowUpload((v) => !v)}
                >
                  <Plus className="h-3 w-3" />
                  Add version
                </Button>
              </div>

              <div className="border-t border-border divide-y divide-border/70">
                {firmware.map((fw) => {
                  const fwDetail = firmwareList.find((f) => f.id === fw.id)
                  const isUnpacked = Boolean(fwDetail?.extracted_path)
                  const hasError = Boolean(fwDetail?.unpack_log && !isUnpacked && status === 'error')

                  return (
                    <div key={fw.id} className="px-5 py-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <FileText className="h-4 w-4 shrink-0 text-muted-foreground" />
                            <span className="font-mono text-xs font-medium text-foreground break-all">
                              {fw.original_filename}
                            </span>

                            {editingVersionLabel === fw.id ? (
                              <span className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                                <Input
                                  ref={versionInputRef}
                                  value={versionLabelDraft}
                                  onChange={(e) => setVersionLabelDraft(e.target.value)}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter') saveVersionLabel(fw.id)
                                    if (e.key === 'Escape') setEditingVersionLabel(null)
                                  }}
                                  placeholder="v1.0.3"
                                  className="h-6 w-28 text-xs"
                                />
                                <Button type="button" size="icon-xs" variant="ghost" onClick={() => saveVersionLabel(fw.id)}>
                                  <Check className="h-3 w-3" />
                                </Button>
                                <Button type="button" size="icon-xs" variant="ghost" onClick={() => setEditingVersionLabel(null)}>
                                  <X className="h-3 w-3" />
                                </Button>
                              </span>
                            ) : fw.version_label ? (
                              <Badge
                                variant="secondary"
                                className="cursor-pointer hover:border-white/20"
                                onClick={() => startEditingVersionLabel(fw.id, fw.version_label ?? null)}
                              >
                                <Tag className="h-3 w-3" />
                                {fw.version_label}
                                <Pencil className="ml-0.5 h-2.5 w-2.5 opacity-60" />
                              </Badge>
                            ) : (
                              <button
                                type="button"
                                className="inline-flex items-center gap-1 text-[11px] text-[var(--cui-text-tertiary)] transition-colors hover:text-foreground cursor-pointer"
                                onClick={() => startEditingVersionLabel(fw.id, null)}
                              >
                                <Tag className="h-3 w-3" />
                                Add tag
                              </button>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                            <span className="tabular-nums">
                              {fw.file_size != null ? formatFileSize(fw.file_size) : 'Unknown size'}
                            </span>
                            <span>·</span>
                            <span>
                              {fw.architecture
                                ? `${fw.architecture}${fw.endianness ? ` (${fw.endianness})` : ''}`
                                : 'Detecting arch'}
                            </span>
                            <span>·</span>
                            <button
                              type="button"
                              onClick={() => copySha(fw.sha256)}
                              className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--cui-text-tertiary)] transition-colors hover:text-foreground cursor-pointer"
                              title={`Copy SHA-256: ${fw.sha256}`}
                            >
                              <span>{fw.sha256.slice(0, 12)}</span>
                              {copiedSha === fw.sha256 ? (
                                <Check className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5">
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() =>
                              setDecryptTarget({
                                id: fw.id,
                                filename: fw.original_filename ?? 'firmware.bin',
                              })
                            }
                          >
                            <LockKeyhole className="h-3 w-3" />
                            Decrypt
                          </Button>
                          {!isUnpacked && !hasError && (
                            <Button type="button" size="xs" onClick={() => handleUnpack(fw.id)} disabled={unpacking}>
                              {unpacking && <PixelLoader size="xs" />}
                              Unpack
                            </Button>
                          )}
                          <Button
                            type="button"
                            size="icon-xs"
                            variant="ghost"
                            className="text-[var(--cui-text-tertiary)] hover:text-red-400"
                            aria-label="Delete firmware image"
                            onClick={() => handleDeleteFirmware(fw.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>

                      {hasError && fwDetail?.unpack_log && (
                        <div className="rounded-lg border border-destructive/35 bg-destructive/10 p-3 space-y-2">
                          <div className="flex items-center gap-2 text-xs font-medium text-red-300">
                            <AlertCircle className="h-3.5 w-3.5" />
                            Unpacking failed
                          </div>
                          <pre className="max-h-32 overflow-auto rounded-md bg-background p-2.5 font-mono text-xs text-muted-foreground">
                            {fwDetail.unpack_log}
                          </pre>
                          <div className="flex flex-wrap items-center gap-2">
                            <Button
                              type="button"
                              size="xs"
                              variant="outline"
                              onClick={() => handleUnpack(fw.id)}
                              disabled={unpacking}
                            >
                              {unpacking && <PixelLoader size="xs" />}
                              Retry unpack
                            </Button>
                            <Button
                              type="button"
                              size="xs"
                              onClick={() =>
                                setDecryptTarget({
                                  id: fw.id,
                                  filename: fw.original_filename ?? 'firmware.bin',
                                })
                              }
                            >
                              <LockKeyhole className="h-3 w-3" />
                              Inspect entropy / decrypt
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </section>
          )}

          {/* Collapsible Firmware Structure */}
          {firmwareList
            .filter((fw) => fw.extracted_path)
            .map((fw) => (
              <FirmwareMetadataCard key={fw.id} projectId={project.id} firmwareId={fw.id} />
            ))}
        </div>

        {/* Right Column (4/12): Calm Hardening Bars + Documents + Compact MCP */}
        <div className="space-y-6 lg:col-span-4 min-w-0">
          {hasUnpacked && hardSum && hardSum.total_binaries > 0 && (
            <section className="rounded-xl border border-border bg-card p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-foreground">Binary hardening</h2>
                <Link
                  to={`/projects/${project.id}/hardening`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  Matrix
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              <div className="space-y-3.5">
                {[
                  {
                    label: 'NX stack',
                    pct: hardSum.nx_percentage,
                    count: `${hardSum.nx_count}/${hardSum.total_binaries}`,
                  },
                  {
                    label: 'Stack canaries',
                    pct: hardSum.canary_percentage,
                    count: `${hardSum.canary_count}/${hardSum.total_binaries}`,
                  },
                  {
                    label: 'PIE / ASLR',
                    pct: hardSum.pie_percentage,
                    count: `${hardSum.pie_count}/${hardSum.total_binaries}`,
                  },
                  {
                    label: 'Full RELRO',
                    pct: hardSum.full_relro_percentage,
                    count: `${hardSum.full_relro_count}/${hardSum.total_binaries}`,
                  },
                ].map((m) => (
                  <div key={m.label} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-foreground/90">{m.label}</span>
                      <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                        {m.count} · {Math.round(m.pct)}%
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--cui-tint)]">
                      <div
                        className={`h-full rounded-full transition-[width] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)] ${
                          m.pct >= 70
                            ? 'bg-emerald-400/80'
                            : m.pct >= 40
                              ? 'bg-[var(--cui-accent)]'
                              : 'bg-white/35'
                        }`}
                        style={{ width: `${Math.max(m.pct > 0 ? 3 : 0, Math.min(100, m.pct))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          <DocumentsCard projectId={project.id} />

          {hasUnpacked && <McpConnectionCard projectId={project.id} />}
        </div>
      </div>

      {decryptTarget && (
        <FirmwareDecryptDialog
          open={true}
          onOpenChange={(open) => {
            if (!open) setDecryptTarget(null)
          }}
          projectId={project.id}
          firmwareId={decryptTarget.id}
          filename={decryptTarget.filename}
          onDecrypted={() => {
            void fetchProject(project.id, { silent: true })
            listFirmware(project.id).then(setFirmwareList).catch(() => {})
          }}
        />
      )}
    </div>
  )
}
