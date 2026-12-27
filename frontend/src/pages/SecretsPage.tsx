import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import {
  RefreshCw,
  Search,
  Eye,
  EyeOff,
  Copy,
  Check,
  Download,
  AlertTriangle,
  Lock,
  Unlock,
  ExternalLink,
  X,
  FolderOpen,
} from 'lucide-react'
import {
  DotMatrixEmpty,
  PageLoadingSkeleton,
  TabPanelTransition,
} from '@/components/ui/coderabbit-loader'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { getSecretsHarvest, exportSecretsToFindings } from '@/api/secrets'
import { listFirmware } from '@/api/firmware'
import { copyToClipboard as copyTextToClipboard } from '@/utils/clipboard'
import type {
  CertificateFinding,
  FirmwareDetail,
  SecretsHarvestResponse,
  SecretSeverity,
} from '@/types'

const SEVERITY_RANK: Record<SecretSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
}

const SEVERITY_META: Record<SecretSeverity, { dot: string; text: string; label: string }> = {
  critical: { dot: 'bg-rose-400/90', text: 'text-rose-300/95', label: 'Critical' },
  high: { dot: 'bg-[var(--cui-accent)]', text: 'text-orange-300/90', label: 'High' },
  medium: { dot: 'bg-amber-400/85', text: 'text-amber-200/90', label: 'Medium' },
  low: { dot: 'bg-sky-400/80', text: 'text-sky-300/85', label: 'Low' },
  info: { dot: 'bg-[#52565e]', text: 'text-muted-foreground', label: 'Info' },
}

const CATEGORY_LABELS: Record<string, string> = {
  aws_access_key: 'AWS Access Key',
  github_token: 'GitHub Token',
  google_api_key: 'Google API Key',
  slack_token: 'Slack Token',
  stripe_live_key: 'Stripe Live Key',
  bearer_token: 'Bearer Token',
  jwt_token: 'JWT Token',
  wpa_passphrase: 'WPA Passphrase',
  api_key: 'API Key',
  api_secret: 'API Secret',
  secret_key: 'Secret Key',
  auth_token: 'Auth Token',
  access_token: 'Access Token',
  private_token: 'Private Token',
  client_secret: 'Client Secret',
  db_password: 'DB Password',
  master_key: 'Master Key',
}

type TabType = 'keys_certs' | 'accounts' | 'router_creds' | 'generic'

function formatCategory(cat: string): string {
  if (CATEGORY_LABELS[cat]) return CATEGORY_LABELS[cat]
  return cat
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
}

function getCertificateSeverity(cert: CertificateFinding): SecretSeverity {
  if (!cert.issues || cert.issues.length === 0) return 'info'
  return cert.issues.reduce<SecretSeverity>((highest, issue) => {
    return SEVERITY_RANK[issue.severity] > SEVERITY_RANK[highest] ? issue.severity : highest
  }, 'info')
}

function pickInitialTab(res: SecretsHarvestResponse): TabType {
  const candidates: Array<{ tab: TabType; count: number; critical: number }> = [
    {
      tab: 'accounts',
      count: res.accounts.length,
      critical: res.accounts.filter((a) => a.severity === 'critical').length,
    },
    {
      tab: 'router_creds',
      count: res.router_credentials.length,
      critical: res.router_credentials.filter((r) => r.severity === 'critical').length,
    },
    {
      tab: 'keys_certs',
      count: res.private_keys.length + res.certificates.length,
      critical:
        res.private_keys.filter((k) => k.severity === 'critical').length +
        res.certificates.filter((c) => getCertificateSeverity(c) === 'critical').length,
    },
    {
      tab: 'generic',
      count: res.generic_secrets.length,
      critical: res.generic_secrets.filter((g) => g.severity === 'critical').length,
    },
  ]

  const withCritical = candidates.find((c) => c.critical > 0)
  if (withCritical) return withCritical.tab
  const withAny = candidates.find((c) => c.count > 0)
  return withAny ? withAny.tab : 'accounts'
}

function SeverityIndicator({ severity }: { severity: SecretSeverity }) {
  const meta = SEVERITY_META[severity] ?? SEVERITY_META.info
  return (
    <span className={`inline-flex items-center gap-2 text-xs font-medium ${meta.text}`}>
      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${meta.dot}`} />
      {meta.label}
    </span>
  )
}

export default function SecretsPage() {
  const { projectId } = useParams<{ projectId: string }>()
  return <SecretsPageContent key={projectId} projectId={projectId} />
}

function SecretsPageContent({ projectId }: { projectId: string | undefined }) {
  const [data, setData] = useState<SecretsHarvestResponse | null>(null)
  const [firmwareList, setFirmwareList] = useState<FirmwareDetail[]>([])
  const [selectedFirmwareId, setSelectedFirmwareId] = useState<string | undefined>()
  const [firmwareResolved, setFirmwareResolved] = useState(false)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportMessage, setExportMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const [activeTab, setActiveTab] = useState<TabType>('accounts')
  const userPickedTabRef = useRef(false)
  const [searchQuery, setSearchQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState<string>('all')
  const [showSensitive, setShowSensitive] = useState(false)
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({})
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const exportTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      if (exportTimerRef.current) clearTimeout(exportTimerRef.current)
    }
  }, [])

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
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to list firmware')
        }
      })
      .finally(() => {
        if (!cancelled) setFirmwareResolved(true)
      })
    return () => {
      cancelled = true
    }
  }, [projectId])

  const fetchData = useCallback(
    async (refresh = false, isCancelled?: () => boolean) => {
      if (!projectId) return
      try {
        if (refresh) setRefreshing(true)
        else setLoading(true)
        setError(null)
        const res = await getSecretsHarvest(projectId, selectedFirmwareId, refresh)
        if (isCancelled?.()) return
        setData(res)
        if (!userPickedTabRef.current) {
          setActiveTab(pickInitialTab(res))
        }
      } catch (err) {
        if (isCancelled?.()) return
        const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail
        setError(detail || (err instanceof Error ? err.message : 'Failed to load secrets findings'))
      } finally {
        if (!isCancelled?.()) {
          setLoading(false)
          setRefreshing(false)
        }
      }
    },
    [projectId, selectedFirmwareId],
  )

  useEffect(() => {
    if (!firmwareResolved) return
    let cancelled = false
    void fetchData(false, () => cancelled)
    return () => {
      cancelled = true
    }
  }, [firmwareResolved, fetchData])

  const handleSelectTab = (tab: TabType) => {
    userPickedTabRef.current = true
    setActiveTab(tab)
  }

  const handleFirmwareChange = (fwId: string) => {
    userPickedTabRef.current = false
    setRevealedIds({})
    setSelectedFirmwareId(fwId)
  }

  const toggleRowReveal = (rowId: string) => {
    setRevealedIds((prev) => ({ ...prev, [rowId]: !prev[rowId] }))
  }

  const isValueVisible = (rowId: string) => showSensitive || Boolean(revealedIds[rowId])

  const clearFilters = () => {
    setSearchQuery('')
    setSeverityFilter('all')
  }

  const hasActiveFilters = searchQuery.trim().length > 0 || severityFilter !== 'all'

  const handleExportFindings = async () => {
    if (!projectId) return
    try {
      setExporting(true)
      setExportMessage(null)
      const res = await exportSecretsToFindings(projectId, selectedFirmwareId, 'medium')
      if (res.created_count === 0 && res.skipped_count > 0) {
        setExportMessage(
          `All ${res.skipped_count} findings are already tracked in project Findings.`,
        )
      } else {
        setExportMessage(
          `Exported ${res.created_count} new findings (${res.skipped_count} duplicates skipped).`,
        )
      }
      if (exportTimerRef.current) clearTimeout(exportTimerRef.current)
      exportTimerRef.current = setTimeout(() => setExportMessage(null), 10000)
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail
      setExportMessage(detail || (err instanceof Error ? err.message : 'Failed to export findings'))
    } finally {
      setExporting(false)
    }
  }

  const copyToClipboard = async (text: string, id: string) => {
    const ok = await copyTextToClipboard(text)
    if (ok) {
      setCopiedId(id)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      copyTimerRef.current = setTimeout(() => setCopiedId(null), 2000)
    }
  }

  const filteredKeys = useMemo(() => {
    if (!data) return []
    const q = searchQuery.trim().toLowerCase()
    return data.private_keys.filter((k) => {
      if (severityFilter !== 'all' && k.severity !== severityFilter) return false
      if (!q) return true
      return k.path.toLowerCase().includes(q) || k.key_type.toLowerCase().includes(q)
    })
  }, [data, severityFilter, searchQuery])

  const filteredCerts = useMemo(() => {
    if (!data) return []
    const q = searchQuery.trim().toLowerCase()
    return data.certificates.filter((c) => {
      if (severityFilter !== 'all' && getCertificateSeverity(c) !== severityFilter) return false
      if (!q) return true
      return (
        c.path.toLowerCase().includes(q) ||
        c.subject.toLowerCase().includes(q) ||
        c.issuer.toLowerCase().includes(q)
      )
    })
  }, [data, severityFilter, searchQuery])

  const filteredAccounts = useMemo(() => {
    if (!data) return []
    const q = searchQuery.trim().toLowerCase()
    return data.accounts.filter((a) => {
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false
      if (!q) return true
      return (
        a.username.toLowerCase().includes(q) ||
        a.source_file.toLowerCase().includes(q) ||
        (a.shell && a.shell.toLowerCase().includes(q)) ||
        (a.cracked_password && a.cracked_password.toLowerCase().includes(q))
      )
    })
  }, [data, severityFilter, searchQuery])

  const filteredRouterCreds = useMemo(() => {
    if (!data) return []
    const q = searchQuery.trim().toLowerCase()
    return data.router_credentials.filter((r) => {
      if (severityFilter !== 'all' && r.severity !== severityFilter) return false
      if (!q) return true
      return (
        r.service.toLowerCase().includes(q) ||
        r.source_file.toLowerCase().includes(q) ||
        (r.username && r.username.toLowerCase().includes(q)) ||
        r.matched_rule.toLowerCase().includes(q) ||
        (showSensitive && r.password ? r.password.toLowerCase().includes(q) : false)
      )
    })
  }, [data, severityFilter, searchQuery, showSensitive])

  const filteredGenericSecrets = useMemo(() => {
    if (!data) return []
    const q = searchQuery.trim().toLowerCase()
    return data.generic_secrets.filter((g) => {
      if (severityFilter !== 'all' && g.severity !== severityFilter) return false
      if (!q) return true
      return (
        g.path.toLowerCase().includes(q) ||
        g.category.toLowerCase().includes(q) ||
        formatCategory(g.category).toLowerCase().includes(q) ||
        (showSensitive && g.match_text.toLowerCase().includes(q))
      )
    })
  }, [data, severityFilter, searchQuery, showSensitive])

  if (loading) {
    return <PageLoadingSkeleton label="Scanning firmware secrets." />
  }

  const vulnerableAccountCount = data
    ? data.summary.empty_password_accounts + data.summary.cracked_accounts
    : 0
  const keyCertTotal = data ? data.private_keys.length + data.certificates.length : 0
  const genericCount = data ? data.generic_secrets.length : 0

  const summaryCells = data
    ? [
        {
          label: 'Total findings',
          value: String(data.summary.total_findings),
          meta: `${data.summary.critical_count} critical · ${data.summary.high_count} high`,
          dot:
            data.summary.critical_count > 0
              ? 'bg-rose-400/80'
              : data.summary.high_count > 0
                ? 'bg-[var(--cui-accent)]'
                : 'bg-emerald-400/80',
          active: false,
          onClick: undefined as (() => void) | undefined,
          spanClass: '',
        },
        {
          label: 'Vulnerable accounts',
          value: String(vulnerableAccountCount),
          meta: `${data.summary.cracked_accounts} cracked · ${data.summary.empty_password_accounts} empty`,
          dot: vulnerableAccountCount > 0 ? 'bg-rose-400/80' : 'bg-emerald-400/80',
          active: activeTab === 'accounts',
          onClick: () => handleSelectTab('accounts'),
          spanClass: '',
        },
        {
          label: 'Router defaults',
          value: String(data.summary.router_default_credentials),
          meta: 'NVRAM, web, FTP, Wi-Fi',
          dot: data.summary.router_default_credentials > 0 ? 'bg-[var(--cui-accent)]' : 'bg-[#52565e]',
          active: activeTab === 'router_creds',
          onClick: () => handleSelectTab('router_creds'),
          spanClass: '',
        },
        {
          label: 'Keys & certs',
          value: String(keyCertTotal),
          meta: `${data.summary.unencrypted_private_keys} exposed · ${data.summary.expired_certificates} expired`,
          dot:
            data.summary.unencrypted_private_keys > 0
              ? 'bg-rose-400/80'
              : data.summary.expired_certificates > 0
                ? 'bg-amber-400/80'
                : 'bg-[#52565e]',
          active: activeTab === 'keys_certs',
          onClick: () => handleSelectTab('keys_certs'),
          spanClass: '',
        },
        {
          label: 'Tokens & secrets',
          value: String(genericCount),
          meta: 'API keys & high-entropy',
          dot: genericCount > 0 ? 'bg-amber-400/80' : 'bg-[#52565e]',
          active: activeTab === 'generic',
          onClick: () => handleSelectTab('generic'),
          spanClass: 'col-span-2 sm:col-span-1',
        },
      ]
    : []

  return (
    <div className="w-full space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Secrets &amp; credentials
          </h1>
          <p className="text-xs text-muted-foreground">
            Embedded private keys, device certificates, system accounts, router defaults, and hardcoded tokens.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {firmwareList.length > 1 && (
            <select
              aria-label="Select firmware image"
              value={selectedFirmwareId}
              onChange={(e) => handleFirmwareChange(e.target.value)}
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
            onClick={() => setShowSensitive((prev) => !prev)}
          >
            {showSensitive ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            {showSensitive ? 'Hide values' : 'Reveal values'}
          </Button>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => fetchData(true)}
            disabled={refreshing}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Rescan
          </Button>

          <Button
            type="button"
            size="sm"
            onClick={handleExportFindings}
            disabled={exporting || !data || data.summary.total_findings === 0}
          >
            <Download className="h-3.5 w-3.5" />
            {exporting ? 'Exporting...' : 'Export to Findings'}
          </Button>
        </div>
      </div>

      {exportMessage && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300"
        >
          <span>{exportMessage}</span>
          <Link
            to={`/projects/${projectId}/findings`}
            className="inline-flex items-center gap-1 font-medium underline hover:opacity-80"
          >
            View findings
            <ExternalLink className="h-3 w-3" />
          </Link>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-xl border border-destructive/35 bg-destructive/10 px-4 py-3 text-xs text-rose-300"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Unified Calm Summary Strip */}
      {data && (
        <div className="overflow-hidden rounded-xl border border-border bg-border">
          <div className="grid grid-cols-2 gap-px sm:grid-cols-5">
            {summaryCells.map((cell) => {
              const content = (
                <>
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-muted-foreground">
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
                </>
              )

              if (cell.onClick) {
                return (
                  <button
                    key={cell.label}
                    type="button"
                    onClick={cell.onClick}
                    className={`flex flex-col justify-between gap-2 px-4 py-4 text-left transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--cui-accent)]/50 cursor-pointer ${cell.spanClass} ${
                      cell.active
                        ? 'bg-[var(--cui-tint)]'
                        : 'bg-card hover:bg-[var(--cui-tint)]/60'
                    }`}
                  >
                    {content}
                  </button>
                )
              }

              return (
                <div
                  key={cell.label}
                  className={`flex flex-col justify-between gap-2 bg-card px-4 py-4 ${cell.spanClass}`}
                >
                  {content}
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* CodeRabbit Underline Tabs + Filter Row */}
      <div className="flex flex-col gap-3 border-b border-border lg:flex-row lg:items-center lg:justify-between">
        <div role="tablist" aria-label="Secrets categories" className="flex flex-wrap items-center gap-5">
          {[
            { id: 'accounts' as TabType, label: 'Accounts & passwords', count: data?.accounts.length ?? 0 },
            { id: 'router_creds' as TabType, label: 'Router defaults', count: data?.router_credentials.length ?? 0 },
            { id: 'keys_certs' as TabType, label: 'Keys & certs', count: keyCertTotal },
            { id: 'generic' as TabType, label: 'Tokens & secrets', count: genericCount },
          ].map((tab) => {
            const isActive = activeTab === tab.id
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => handleSelectTab(tab.id)}
                className={`-mb-px inline-flex items-center gap-2 border-b-2 pb-2.5 pt-1 text-[13px] font-medium transition-colors cursor-pointer focus-visible:outline-none ${
                  isActive
                    ? 'border-[var(--cui-accent)] text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground'
                }`}
              >
                <span>{tab.label}</span>
                <span className="rounded-md bg-[var(--cui-tint)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                  {tab.count}
                </span>
              </button>
            )
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2 pb-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label="Filter secrets"
              placeholder="Filter path, user, service..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="h-8 w-52 bg-card pl-8 pr-7 text-xs sm:w-56"
            />
            {searchQuery && (
              <button
                type="button"
                aria-label="Clear search query"
                onClick={() => setSearchQuery('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="h-8 rounded-lg border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          {hasActiveFilters && (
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
      </div>

      <TabPanelTransition
        activeKey={activeTab}
        variant={activeTab === 'accounts' || activeTab === 'generic' ? 'table' : 'list'}
      >
        {(visibleTab) => (
          <>
            {/* TAB: Keys & Certificates */}
            {visibleTab === 'keys_certs' && (
        <div className="space-y-6">
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-foreground">Embedded private keys</h2>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  PEM and OpenSSH private key blocks bundled directly in the firmware image.
                </p>
              </div>
              <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                {filteredKeys.length} / {data?.private_keys.length ?? 0}
              </span>
            </div>

            {filteredKeys.length === 0 ? (
              <div className="p-8">
                <DotMatrixEmpty
                  title={
                    data && data.private_keys.length > 0 && hasActiveFilters
                      ? 'No matching private keys'
                      : 'No embedded private keys'
                  }
                  description={
                    data && data.private_keys.length > 0 && hasActiveFilters
                      ? 'Adjust your search or severity filter to see keys.'
                      : 'No PEM or OpenSSH private keys were detected in this image.'
                  }
                  action={
                    data && data.private_keys.length > 0 && hasActiveFilters ? (
                      <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                        Clear filters
                      </Button>
                    ) : undefined
                  }
                />
              </div>
            ) : (
              <div className="divide-y divide-border/70">
                {filteredKeys.map((k, idx) => {
                  const rowId = `key-${idx}`
                  const visible = isValueVisible(rowId)
                  return (
                    <div
                      key={`${k.path}:${k.line_number ?? idx}`}
                      className="space-y-2.5 px-5 py-4 transition-colors duration-100 hover:bg-[var(--cui-tint)]/45"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-3 min-w-0">
                          <SeverityIndicator severity={k.severity} />
                          <span className="font-mono text-xs font-medium break-all text-foreground">
                            {k.path}
                            {k.line_number ? `:${k.line_number}` : ''}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 text-xs">
                          <span className="font-mono text-muted-foreground">
                            {k.key_type} ({k.format})
                          </span>
                          {k.encrypted ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400/90 font-medium">
                              <Lock className="h-3 w-3" /> Encrypted
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-300/90 font-medium">
                              <Unlock className="h-3 w-3" /> Unencrypted
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-2 font-mono text-[11px] text-muted-foreground">
                        <span className="break-all whitespace-pre-wrap">
                          {visible ? k.preview : '••••••••••••••••••••••••••••••••••••••••••••••••'}
                        </span>
                        <div className="flex items-center gap-1 shrink-0">
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={visible ? 'Hide private key preview' : 'Reveal private key preview'}
                            onClick={() => toggleRowReveal(rowId)}
                          >
                            {visible ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label="Copy private key preview"
                            onClick={() => copyToClipboard(k.preview, rowId)}
                          >
                            {copiedId === rowId ? (
                              <Check className="h-3 w-3 text-emerald-400" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                          </Button>
                        </div>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </section>

          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-foreground">Device X.509 certificates</h2>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Checked for expiry, weak key sizes, and deprecated signatures. System CA trust bundles are excluded.
                </p>
              </div>
              <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                {filteredCerts.length} / {data?.certificates.length ?? 0}
              </span>
            </div>

            {filteredCerts.length === 0 ? (
              <div className="p-8">
                <DotMatrixEmpty
                  title={
                    data && data.certificates.length > 0 && hasActiveFilters
                      ? 'No matching certificates'
                      : 'No device certificates found'
                  }
                  description={
                    data && data.certificates.length > 0 && hasActiveFilters
                      ? 'Adjust your search or severity filter to see certificates.'
                      : 'No device TLS certificates were extracted from this image.'
                  }
                  action={
                    data && data.certificates.length > 0 && hasActiveFilters ? (
                      <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                        Clear filters
                      </Button>
                    ) : undefined
                  }
                />
              </div>
            ) : (
              <div className="divide-y divide-border/70">
                {filteredCerts.map((c, idx) => {
                  const certSev = getCertificateSeverity(c)
                  return (
                    <div
                      key={`${c.path}-${c.serial}-${idx}`}
                      className="space-y-2 px-5 py-4 transition-colors duration-100 hover:bg-[var(--cui-tint)]/45"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-3 min-w-0">
                          <SeverityIndicator severity={certSev} />
                          <span className="font-mono text-xs font-medium break-all text-foreground">
                            {c.path}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-3 text-xs">
                          <span className="font-mono text-muted-foreground tabular-nums">
                            Expires {c.not_after.slice(0, 10)}
                          </span>
                          {c.is_expired && (
                            <span className="text-rose-300/90 font-medium">Expired</span>
                          )}
                          {c.self_signed && (
                            <span className="text-amber-300/90 font-medium">Self-signed</span>
                          )}
                        </div>
                      </div>

                      <div className="grid grid-cols-1 gap-1 text-xs text-muted-foreground sm:grid-cols-2">
                        <div className="truncate" title={c.subject}>
                          <span className="text-[var(--cui-text-tertiary)]">Subject: </span>
                          <span className="text-foreground/90">{c.subject}</span>
                        </div>
                        <div>
                          <span className="text-[var(--cui-text-tertiary)]">Key: </span>
                          <span className="font-mono tabular-nums text-foreground/90">
                            {c.key_type} {c.key_size}-bit · {c.signature_algorithm}
                          </span>
                        </div>
                      </div>

                      {c.issues.length > 0 && (
                        <div className="flex flex-wrap gap-2 pt-1">
                          {c.issues.map((iss, iIdx) => (
                            <span
                              key={iIdx}
                              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-[var(--cui-base-0)] px-2 py-0.5 text-[11px] text-muted-foreground"
                            >
                              <span
                                className={`h-1.5 w-1.5 rounded-full ${
                                  SEVERITY_META[iss.severity]?.dot ?? 'bg-[#52565e]'
                                }`}
                              />
                              {iss.issue}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </section>
        </div>
      )}

            {/* TAB: Accounts & Passwords */}
            {visibleTab === 'accounts' && (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                User accounts &amp; password hashes
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Parsed from <span className="font-mono">/etc/passwd</span> and{' '}
                <span className="font-mono">/etc/shadow</span> with offline IoT default dictionary cracking.
              </p>
            </div>
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
              {filteredAccounts.length} / {data?.accounts.length ?? 0}
            </span>
          </div>

          {filteredAccounts.length === 0 ? (
            <div className="p-8">
              <DotMatrixEmpty
                title={
                  data && data.accounts.length > 0 && hasActiveFilters
                    ? 'No matching accounts'
                    : 'No system accounts extracted'
                }
                description={
                  data && data.accounts.length > 0 && hasActiveFilters
                    ? 'Adjust your search or severity filter to see accounts.'
                    : 'No /etc/passwd or /etc/shadow entries were found in this firmware.'
                }
                action={
                  data && data.accounts.length > 0 && hasActiveFilters ? (
                    <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  ) : undefined
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-border bg-[var(--cui-base-0)]/55 text-xs font-medium text-muted-foreground">
                    <th className="py-2.5 pl-5 pr-4 font-medium">Severity</th>
                    <th className="py-2.5 px-4 font-medium">Username</th>
                    <th className="py-2.5 px-4 font-medium">UID:GID</th>
                    <th className="py-2.5 px-4 font-medium">Hash</th>
                    <th className="py-2.5 px-4 font-medium">Password / Status</th>
                    <th className="py-2.5 px-4 font-medium">Shell</th>
                    <th className="py-2.5 pl-4 pr-5 text-right font-medium">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/70">
                  {filteredAccounts.map((a, idx) => {
                    const rowId = `acc-${idx}`
                    const visible = isValueVisible(rowId)
                    return (
                      <tr
                        key={`${a.username}-${a.source_file}-${a.line_number}`}
                        className="transition-colors duration-100 hover:bg-[var(--cui-tint)]/55"
                      >
                        <td className="py-2.5 pl-5 pr-4 whitespace-nowrap">
                          <SeverityIndicator severity={a.severity} />
                        </td>
                        <td className="py-2.5 px-4 font-mono font-medium text-foreground whitespace-nowrap">
                          {a.username}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-muted-foreground tabular-nums whitespace-nowrap">
                          {a.uid !== null && a.uid !== undefined ? `${a.uid}:${a.gid}` : '—'}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-muted-foreground whitespace-nowrap">
                          {a.hash_type}
                        </td>
                        <td className="py-2.5 px-4">
                          {a.cracked_password ? (
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-medium text-rose-300/95">Cracked</span>
                              <span className="rounded-md border border-border bg-[var(--cui-base-0)] px-2 py-0.5 font-mono text-xs text-foreground">
                                {visible ? a.cracked_password : '••••••'}
                              </span>
                              <button
                                type="button"
                                onClick={() => toggleRowReveal(rowId)}
                                className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                                aria-label={visible ? 'Hide cracked password' : 'Reveal cracked password'}
                              >
                                {visible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                              </button>
                              <button
                                type="button"
                                onClick={() => copyToClipboard(a.cracked_password!, `pass-${idx}`)}
                                className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                                aria-label="Copy plaintext password"
                              >
                                {copiedId === `pass-${idx}` ? (
                                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </button>
                            </div>
                          ) : a.status === 'empty' ? (
                            <span
                              className={`inline-flex items-center gap-1.5 font-medium ${
                                a.severity === 'critical'
                                  ? 'text-rose-300/90'
                                  : 'text-muted-foreground'
                              }`}
                            >
                              <Unlock className="h-3.5 w-3.5" />
                              Empty password
                            </span>
                          ) : a.status === 'locked' ? (
                            <span className="inline-flex items-center gap-1.5 text-[var(--cui-text-tertiary)]">
                              <Lock className="h-3.5 w-3.5" />
                              Locked
                            </span>
                          ) : (
                            <div className="flex items-center gap-1.5">
                              <span
                                className="inline-block max-w-xs break-all font-mono text-[11px] text-muted-foreground"
                                title={visible ? a.hash_value || undefined : undefined}
                              >
                                {visible ? a.hash_value : '••••••••••••••••'}
                              </span>
                              {a.hash_value && (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => toggleRowReveal(rowId)}
                                    className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                                    aria-label={visible ? 'Hide hash' : 'Reveal hash'}
                                  >
                                    {visible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => copyToClipboard(a.hash_value!, `hash-${idx}`)}
                                    className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                                    aria-label="Copy cryptographic hash"
                                  >
                                    {copiedId === `hash-${idx}` ? (
                                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                                    ) : (
                                      <Copy className="h-3.5 w-3.5" />
                                    )}
                                  </button>
                                </>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-muted-foreground whitespace-nowrap">
                          {a.shell || '—'}
                        </td>
                        <td className="py-2.5 pl-4 pr-5 text-right font-mono text-[11px] text-[var(--cui-text-tertiary)] tabular-nums whitespace-nowrap">
                          {a.source_file}:{a.line_number}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

            {/* TAB: Router Defaults */}
            {visibleTab === 'router_creds' && (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                Router defaults &amp; service credentials
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Factory defaults extracted from NVRAM configs, web servers, FTP/Samba, PPP secrets, and UCI wireless.
              </p>
            </div>
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
              {filteredRouterCreds.length} / {data?.router_credentials.length ?? 0}
            </span>
          </div>

          {filteredRouterCreds.length === 0 ? (
            <div className="p-8">
              <DotMatrixEmpty
                title={
                  data && data.router_credentials.length > 0 && hasActiveFilters
                    ? 'No matching router credentials'
                    : 'No router default credentials detected'
                }
                description={
                  data && data.router_credentials.length > 0 && hasActiveFilters
                    ? 'Adjust your search or severity filter to see credentials.'
                    : 'No hardcoded factory credentials were found in NVRAM or service configs.'
                }
                action={
                  data && data.router_credentials.length > 0 && hasActiveFilters ? (
                    <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  ) : undefined
                }
              />
            </div>
          ) : (
            <div className="divide-y divide-border/70">
              {filteredRouterCreds.map((r, idx) => {
                const rowId = `rc-${idx}`
                const visible = isValueVisible(rowId)
                const copyVal =
                  r.username && r.password
                    ? `${r.username}:${r.password}`
                    : r.password || r.username || ''
                return (
                  <div
                    key={`${r.source_file}:${r.line_number ?? idx}-${r.matched_rule}`}
                    className="flex flex-col gap-3 px-5 py-3.5 transition-colors duration-100 hover:bg-[var(--cui-tint)]/50 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-3">
                        <SeverityIndicator severity={r.severity} />
                        <span className="text-xs font-medium text-muted-foreground">
                          {r.service}
                        </span>
                        <span className="font-mono text-xs text-foreground break-all">
                          {r.matched_rule}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-[var(--cui-text-tertiary)] tabular-nums break-all">
                        {r.source_file}
                        {r.line_number ? `:${r.line_number}` : ''}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center justify-between gap-2.5 rounded-lg border border-border bg-[var(--cui-base-0)] px-3 py-1.5 font-mono text-xs sm:justify-end">
                      <div className="flex flex-wrap items-center gap-3">
                        {r.username && (
                          <span className="text-[var(--cui-text-tertiary)]">
                            user <span className="font-medium text-foreground">{r.username}</span>
                          </span>
                        )}
                        {r.password && (
                          <span className="text-[var(--cui-text-tertiary)]">
                            pass{' '}
                            <span className="font-medium text-foreground">
                              {visible ? r.password : '••••••••'}
                            </span>
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-0.5 shrink-0">
                        {r.password && (
                          <button
                            type="button"
                            onClick={() => toggleRowReveal(rowId)}
                            className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                            aria-label={visible ? 'Hide password' : 'Reveal password'}
                          >
                            {visible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                          </button>
                        )}
                        {copyVal && (
                          <button
                            type="button"
                            onClick={() => copyToClipboard(copyVal, rowId)}
                            className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                            aria-label="Copy credential"
                          >
                            {copiedId === rowId ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </section>
      )}

            {/* TAB: Tokens & Hardcoded Secrets */}
            {visibleTab === 'generic' && (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                API tokens &amp; high-entropy secrets
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Cloud keys, Bearer/JWT tokens, and hardcoded secret assignments found in scripts and configs.
              </p>
            </div>
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
              {filteredGenericSecrets.length} / {genericCount}
            </span>
          </div>

          {filteredGenericSecrets.length === 0 ? (
            <div className="p-8">
              <DotMatrixEmpty
                title={
                  data && data.generic_secrets.length > 0 && hasActiveFilters
                    ? 'No matching tokens or secrets'
                    : 'No hardcoded tokens detected'
                }
                description={
                  data && data.generic_secrets.length > 0 && hasActiveFilters
                    ? 'Adjust your search or severity filter to see tokens.'
                    : 'No API tokens or high-entropy secret assignments were found.'
                }
                action={
                  data && data.generic_secrets.length > 0 && hasActiveFilters ? (
                    <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  ) : undefined
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-border bg-[var(--cui-base-0)]/55 text-xs font-medium text-muted-foreground">
                    <th className="py-2.5 pl-5 pr-4 font-medium">Severity</th>
                    <th className="py-2.5 px-4 font-medium">Type</th>
                    <th className="py-2.5 px-4 font-medium">Matched secret</th>
                    <th className="py-2.5 px-4 font-medium">Entropy</th>
                    <th className="py-2.5 pl-4 pr-5 text-right font-medium">Location</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/70">
                  {filteredGenericSecrets.map((g, idx) => {
                    const rowId = `gen-${idx}`
                    const visible = isValueVisible(rowId)
                    return (
                      <tr
                        key={`${g.path}:${g.line_number}-${g.category}-${idx}`}
                        className="transition-colors duration-100 hover:bg-[var(--cui-tint)]/55"
                      >
                        <td className="py-2.5 pl-5 pr-4 whitespace-nowrap">
                          <SeverityIndicator severity={g.severity} />
                        </td>
                        <td className="py-2.5 px-4 font-medium text-foreground whitespace-nowrap">
                          {formatCategory(g.category)}
                        </td>
                        <td className="py-2.5 px-4">
                          <div className="flex items-center gap-1.5">
                            <span className="max-w-sm break-all rounded-md border border-border bg-[var(--cui-base-0)] px-2 py-0.5 font-mono text-[11px] text-foreground">
                              {visible ? g.match_text : '••••••••••••••••••••'}
                            </span>
                            <button
                              type="button"
                              onClick={() => toggleRowReveal(rowId)}
                              className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                              aria-label={visible ? 'Hide secret value' : 'Reveal secret value'}
                            >
                              {visible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                            </button>
                            <button
                              type="button"
                              onClick={() => copyToClipboard(g.match_text, rowId)}
                              className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground cursor-pointer"
                              aria-label="Copy secret value"
                            >
                              {copiedId === rowId ? (
                                <Check className="h-3.5 w-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="h-3.5 w-3.5" />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-muted-foreground tabular-nums whitespace-nowrap">
                          {g.entropy.toFixed(2)} bits
                        </td>
                        <td className="py-2.5 pl-4 pr-5 whitespace-nowrap">
                          <div className="flex items-center justify-end gap-1.5 font-mono text-[11px] text-[var(--cui-text-tertiary)] tabular-nums">
                            <span>
                              {g.path}:{g.line_number}
                            </span>
                            <Link
                              to={`/projects/${projectId}/explore?path=${encodeURIComponent(g.path)}`}
                              className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-foreground"
                              title="Open in File Explorer"
                              aria-label={`Inspect ${g.path} in File Explorer`}
                            >
                              <FolderOpen className="h-3.5 w-3.5" />
                            </Link>
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
          </>
        )}
      </TabPanelTransition>
    </div>
  )
}
