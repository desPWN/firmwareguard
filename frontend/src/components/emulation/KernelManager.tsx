import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Upload,
  Trash2,
  ChevronDown,
  ChevronUp,
  HardDrive,
  AlertCircle,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Progress } from '@/components/ui/progress'
import { PixelLoader } from '@/components/ui/coderabbit-loader'
import { listKernels, uploadKernel, deleteKernel } from '@/api/kernels'
import type { KernelInfo } from '@/types'

const SUPPORTED_ARCHITECTURES = ['arm', 'aarch64', 'mips', 'mipsel', 'x86', 'x86_64']

interface KernelManagerProps {
  firmwareArchitecture: string | null
  firmwareKernelPath: string | null
  onKernelSelect: (name: string | null) => void
  selectedKernel: string | null
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export default function KernelManager({
  firmwareArchitecture,
  firmwareKernelPath,
  onKernelSelect,
  selectedKernel,
}: KernelManagerProps) {
  const [kernels, setKernels] = useState<KernelInfo[]>([])
  const [loading, setLoading] = useState(true)
  const [showUpload, setShowUpload] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [uploadName, setUploadName] = useState('')
  const [uploadArch, setUploadArch] = useState(firmwareArchitecture || 'arm')
  const [uploadDesc, setUploadDesc] = useState('')
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const [uploading, setUploading] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)
  const [dragActive, setDragActive] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const fetchKernels = useCallback(async () => {
    try {
      const resp = await listKernels()
      setKernels(resp.kernels)
    } catch {
      // ignore
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchKernels()
  }, [fetchKernels])

  useEffect(() => {
    if (firmwareArchitecture) {
      setUploadArch(firmwareArchitecture)
    }
  }, [firmwareArchitecture])

  const matchingKernels = firmwareArchitecture
    ? kernels.filter((k) => k.architecture === firmwareArchitecture)
    : kernels

  const handleUpload = async () => {
    if (!uploadFile || !uploadName.trim()) return

    setUploading(true)
    setError(null)
    setUploadProgress(0)

    try {
      await uploadKernel(
        uploadName.trim(),
        uploadArch,
        uploadDesc.trim(),
        uploadFile,
        (pct) => setUploadProgress(pct),
      )
      setUploadName('')
      setUploadDesc('')
      setUploadFile(null)
      setShowUpload(false)
      setUploadProgress(0)
      await fetchKernels()
    } catch (err: unknown) {
      const resp = (err as { response?: { data?: { detail?: string } } }).response
      setError(resp?.data?.detail || (err instanceof Error ? err.message : 'Upload failed'))
    } finally {
      setUploading(false)
    }
  }

  const handleDelete = async (name: string) => {
    try {
      await deleteKernel(name)
      if (selectedKernel === name) {
        onKernelSelect(null)
      }
      await fetchKernels()
    } catch {
      // ignore
    }
  }

  const handleFileDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault()
      setDragActive(false)
      const file = e.dataTransfer.files[0]
      if (file) {
        setUploadFile(file)
        if (!uploadName.trim()) {
          setUploadName(file.name)
        }
      }
    },
    [uploadName],
  )

  if (loading) {
    return (
      <div className="py-2">
        <PixelLoader size="xs" label="Loading kernels." className="text-xs text-muted-foreground" />
      </div>
    )
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor="emulation-kernel-select" className="text-xs font-medium text-muted-foreground">
          Kernel
        </label>
        <button
          type="button"
          onClick={() => setShowUpload((v) => !v)}
          className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
        >
          <Upload className="h-3 w-3" />
          Upload kernel
          {showUpload ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
        </button>
      </div>

      {firmwareKernelPath && matchingKernels.length === 0 && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-200/90">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>
            Kernel found in firmware, though it may not match QEMU machine types. Upload a QEMU-compatible kernel if boot fails.
          </span>
        </div>
      )}

      <select
        id="emulation-kernel-select"
        value={selectedKernel || ''}
        onChange={(e) => onKernelSelect(e.target.value || null)}
        className="h-8 w-full rounded-lg border border-border bg-[var(--cui-base-0)] px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <option value="">
          {matchingKernels.length > 0
            ? `Auto-select (${matchingKernels[0].name})`
            : firmwareKernelPath
              ? 'Auto-select (firmware kernel)'
              : 'Auto-select'}
        </option>
        {matchingKernels.map((k) => (
          <option key={k.name} value={k.name}>
            {k.name} [{k.architecture}] ({formatSize(k.file_size)})
          </option>
        ))}
      </select>

      {matchingKernels.length === 0 && !firmwareKernelPath && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-200/90">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>
            No pre-built kernels available{firmwareArchitecture ? ` for ${firmwareArchitecture}` : ''}. Upload one to boot system mode.
          </span>
        </div>
      )}

      {matchingKernels.length > 0 && (
        <div className="overflow-hidden rounded-lg border border-border bg-[var(--cui-base-0)] divide-y divide-border/70">
          {matchingKernels.map((k) => (
            <div
              key={k.name}
              className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
            >
              <div className="flex min-w-0 items-center gap-2">
                <HardDrive className="h-3.5 w-3.5 shrink-0 text-[var(--cui-text-tertiary)]" />
                <span className="truncate font-mono text-foreground">{k.name}</span>
                <span className="shrink-0 text-[11px] text-[var(--cui-text-tertiary)]">
                  {k.architecture} · {formatSize(k.file_size)}
                </span>
              </div>
              <button
                type="button"
                onClick={() => handleDelete(k.name)}
                className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--cui-tint)] hover:text-rose-400 cursor-pointer"
                title="Delete kernel"
                aria-label={`Delete kernel ${k.name}`}
              >
                <Trash2 className="h-3 w-3" />
              </button>
            </div>
          ))}
        </div>
      )}

      {showUpload && (
        <div className="space-y-3 rounded-lg border border-border bg-[var(--cui-base-0)] p-3.5">
          <div className="space-y-1">
            <label className="block text-xs text-muted-foreground">Name</label>
            <Input
              type="text"
              value={uploadName}
              onChange={(e) => setUploadName(e.target.value)}
              placeholder="vmlinux-arm-versatile"
              className="h-8 bg-card text-xs"
            />
          </div>

          <div className="space-y-1">
            <label className="block text-xs text-muted-foreground">Architecture</label>
            <select
              value={uploadArch}
              onChange={(e) => setUploadArch(e.target.value)}
              className="h-8 w-full rounded-lg border border-border bg-card px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {SUPPORTED_ARCHITECTURES.map((arch) => (
                <option key={arch} value={arch}>
                  {arch}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label className="block text-xs text-muted-foreground">Description</label>
            <textarea
              value={uploadDesc}
              onChange={(e) => setUploadDesc(e.target.value)}
              placeholder="Linux 5.10 for ARM versatile-pb"
              rows={2}
              className="w-full resize-none rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </div>

          <div
            onDrop={handleFileDrop}
            onDragOver={(e) => {
              e.preventDefault()
              setDragActive(true)
            }}
            onDragLeave={() => setDragActive(false)}
            onClick={() => fileInputRef.current?.click()}
            className={`cursor-pointer rounded-lg border border-dashed p-3.5 text-center text-xs transition-colors ${
              dragActive
                ? 'border-[var(--cui-accent)] bg-[var(--cui-accent-subtle)] text-foreground'
                : uploadFile
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : 'border-border text-muted-foreground hover:border-[var(--cui-border-strong)] hover:text-foreground'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (file) {
                  setUploadFile(file)
                  if (!uploadName.trim()) setUploadName(file.name)
                }
              }}
            />
            {uploadFile ? (
              <div className="space-y-0.5">
                <p className="font-medium text-foreground">{uploadFile.name}</p>
                <p className="text-[11px] text-muted-foreground">{formatSize(uploadFile.size)}</p>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-1">
                <Upload className="h-4 w-4 text-muted-foreground" />
                <span>Drop kernel file or click to browse</span>
              </div>
            )}
          </div>

          {uploading && <Progress value={uploadProgress} className="h-1.5" />}

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-xs text-rose-300">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <Button
            type="button"
            onClick={handleUpload}
            disabled={uploading || !uploadFile || !uploadName.trim()}
            size="sm"
            className="w-full"
          >
            <Upload className="h-3.5 w-3.5" />
            {uploading ? 'Uploading...' : 'Upload kernel'}
          </Button>
        </div>
      )}
    </div>
  )
}
