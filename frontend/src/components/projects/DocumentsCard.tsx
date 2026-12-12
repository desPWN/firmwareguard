import { useCallback, useEffect, useRef, useState } from 'react'
import { Upload, Trash2, Download, AlertCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Progress } from '@/components/ui/progress'
import { PixelLoader } from '@/components/ui/coderabbit-loader'
import {
  listDocuments,
  uploadDocument,
  deleteDocument,
  getDocumentDownloadUrl,
} from '@/api/documents'
import { formatFileSize, formatDate } from '@/utils/format'
import type { ProjectDocument } from '@/types'

const MAX_DOCUMENTS = 20
const ALLOWED_EXTENSIONS =
  '.txt,.md,.pdf,.doc,.docx,.csv,.json,.xml,.html,.py,.sh,.bash,.js,.ts,.c,.h,.cpp,.rs,.go,.java,.yaml,.yml,.toml,.ini,.cfg,.rb,.pl,.lua'

interface DocumentsCardProps {
  projectId: string
}

export default function DocumentsCard({ projectId }: DocumentsCardProps) {
  const [documents, setDocuments] = useState<ProjectDocument[]>([])
  const [loading, setLoading] = useState(true)
  const [uploading, setUploading] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)
  const [error, setError] = useState('')
  const [showUploadForm, setShowUploadForm] = useState(false)
  const [description, setDescription] = useState('')
  const fileInputRef = useRef<HTMLInputElement>(null)

  const fetchDocuments = useCallback(async () => {
    try {
      const docs = await listDocuments(projectId)
      setDocuments(docs)
    } catch {
      // supplementary
    } finally {
      setLoading(false)
    }
  }, [projectId])

  useEffect(() => {
    fetchDocuments()
  }, [fetchDocuments])

  const handleUpload = async (file: File) => {
    setError('')
    setUploading(true)
    setUploadProgress(0)
    try {
      await uploadDocument(
        projectId,
        file,
        description || undefined,
        (pct) => setUploadProgress(pct),
      )
      setDescription('')
      setShowUploadForm(false)
      await fetchDocuments()
    } catch (e) {
      const msg =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        (e instanceof Error ? e.message : 'Upload failed')
      setError(msg)
    } finally {
      setUploading(false)
      if (fileInputRef.current) fileInputRef.current.value = ''
    }
  }

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (file) handleUpload(file)
  }

  const handleDelete = async (docId: string, filename: string) => {
    if (!window.confirm(`Delete document "${filename}"?`)) return
    try {
      await deleteDocument(projectId, docId)
      setDocuments((prev) => prev.filter((d) => d.id !== docId))
    } catch {
      setError('Failed to delete document')
    }
  }

  return (
    <section className="rounded-xl border border-border bg-card overflow-hidden">
      <div className="flex items-center justify-between gap-2 px-5 py-4">
        <h2 className="text-sm font-semibold text-foreground">
          Documents <span className="font-normal text-muted-foreground">({documents.length})</span>
        </h2>
        {documents.length < MAX_DOCUMENTS && (
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={() => setShowUploadForm(!showUploadForm)}
            disabled={uploading}
          >
            <Upload className="h-3 w-3" />
            Upload
          </Button>
        )}
      </div>

      {error && (
        <div className="mx-5 mb-3 flex items-center gap-2 text-xs text-red-400">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          {error}
        </div>
      )}

      {showUploadForm && (
        <div className="mx-5 mb-4 space-y-2 rounded-lg border border-border bg-[var(--cui-base-0)] p-3">
          <Textarea
            placeholder="Optional note..."
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            className="text-xs"
          />
          <Input
            ref={fileInputRef}
            type="file"
            accept={ALLOWED_EXTENSIONS}
            onChange={handleFileSelect}
            disabled={uploading}
            className="text-xs"
          />
          {uploading && (
            <div className="space-y-1">
              <Progress value={uploadProgress} />
              <p className="text-center font-mono text-[11px] text-muted-foreground">{uploadProgress}%</p>
            </div>
          )}
        </div>
      )}

      {loading ? (
        <div className="border-t border-border px-5 py-4">
          <PixelLoader size="xs" label="Loading documents." className="text-xs text-muted-foreground" />
        </div>
      ) : documents.length === 0 ? (
        <p className="border-t border-border px-5 py-4 text-xs text-muted-foreground">
          No reference documents uploaded.
        </p>
      ) : (
        <div className="border-t border-border divide-y divide-border/70">
          {documents.map((doc) => (
            <div
              key={doc.id}
              className="group flex items-center justify-between gap-2 px-5 py-3 text-xs transition-colors hover:bg-[var(--cui-tint)]/45"
            >
              <div className="min-w-0 flex-1">
                <div className="truncate font-medium text-foreground">{doc.original_filename}</div>
                <div className="text-[11px] text-[var(--cui-text-tertiary)]">
                  {formatFileSize(doc.file_size)} · {formatDate(doc.created_at)}
                </div>
              </div>
              <div className="flex items-center gap-0.5 shrink-0">
                <Button variant="ghost" size="icon-xs" asChild>
                  <a href={getDocumentDownloadUrl(projectId, doc.id)} download title="Download">
                    <Download className="h-3.5 w-3.5" />
                  </a>
                </Button>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  className="text-[var(--cui-text-tertiary)] hover:text-red-400"
                  onClick={() => handleDelete(doc.id, doc.original_filename)}
                  title="Delete"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
