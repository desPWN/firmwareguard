import { useEffect, useRef, useState } from 'react'
import { Copy, Check, Terminal, ChevronRight } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { copyToClipboard } from '@/utils/clipboard'

interface McpConnectionCardProps {
  projectId: string
}

export default function McpConnectionCard({ projectId }: McpConnectionCardProps) {
  const [copied, setCopied] = useState<string | null>(null)
  const [expanded, setExpanded] = useState(false)

  const containerName = 'firmwareguard-backend-1'
  const claudeCodeCmd = `claude mcp add firmwareguard -- docker exec -i ${containerName} uv run firmwareguard-mcp --project-id ${projectId}`
  const uartBridgeCmd = 'python3 scripts/firmwareguard-uart-bridge.py --bind 0.0.0.0 --port 9999'

  const claudeDesktopConfig = JSON.stringify(
    {
      mcpServers: {
        firmwareguard: {
          command: 'docker',
          args: ['exec', '-i', containerName, 'uv', 'run', 'firmwareguard-mcp', '--project-id', projectId],
        },
      },
    },
    null,
    2,
  )

  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    }
  }, [])

  const handleCopy = async (text: string, key: string) => {
    const ok = await copyToClipboard(text)
    if (ok) {
      setCopied(key)
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
      copyTimerRef.current = setTimeout(() => setCopied(null), 1800)
    }
  }

  return (
    <section className="rounded-xl border border-border bg-card overflow-hidden">
      <div className="flex items-center justify-between gap-2 px-5 py-3.5">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
        >
          <ChevronRight
            className={`h-3.5 w-3.5 shrink-0 text-muted-foreground transition-transform duration-150 ${
              expanded ? 'rotate-90 text-foreground' : ''
            }`}
          />
          <Terminal className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate text-sm font-semibold text-foreground">AI via MCP</span>
        </button>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          onClick={() => handleCopy(claudeCodeCmd, 'claude-code')}
        >
          {copied === 'claude-code' ? (
            <Check className="h-3 w-3 text-emerald-400" />
          ) : (
            <Copy className="h-3 w-3" />
          )}
          {copied === 'claude-code' ? 'Copied' : 'Copy CLI'}
        </Button>
      </div>

      {expanded && (
        <div className="border-t border-border px-5 py-4 space-y-3.5">
          <div className="space-y-1.5">
            <span className="text-xs font-medium text-muted-foreground">Claude Code CLI</span>
            <pre className="rounded-lg border border-border bg-background p-2.5 font-mono text-[11px] text-muted-foreground overflow-x-auto whitespace-pre-wrap break-all">
              {claudeCodeCmd}
            </pre>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">Desktop JSON</span>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => handleCopy(claudeDesktopConfig, 'desktop')}
              >
                {copied === 'desktop' ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                Copy
              </Button>
            </div>
            <pre className="rounded-lg border border-border bg-background p-2.5 font-mono text-[11px] text-muted-foreground overflow-x-auto">
              {claudeDesktopConfig}
            </pre>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">UART bridge</span>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => handleCopy(uartBridgeCmd, 'uart')}
              >
                {copied === 'uart' ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                Copy
              </Button>
            </div>
            <pre className="rounded-lg border border-border bg-background p-2.5 font-mono text-[11px] text-muted-foreground overflow-x-auto whitespace-pre-wrap break-all">
              {uartBridgeCmd}
            </pre>
          </div>
        </div>
      )}
    </section>
  )
}
