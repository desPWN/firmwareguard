import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle, RefreshCw, Home } from 'lucide-react'
import { Button } from '@/components/ui/button'

interface ErrorBoundaryProps {
  children: ReactNode
  resetKey?: string
}

interface ErrorBoundaryState {
  hasError: boolean
  error: Error | null
}

export default class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, error: null }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error }
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, error: null })
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[ErrorBoundary]', error, info.componentStack)
  }

  private handleReset = () => {
    this.setState({ hasError: false, error: null })
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children
    }

    const message = this.state.error?.message || 'An unexpected rendering error occurred.'

    return (
      <div className="flex min-h-[360px] w-full items-center justify-center bg-background p-6 text-foreground">
        <div className="w-full max-w-md rounded-xl border border-border bg-card p-6 space-y-4 elevation-cui-med">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-destructive/35 bg-destructive/10 text-rose-400">
              <AlertTriangle className="h-4 w-4" />
            </div>
            <div className="min-w-0 space-y-1">
              <h2 className="text-sm font-semibold text-foreground">Something went wrong</h2>
              <p className="text-xs leading-relaxed text-muted-foreground break-words">
                {message}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button type="button" size="sm" onClick={() => window.location.reload()}>
              <RefreshCw className="h-3.5 w-3.5" />
              Reload page
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={this.handleReset}>
              Try again
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                this.handleReset()
                window.location.assign('/projects')
              }}
            >
              <Home className="h-3.5 w-3.5" />
              Projects
            </Button>
          </div>
        </div>
      </div>
    )
  }
}
