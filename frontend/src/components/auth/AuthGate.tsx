import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { AlertCircle, Lock, RefreshCw } from 'lucide-react'
import apiClient from '@/api/client'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { PixelLoader } from '@/components/ui/coderabbit-loader'
import { AuthContext } from './authContext'

interface AuthStatus {
  auth_enabled: boolean
  authenticated: boolean
}

export default function AuthGate({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null)
  const [checkError, setCheckError] = useState<string | null>(null)
  const [checking, setChecking] = useState(true)
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const checkAuthStatus = useCallback(async () => {
    setChecking(true)
    setCheckError(null)
    try {
      const res = await apiClient.get<AuthStatus>('/auth/status')
      setStatus(res.data)
    } catch (err) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        (err instanceof Error ? err.message : 'Unable to reach FirmwareGuard backend')
      setCheckError(detail)
      setStatus(null)
    } finally {
      setChecking(false)
    }
  }, [])

  useEffect(() => {
    let active = true
    apiClient
      .get<AuthStatus>('/auth/status')
      .then((res) => {
        if (active) {
          setStatus(res.data)
          setCheckError(null)
        }
      })
      .catch((err) => {
        if (active) {
          const detail =
            (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
            (err instanceof Error ? err.message : 'Unable to reach FirmwareGuard backend')
          setCheckError(detail)
          setStatus(null)
        }
      })
      .finally(() => {
        if (active) setChecking(false)
      })

    const handleUnauthorized = () => {
      setCheckError(null)
      setStatus({ auth_enabled: true, authenticated: false })
    }
    window.addEventListener('fg:unauthorized', handleUnauthorized)
    return () => {
      active = false
      window.removeEventListener('fg:unauthorized', handleUnauthorized)
    }
  }, [])

  const logout = useCallback(async () => {
    try {
      await apiClient.post('/auth/logout')
    } catch {
      // Even if request fails, force local re-authentication when auth is enabled
    }
    setPassword('')
    setError(null)
    setStatus({ auth_enabled: true, authenticated: false })
  }, [])

  if (checking && status === null && !checkError) {
    return (
      <div className="flex h-screen items-center justify-center bg-background text-foreground">
        <PixelLoader size="md" label="Connecting to FirmwareGuard." />
      </div>
    )
  }

  if (checkError && status === null) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6 text-foreground">
        <div className="w-full max-w-sm rounded-xl border border-border bg-card p-6 space-y-4 elevation-cui-med">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-destructive/35 bg-destructive/10 text-rose-400">
              <AlertCircle className="h-4 w-4" />
            </div>
            <div className="min-w-0 space-y-1">
              <h1 className="text-base font-semibold tracking-tight text-foreground">
                Backend unreachable
              </h1>
              <p className="text-xs leading-relaxed text-muted-foreground">
                Could not verify authentication status with the FirmwareGuard API.
              </p>
            </div>
          </div>

          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 font-mono text-xs text-rose-300 break-words"
          >
            {checkError}
          </div>

          <Button
            type="button"
            className="w-full"
            onClick={() => void checkAuthStatus()}
            disabled={checking}
          >
            {checking ? (
              <PixelLoader size="xs" label="Retrying..." />
            ) : (
              <>
                <RefreshCw className="h-3.5 w-3.5" />
                Retry connection
              </>
            )}
          </Button>
        </div>
      </div>
    )
  }

  if (!status || !status.auth_enabled || status.authenticated) {
    return (
      <AuthContext.Provider value={{ authEnabled: Boolean(status?.auth_enabled), logout }}>
        {children}
      </AuthContext.Provider>
    )
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!password.trim()) return
    setSubmitting(true)
    setError(null)
    try {
      const res = await apiClient.post<AuthStatus>('/auth/login', { password })
      setPassword('')
      setStatus(res.data)
    } catch {
      setError('Invalid password. Check AUTH_PASSWORD in .env.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-6 text-foreground">
      <div className="w-full max-w-sm rounded-xl border border-border bg-card p-6 elevation-cui-med">
        <div className="mb-5 flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-[var(--cui-base-2)] text-foreground elevation-cui-low">
            <Lock className="h-4 w-4 text-[var(--cui-accent)]" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-foreground">
              Sign into FirmwareGuard
            </h1>
            <p className="text-xs text-muted-foreground">
              Enter your workspace password to continue
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label
              htmlFor="fg-auth-password"
              className="text-xs font-medium text-muted-foreground"
            >
              Password
            </label>
            <Input
              id="fg-auth-password"
              type="password"
              autoFocus
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Workspace password"
            />
          </div>

          {error && (
            <p className="text-xs text-red-400" role="alert">
              {error}
            </p>
          )}

          <Button type="submit" className="w-full" disabled={submitting || !password.trim()}>
            {submitting ? <PixelLoader size="xs" label="Signing in..." /> : 'Sign in'}
          </Button>
        </form>
      </div>
    </div>
  )
}
