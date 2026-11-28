import apiClient from './client'
import type {
  ChipProbeResponse,
  FlashDumpJob,
  HardwareBridgeStatus,
} from '@/types'

export async function getHardwareStatus(
  projectId: string,
  bridgeUrl?: string,
): Promise<HardwareBridgeStatus> {
  const { data } = await apiClient.get<HardwareBridgeStatus>(
    `/projects/${projectId}/hardware/status`,
    { params: bridgeUrl ? { bridge_url: bridgeUrl } : undefined },
  )
  return data
}

export async function stopHardwareBridge(
  projectId: string,
  bridgeUrl?: string,
): Promise<{ stopping: boolean }> {
  const { data } = await apiClient.post<{ stopping: boolean }>(
    `/projects/${projectId}/hardware/stop`,
    undefined,
    { params: bridgeUrl ? { bridge_url: bridgeUrl } : undefined },
  )
  return data
}

export async function probeFlashChip(
  projectId: string,
  payload: {
    programmer: string
    chip?: string
    options?: Record<string, unknown>
    bridge_url?: string
  },
): Promise<ChipProbeResponse> {
  const { data } = await apiClient.post<ChipProbeResponse>(
    `/projects/${projectId}/hardware/probe`,
    payload,
  )
  return data
}

export async function startFlashDump(
  projectId: string,
  payload: {
    programmer: string
    chip?: string
    verify_double_read?: boolean
    options?: Record<string, unknown>
    bridge_url?: string
    auto_import?: boolean
    auto_unpack?: boolean
    version_label?: string
  },
): Promise<FlashDumpJob> {
  const { data } = await apiClient.post<FlashDumpJob>(
    `/projects/${projectId}/hardware/dump`,
    payload,
  )
  return data
}

export async function getFlashDumpJob(
  projectId: string,
  jobId: string,
  bridgeUrl?: string,
): Promise<FlashDumpJob> {
  const { data } = await apiClient.get<FlashDumpJob>(
    `/projects/${projectId}/hardware/jobs/${jobId}`,
    { params: bridgeUrl ? { bridge_url: bridgeUrl } : undefined },
  )
  return data
}

export async function cancelFlashDumpJob(
  projectId: string,
  jobId: string,
  bridgeUrl?: string,
): Promise<FlashDumpJob> {
  const { data } = await apiClient.post<FlashDumpJob>(
    `/projects/${projectId}/hardware/jobs/${jobId}/cancel`,
    undefined,
    { params: bridgeUrl ? { bridge_url: bridgeUrl } : undefined },
  )
  return data
}

export async function importFlashDumpJob(
  projectId: string,
  jobId: string,
  payload: {
    bridge_url?: string
    filename?: string
    version_label?: string
    auto_unpack?: boolean
  },
): Promise<FlashDumpJob> {
  const { data } = await apiClient.post<FlashDumpJob>(
    `/projects/${projectId}/hardware/jobs/${jobId}/import`,
    payload,
  )
  return data
}
