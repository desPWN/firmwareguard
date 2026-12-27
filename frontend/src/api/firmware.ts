import apiClient from './client'
import type {
  FirmwareDecryptRequest,
  FirmwareDecryptResponse,
  FirmwareDetail,
  FirmwareEntropy,
  FirmwareMetadata,
  FirmwareUploadResponse,
} from '@/types'

export async function uploadFirmware(
  projectId: string,
  file: File,
  versionLabel?: string,
  onProgress?: (percent: number) => void,
): Promise<FirmwareUploadResponse> {
  const form = new FormData()
  form.append('file', file)
  if (versionLabel) {
    form.append('version_label', versionLabel)
  }

  const { data } = await apiClient.post<FirmwareUploadResponse>(
    `/projects/${projectId}/firmware`,
    form,
    {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress: (e) => {
        if (e.total && onProgress) {
          onProgress(Math.round((e.loaded * 100) / e.total))
        }
      },
    },
  )
  return data
}

export async function listFirmware(
  projectId: string,
): Promise<FirmwareDetail[]> {
  const { data } = await apiClient.get<FirmwareDetail[]>(
    `/projects/${projectId}/firmware`,
  )
  return data
}

export async function getSingleFirmware(
  projectId: string,
  firmwareId: string,
): Promise<FirmwareDetail> {
  const { data } = await apiClient.get<FirmwareDetail>(
    `/projects/${projectId}/firmware/${firmwareId}`,
  )
  return data
}

export async function updateFirmware(
  projectId: string,
  firmwareId: string,
  data: { version_label?: string | null },
): Promise<FirmwareDetail> {
  const { data: result } = await apiClient.patch<FirmwareDetail>(
    `/projects/${projectId}/firmware/${firmwareId}`,
    data,
  )
  return result
}

export async function deleteFirmware(
  projectId: string,
  firmwareId: string,
): Promise<void> {
  await apiClient.delete(`/projects/${projectId}/firmware/${firmwareId}`)
}

export async function unpackFirmware(
  projectId: string,
  firmwareId: string,
): Promise<FirmwareDetail> {
  const { data } = await apiClient.post<FirmwareDetail>(
    `/projects/${projectId}/firmware/${firmwareId}/unpack`,
  )
  return data
}

export async function getFirmwareMetadata(
  projectId: string,
  firmwareId: string,
): Promise<FirmwareMetadata> {
  const { data } = await apiClient.get<FirmwareMetadata>(
    `/projects/${projectId}/firmware/${firmwareId}/metadata`,
  )
  return data
}

export async function getFirmwareEntropy(
  projectId: string,
  firmwareId: string,
): Promise<FirmwareEntropy> {
  const { data } = await apiClient.get<FirmwareEntropy>(
    `/projects/${projectId}/firmware/${firmwareId}/entropy`,
  )
  return data
}

export async function decryptFirmware(
  projectId: string,
  firmwareId: string,
  payload: FirmwareDecryptRequest,
): Promise<FirmwareDecryptResponse> {
  const { data } = await apiClient.post<FirmwareDecryptResponse>(
    `/projects/${projectId}/firmware/${firmwareId}/decrypt`,
    payload,
  )
  return data
}
