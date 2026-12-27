import apiClient from './client'
import type {
  FunctionListResponse,
  ImportsResponse,
  DisassemblyResponse,
  DecompilationResponse,
  CleanedCodeResponse,
  BinaryInfoResponse,
  FirmwareHardeningResponse,
} from '@/types'

export async function listFunctions(
  projectId: string,
  binaryPath: string,
  signal?: AbortSignal,
): Promise<FunctionListResponse> {
  const { data } = await apiClient.get<FunctionListResponse>(
    `/projects/${projectId}/analysis/functions`,
    { params: { path: binaryPath }, signal },
  )
  return data
}

export async function listImports(
  projectId: string,
  binaryPath: string,
  signal?: AbortSignal,
): Promise<ImportsResponse> {
  const { data } = await apiClient.get<ImportsResponse>(
    `/projects/${projectId}/analysis/imports`,
    { params: { path: binaryPath }, signal },
  )
  return data
}

export async function disassembleFunction(
  projectId: string,
  binaryPath: string,
  functionName: string,
  maxInstructions: number = 100,
  signal?: AbortSignal,
): Promise<DisassemblyResponse> {
  const { data } = await apiClient.get<DisassemblyResponse>(
    `/projects/${projectId}/analysis/disasm`,
    {
      params: { path: binaryPath, function: functionName, max_instructions: maxInstructions },
      signal,
    },
  )
  return data
}

export async function decompileFunction(
  projectId: string,
  binaryPath: string,
  functionName: string,
  signal?: AbortSignal,
): Promise<DecompilationResponse> {
  const { data } = await apiClient.get<DecompilationResponse>(
    `/projects/${projectId}/analysis/decompile`,
    { params: { path: binaryPath, function: functionName }, signal },
  )
  return data
}

export async function fetchCleanedCode(
  projectId: string,
  binaryPath: string,
  functionName: string,
  signal?: AbortSignal,
): Promise<CleanedCodeResponse> {
  const { data } = await apiClient.get<CleanedCodeResponse>(
    `/projects/${projectId}/analysis/cleaned-code`,
    { params: { path: binaryPath, function: functionName }, signal },
  )
  return data
}

export async function getBinaryInfo(
  projectId: string,
  binaryPath: string,
  signal?: AbortSignal,
): Promise<BinaryInfoResponse> {
  const { data } = await apiClient.get<BinaryInfoResponse>(
    `/projects/${projectId}/analysis/binary-info`,
    { params: { path: binaryPath }, signal },
  )
  return data
}

export async function getBinaryHardening(
  projectId: string,
  firmwareId?: string,
  refresh: boolean = false,
  signal?: AbortSignal,
): Promise<FirmwareHardeningResponse> {
  const params: Record<string, string | boolean> = {}
  if (firmwareId) params.firmware_id = firmwareId
  if (refresh) params.refresh = true
  const { data } = await apiClient.get<FirmwareHardeningResponse>(
    `/projects/${projectId}/analysis/hardening`,
    { params, signal },
  )
  return data
}
