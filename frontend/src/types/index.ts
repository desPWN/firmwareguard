export interface Project {
  id: string
  name: string
  description: string | null
  status: string
  created_at: string
  updated_at: string
}

export interface ProjectDetail extends Project {
  firmware: FirmwareSummary[]
}

export interface FirmwareUploadResponse {
  id: string
  original_filename: string | null
  sha256: string
  file_size: number | null
  version_label: string | null
  created_at: string
}

export interface FirmwareSummary {
  id: string
  original_filename: string | null
  sha256: string
  file_size: number | null
  architecture: string | null
  endianness: string | null
  os_info: string | null
  kernel_path?: string | null
  version_label: string | null
  created_at: string
}

export interface FirmwareDetail extends FirmwareSummary {
  project_id: string
  storage_path: string | null
  extracted_path: string | null
  extraction_dir?: string | null
  kernel_path: string | null
  version_label: string | null
  unpack_log: string | null
}

export interface EntropyBlock {
  offset: number
  size: number
  entropy: number
}

export interface FirmwareEntropy {
  file_size: number
  overall_entropy: number
  min_entropy: number
  max_entropy: number
  high_entropy_ratio: number
  verdict: 'auto_decryptable' | 'likely_encrypted' | 'compressed_or_mixed' | 'unencrypted'
  detected_format: string | null
  detected_format_label: string | null
  known_signatures: string[]
  summary: string
  blocks: EntropyBlock[]
}

export interface FirmwareDecryptRequest {
  mode: 'auto' | 'custom'
  algorithm?: string
  key?: string
  key_format?: 'hex' | 'utf8'
  iv?: string
  offset?: number
  unpad?: boolean
  auto_unpack?: boolean
}

export interface FirmwareDecryptResponse {
  success: boolean
  method: string
  output_size: number
  post_entropy: number
  known_signatures: string[]
  unpack_started: boolean
  message: string
}

// ── Hardware Flash Programmer types ──

export interface ProgrammerOptionSpec {
  key: string
  label: string
  placeholder: string
  default: string
  type: 'text' | 'number' | 'boolean'
}

export interface ProgrammerPreset {
  id: string
  name: string
  vendor_group: string
  backend: string
  interfaces: string[]
  chip_required: boolean
  voltage_note: string
  pinout_hint: string
  setup_hint: string
  options: ProgrammerOptionSpec[]
}

export interface UsbDeviceInfo {
  name: string
  hint: string
  status: string
  instance_id: string
}

export interface BridgeToolsInfo {
  flashrom: string | null
  minipro: string | null
  ch341_dll: string | null
  pyusb: boolean
}

export interface HardwareBridgeStatus {
  online: boolean
  bridge_url: string
  version: string | null
  os: string | null
  arch: string | null
  hostname: string | null
  tools: BridgeToolsInfo
  usb_devices: UsbDeviceInfo[]
  error: string | null
  programmers: ProgrammerPreset[]
}

export interface ChipProbeResponse {
  detected: boolean
  chip_name: string | null
  manufacturer: string | null
  jedec_id: string | null
  size_bytes: number
  backend_used: string
  candidates: string[]
  raw_output: string
}

export interface FlashDumpJob {
  job_id: string
  programmer: string
  chip: string
  backend: string
  status: 'running' | 'verifying' | 'completed' | 'error' | 'cancelled'
  phase: string
  percent: number
  bytes_read: number
  total_bytes: number
  output_size: number
  sha256: string | null
  verified_match: boolean | null
  error: string | null
  logs: string
  imported_firmware_id: string | null
  unpack_started: boolean
}

export interface FileEntry {
  name: string
  type: 'file' | 'directory' | 'symlink' | 'other'
  size: number
  permissions: string
  symlink_target: string | null
}

export interface DirectoryListing {
  path: string
  entries: FileEntry[]
  truncated: boolean
}

export interface FileContent {
  content: string
  is_binary: boolean
  size: number
  truncated: boolean
  encoding?: string
}

export interface FileInfo {
  path: string
  type: string
  mime_type: string
  size: number
  permissions: string
  sha256: string | null
  elf_info: Record<string, unknown> | null
}

export interface SearchResult {
  pattern: string
  matches: string[]
  truncated: boolean
}

// ── Analysis types ──

export interface FunctionInfo {
  name: string
  offset: string | number
  size: number
}

export interface FunctionListResponse {
  binary_path: string
  functions: FunctionInfo[]
}

export interface ImportInfo {
  name: string
  libname: string | null
}

export interface ImportsResponse {
  binary_path: string
  imports: ImportInfo[]
}

export interface DisassemblyResponse {
  binary_path: string
  function: string
  disassembly: string
}

export interface DecompilationResponse {
  binary_path: string
  function: string
  decompiled_code: string
}

export interface CleanedCodeResponse {
  available: boolean
  cleaned_code: string | null
}

export interface BinaryProtections {
  nx: boolean
  relro: string
  canary: boolean
  pie: boolean
  fortify: boolean
  stripped: boolean
  error?: string
}

export interface BinaryInfoResponse {
  binary_path: string
  info: Record<string, unknown>
  protections: BinaryProtections
}

// ── Finding types ──

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingStatus = 'open' | 'confirmed' | 'false_positive' | 'fixed'
export type FindingSource = 'manual' | 'ai_discovered' | 'sbom_scan' | 'fuzzing' | 'security_review' | 'secrets_harvester'

export interface Finding {
  id: string
  project_id: string
  conversation_id: string | null
  title: string
  severity: Severity
  description: string | null
  evidence: string | null
  file_path: string | null
  line_number: number | null
  cve_ids: string[] | null
  cwe_ids: string[] | null
  status: FindingStatus
  source: FindingSource
  component_id: string | null
  created_at: string
  updated_at: string
}

export interface FindingCreate {
  title: string
  severity: Severity
  description?: string
  evidence?: string
  file_path?: string
  line_number?: number
  cve_ids?: string[]
  cwe_ids?: string[]
  conversation_id?: string
  source?: FindingSource
}

export interface FindingUpdate {
  title?: string
  severity?: Severity
  description?: string | null
  evidence?: string | null
  file_path?: string | null
  line_number?: number | null
  cve_ids?: string[] | null
  cwe_ids?: string[] | null
  status?: FindingStatus
  source?: FindingSource
}

// ── SBOM types ──

export type DetectionSource = 'package_manager' | 'binary_strings' | 'library_soname' | 'kernel_modules' | 'config_file'
export type DetectionConfidence = 'high' | 'medium' | 'low'

export interface SbomComponent {
  id: string
  firmware_id: string
  name: string
  version: string | null
  type: string
  cpe: string | null
  purl: string | null
  supplier: string | null
  detection_source: DetectionSource
  detection_confidence: DetectionConfidence | null
  file_paths: string[] | null
  metadata: Record<string, unknown>
  vulnerability_count: number
  created_at: string
}

export type VulnerabilityResolutionStatus = 'open' | 'resolved' | 'ignored' | 'false_positive'

export interface SbomVulnerability {
  id: string
  component_id: string
  cve_id: string
  cvss_score: number | null
  cvss_vector: string | null
  severity: Severity
  description: string | null
  published_date: string | null
  finding_id: string | null
  component_name: string | null
  component_version: string | null
  resolution_status: VulnerabilityResolutionStatus
  resolution_justification: string | null
  resolved_by: string | null
  resolved_at: string | null
  adjusted_cvss_score: number | null
  adjusted_severity: Severity | null
  adjustment_rationale: string | null
  effective_severity: Severity
  effective_cvss_score: number | null
}

export interface VulnerabilityUpdate {
  resolution_status?: VulnerabilityResolutionStatus
  resolution_justification?: string
}

export interface SbomGenerateResponse {
  components: SbomComponent[]
  total: number
  cached: boolean
}

export interface SbomSummary {
  total_components: number
  components_by_type: Record<string, number>
  components_with_vulns: number
  total_vulnerabilities: number
  vulns_by_severity: Record<string, number>
  scan_date: string | null
  open_count: number
  resolved_count: number
}

export interface VulnerabilityScanResult {
  status: string
  total_components_scanned: number
  total_vulnerabilities_found: number
  findings_created: number
  vulns_by_severity: Record<string, number>
}

// ── Document types ──

export interface ProjectDocument {
  id: string
  project_id: string
  original_filename: string
  description: string | null
  content_type: string
  file_size: number
  sha256: string
  storage_path: string
  created_at: string
}

export interface DocumentContent {
  content: string
  content_type: string
  filename: string
  size: number
}

// ── Emulation types ──

export type EmulationMode = 'user' | 'system'
export type EmulationStatus = 'created' | 'starting' | 'running' | 'stopped' | 'error'

export interface PortForward {
  host: number
  guest: number
}

export interface EmulationSession {
  id: string
  project_id: string
  firmware_id: string
  mode: EmulationMode
  status: EmulationStatus
  architecture: string | null
  binary_path: string | null
  arguments: string | null
  port_forwards: PortForward[] | null
  error_message: string | null
  started_at: string | null
  stopped_at: string | null
  created_at: string
}

export type StubProfile = 'none' | 'generic' | 'tenda'

export interface EmulationStartRequest {
  mode: EmulationMode
  binary_path?: string
  arguments?: string
  port_forwards?: PortForward[]
  kernel_name?: string
  init_path?: string
  pre_init_script?: string
  stub_profile?: StubProfile
}

export interface EmulationPreset {
  id: string
  project_id: string
  name: string
  description: string | null
  mode: EmulationMode
  binary_path: string | null
  arguments: string | null
  architecture: string | null
  port_forwards: PortForward[] | null
  kernel_name: string | null
  init_path: string | null
  pre_init_script: string | null
  stub_profile: StubProfile
  created_at: string
  updated_at: string
}

export interface EmulationPresetCreate {
  name: string
  description?: string
  mode: EmulationMode
  binary_path?: string
  arguments?: string
  architecture?: string
  port_forwards?: PortForward[]
  kernel_name?: string
  init_path?: string
  pre_init_script?: string
  stub_profile?: StubProfile
}

export interface EmulationPresetUpdate {
  name?: string
  description?: string
  mode?: EmulationMode
  binary_path?: string
  arguments?: string
  architecture?: string
  port_forwards?: PortForward[]
  kernel_name?: string
  init_path?: string
  pre_init_script?: string
  stub_profile?: StubProfile
}

// ── Kernel types ──

export interface KernelInfo {
  name: string
  architecture: string
  description: string
  file_size: number
  uploaded_at: string
}

export interface KernelListResponse {
  kernels: KernelInfo[]
  total: number
}

export interface EmulationExecResponse {
  stdout: string
  stderr: string
  exit_code: number
  timed_out: boolean
}

// ── Fuzzing types ──

export type FuzzingStatus = 'created' | 'running' | 'stopped' | 'completed' | 'error'
export type CrashExploitability = 'exploitable' | 'probably_exploitable' | 'probably_not' | 'unknown'

export interface FuzzingStats {
  execs_per_sec: number
  total_execs: number
  corpus_count: number
  saved_crashes: number
  saved_hangs: number
  stability: string | number
  bitmap_cvg: string | number
  last_find: number
  run_time: number
}

export interface FuzzingCampaign {
  id: string
  project_id: string
  firmware_id: string
  binary_path: string
  status: FuzzingStatus
  config: Record<string, unknown> | null
  stats: FuzzingStats | null
  crashes_count: number
  container_id: string | null
  error_message: string | null
  started_at: string | null
  stopped_at: string | null
  created_at: string
}

export interface FuzzingCrash {
  id: string
  campaign_id: string
  crash_filename: string
  crash_size: number | null
  signal: string | null
  stack_trace: string | null
  exploitability: CrashExploitability | null
  triage_output: string | null
  finding_id: string | null
  created_at: string
}

export interface FuzzingCrashDetail extends FuzzingCrash {
  crash_input_hex: string | null
}

export interface FuzzingTargetAnalysis {
  binary_path: string
  fuzzing_score: number
  input_sources: string[]
  dangerous_functions: string[]
  network_functions: string[]
  protections: Record<string, unknown>
  recommended_strategy: string
  function_count: number
  imports_of_interest: string[]
  file_size: number
  error?: string | null
}

export interface FuzzingCampaignCreateRequest {
  binary_path: string
  timeout_per_exec?: number
  memory_limit?: number
  dictionary?: string
  seed_corpus?: string[]
  arguments?: string
  environment?: Record<string, string>
  harness_script?: string
  desock?: boolean
}

// ── Component Map types ──

export type ComponentNodeType = 'binary' | 'library' | 'script' | 'config' | 'init_script' | 'kernel_module'

export type ComponentEdgeType =
  | 'links_library'
  | 'imports_functions'
  | 'sources_script'
  | 'executes'
  | 'starts_service'
  | 'configures'

export interface ComponentNode {
  id: string
  label: string
  type: ComponentNodeType
  path: string
  size: number
  metadata: Record<string, unknown>
}

export interface ComponentEdge {
  source: string
  target: string
  type: ComponentEdgeType
  details: Record<string, unknown>
}

export interface ComponentGraph {
  nodes: ComponentNode[]
  edges: ComponentEdge[]
  node_count: number
  edge_count: number
  truncated: boolean
}

// ── Firmware Metadata types ──

export interface FirmwareSection {
  offset: number
  size: number | null
  type: string
  description: string
}

export interface UBootHeader {
  magic: string
  header_crc: string
  timestamp: number
  data_size: number
  load_address: string
  entry_point: string
  data_crc: string
  os_type: string
  architecture: string
  image_type: string
  compression: string
  name: string
}

export interface MTDPartition {
  name: string
  offset: number | null
  size: number
}

export interface FirmwareMetadata {
  file_size: number
  sections: FirmwareSection[]
  uboot_header: UBootHeader | null
  uboot_env: Record<string, string>
  mtd_partitions: MTDPartition[]
}

// ── Firmware Comparison types ──

export interface FileDiffEntry {
  path: string
  status: 'added' | 'removed' | 'modified' | 'permissions_changed'
  size_a: number | null
  size_b: number | null
  perms_a: string | null
  perms_b: string | null
}

export interface FirmwareDiff {
  added: FileDiffEntry[]
  removed: FileDiffEntry[]
  modified: FileDiffEntry[]
  permissions_changed: FileDiffEntry[]
  total_files_a: number
  total_files_b: number
  truncated: boolean
}

export interface FunctionDiffEntry {
  name: string
  status: 'added' | 'removed' | 'modified'
  size_a: number | null
  size_b: number | null
}

export interface BinaryDiff {
  binary_path: string
  functions_added: FunctionDiffEntry[]
  functions_removed: FunctionDiffEntry[]
  functions_modified: FunctionDiffEntry[]
  info_a: Record<string, unknown>
  info_b: Record<string, unknown>
}

// ── Binary Hardening (checksec) types ──

export interface BinaryHardeningRecord {
  path: string
  filename: string
  binary_type: 'executable' | 'shared_library' | string
  size: number
  architecture: string
  bits: number
  endianness: string
  nx: boolean
  canary: boolean
  pie: boolean
  pie_status: 'Full PIE' | 'DSO' | 'No PIE' | string
  relro: 'full' | 'partial' | 'none' | string
  fortify: boolean
  stripped: boolean
  score: number
}

export interface HardeningSummary {
  total_binaries: number
  executable_count: number
  library_count: number
  nx_count: number
  nx_percentage: number
  canary_count: number
  canary_percentage: number
  pie_count: number
  pie_percentage: number
  full_relro_count: number
  full_relro_percentage: number
  partial_relro_count: number
  no_relro_count: number
  average_score: number
}

export interface FirmwareHardeningResponse {
  firmware_id: string
  project_id?: string
  total_binaries?: number
  summary: HardeningSummary
  binaries: BinaryHardeningRecord[]
  cached: boolean
}

export type SecretSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface PrivateKeyFinding {
  path: string
  key_type: string
  encrypted: boolean
  format: string
  preview: string
  severity: SecretSeverity
  line_number?: number
}

export interface CertificateIssue {
  severity: SecretSeverity
  issue: string
}

export interface CertificateFinding {
  path: string
  subject: string
  issuer: string
  not_before: string
  not_after: string
  serial: string
  key_type: string
  key_size: number
  signature_algorithm: string
  self_signed: boolean
  sans: string[]
  wildcard: boolean
  is_expired: boolean
  is_not_yet_valid: boolean
  issues: CertificateIssue[]
}

export interface ShadowAccountFinding {
  username: string
  uid?: number | null
  gid?: number | null
  shell?: string | null
  home_dir?: string | null
  status: string
  hash_type: string
  hash_strength: string
  hash_value?: string | null
  salt?: string | null
  cracked_password?: string | null
  source_file: string
  line_number: number
  severity: SecretSeverity
}

export interface RouterCredentialFinding {
  service: string
  username?: string | null
  password?: string | null
  source_file: string
  line_number?: number | null
  matched_rule: string
  severity: SecretSeverity
}

export interface GenericSecretFinding {
  path: string
  line_number: number
  category: string
  match_text: string
  entropy: number
  severity: SecretSeverity
}

export interface SecretsHarvestSummary {
  total_findings: number
  total_private_keys: number
  unencrypted_private_keys: number
  total_certificates: number
  expired_certificates: number
  total_accounts: number
  empty_password_accounts: number
  cracked_accounts: number
  router_default_credentials: number
  high_entropy_secrets: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
}

export type SecretsSummary = SecretsHarvestSummary

export interface SecretsHarvestResponse {
  project_id: string
  firmware_id: string
  extracted_root: string
  summary: SecretsHarvestSummary
  private_keys: PrivateKeyFinding[]
  certificates: CertificateFinding[]
  accounts: ShadowAccountFinding[]
  router_credentials: RouterCredentialFinding[]
  generic_secrets: GenericSecretFinding[]
  cached?: boolean
}

export interface ExportSecretsFindingsResponse {
  created_count: number
  skipped_count: number
  message: string
}
