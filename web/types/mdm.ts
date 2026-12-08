export type Platform = 'hatos' | 'fedora' | 'windows' | 'macos' | 'ios' | 'android'
export type FormFactor = 'mobile' | 'iot' | 'desktop' | 'server'
export type EnrollmentState = 'standalone' | 'pending' | 'enrolled' | 'revoked'
export type AdvisorySeverity = 'critical' | 'important' | 'moderate' | 'low' | 'unknown'

export interface InstalledPackage {
  name: string
  epoch: number
  version: string
  release: string
  arch: string
}

export interface AvailableUpdate {
  name: string
  current_version: string | null
  available_version: string
  arch: string
  repository: string
  advisory_id: string | null
  severity: AdvisorySeverity | null
}

export interface SecurityAdvisory {
  id: string
  title: string
  severity: AdvisorySeverity
  cves: string[]
  packages: string[]
  issued_at: string | null
}

export interface PackageSummary {
  installed_count: number
  updates_available_count: number
  security_updates_count: number
  highest_severity: AdvisorySeverity | null
}

export interface PackageInventory {
  collected_at: string
  summary: PackageSummary
  installed: InstalledPackage[]
  updates: AvailableUpdate[]
  security_advisories: SecurityAdvisory[]
}

export interface DeviceSpec {
  target_os_version: string | null
  policies: Record<string, string>
  packages: string[]
}

export interface FlatpakApp {
  app_id: string
  name: string
  version: string
  branch: string
  origin: string
  installation: 'system' | 'user'
  runtime: string | null
}

export interface FlatpakRemote {
  name: string
  url: string
  installation: 'system' | 'user'
  filtered: boolean
  disabled: boolean
}

export interface FlatpakUpdate {
  app_id: string
  branch: string
  origin: string
  version: string | null
}

export interface FlatpakSummary {
  installed_count: number
  remotes_count: number
  updates_available_count: number
}

export interface FlatpakInventory {
  collected_at: string
  summary: FlatpakSummary
  apps: FlatpakApp[]
  remotes: FlatpakRemote[]
  updates: FlatpakUpdate[]
}

export interface FirmwareDevice {
  device_id: string
  name: string
  vendor: string
  current_version: string
  available_version: string | null
  security_update: boolean
  embargoed: boolean
}

export interface FirmwareSummary {
  hsi_level: string | null
  device_count: number
  pending_updates: number
  pending_security_updates: number
}

export interface FirmwareInventory {
  collected_at: string
  summary: FirmwareSummary
  devices: FirmwareDevice[]
}

export interface VolumeEncryptionStatus {
  mount_point: string
  device_path: string
  backend: 'luks2' | 'stratis' | 'unencrypted' | 'unknown'
  encrypted: boolean
  cipher?: string | null
  keyslot_count?: number | null
  tpm2_bound: boolean
  clevis_bound: boolean
  stratis_pool?: string | null
}

export interface DiskEncryptionPosture {
  root_encrypted: boolean
  home_encrypted: boolean
  tpm2_auto_unlock: boolean
  compliant: boolean
  volumes: VolumeEncryptionStatus[]
  notes: string[]
}

export interface DeviceStatus {
  os_version: string
  compliant: boolean
  last_seen: string
  package_summary: PackageSummary
  facts: Record<string, string>
  reboot_required?: boolean
  flatpak_summary?: FlatpakSummary | null
  firmware_summary?: FirmwareSummary | null
  disk_encryption?: DiskEncryptionPosture | null
}

export interface DeviceRecord {
  id: string
  hostname: string
  platform: Platform
  form_factor: FormFactor
  enrollment: EnrollmentState
  spec: DeviceSpec
  status: DeviceStatus
}

export interface DeviceListResponse {
  devices: DeviceRecord[]
}

export type AdminRole = 'owner' | 'admin' | 'viewer'

export interface AdminUser {
  id: string
  email: string
  display_name: string
  role: AdminRole
  created_at: string
}

export interface AdminSessionInfo {
  user: AdminUser
  csrf_token: string
  expires_at: string
}

export interface BootstrapCompleteRequest {
  token: string
  email: string
  display_name: string
  credential_id: string
  public_key_b64: string
  label?: string | null
}

export interface PasskeyChallengeResponse {
  challenge_id: string
  challenge_b64: string
  rp_id: string
  expires_at: string
}

export interface PasskeyAssertionRequest {
  challenge_id: string
  credential_id: string
  signature_b64: string
  sign_count?: number
}
