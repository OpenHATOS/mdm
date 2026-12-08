import type {
  DeviceListResponse,
  DeviceRecord,
  FirmwareInventory,
  FlatpakInventory,
  PackageInventory,
} from '~/types/mdm'

export function useMdmApi() {
  const config = useRuntimeConfig()
  const baseUrl = String(config.public.apiBase).replace(/\/$/, '')

  async function listDevices(needsSecurityPatches = false): Promise<DeviceRecord[]> {
    const query = needsSecurityPatches ? '?needs_security_patches=true' : ''
    const res = await $fetch<DeviceListResponse>(`${baseUrl}/api/v1/devices${query}`)
    return res.devices
  }

  async function getDevice(id: string): Promise<DeviceRecord> {
    return $fetch<DeviceRecord>(`${baseUrl}/api/v1/devices/${encodeURIComponent(id)}`)
  }

  async function getDevicePackages(
    id: string,
    opts?: { securityOnly?: boolean; search?: string },
  ): Promise<PackageInventory> {
    const params = new URLSearchParams()
    if (opts?.securityOnly) params.set('security_only', 'true')
    if (opts?.search?.trim()) params.set('search', opts.search.trim())
    const qs = params.toString() ? `?${params.toString()}` : ''
    return $fetch<PackageInventory>(`${baseUrl}/api/v1/devices/${encodeURIComponent(id)}/packages${qs}`)
  }

  async function getDeviceFlatpaks(id: string): Promise<FlatpakInventory> {
    return $fetch<FlatpakInventory>(`${baseUrl}/api/v1/devices/${encodeURIComponent(id)}/flatpaks`)
  }

  async function getDeviceFirmware(id: string): Promise<FirmwareInventory> {
    return $fetch<FirmwareInventory>(`${baseUrl}/api/v1/devices/${encodeURIComponent(id)}/firmware`)
  }

  async function checkHealth(): Promise<string> {
    return $fetch<string>(`${baseUrl}/healthz`, { responseType: 'text' })
  }

  return {
    baseUrl,
    listDevices,
    getDevice,
    getDevicePackages,
    getDeviceFlatpaks,
    getDeviceFirmware,
    checkHealth,
  }
}
