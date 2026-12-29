import { invoke } from '@tauri-apps/api/core'
import { desktop } from './node'

export type IndexMode = 'none' | 'light' | 'full' | 'external'

export interface ExplorerSettings {
  mode: IndexMode
  runtime: 'tokio' | 'async'
  fullnode_url: string
  contract_node_url: string | null
  external_hascan_url: string | null
  light_blocks: number
  cache_enabled: boolean
}

export interface ExplorerStatus {
  mode: IndexMode
  phase: string
  running?: boolean
  identity?: 'not_applicable' | 'verified' | 'unverified'
  origin?: string | null
  index_origin?: string | null
  first_height?: number | null
  checkpoint_height?: number | null
  height_at_start?: number | null
  target_height?: number | null
  database_path?: string | null
  data_dir?: string | null
  ranking_height?: number | null
  ranking_state?: string | null
  ranking_error?: string | null
  coverage_state?: 'complete' | 'partial' | 'unavailable' | null
  message?: string | null
  error?: string | null
}

const defaults: ExplorerSettings = {
  mode: 'none',
  runtime: 'tokio',
  fullnode_url: 'http://127.0.0.1:8082',
  contract_node_url: null,
  external_hascan_url: null,
  light_blocks: 2_016,
  cache_enabled: false,
}

export const defaultStatus: ExplorerStatus = { mode: 'none', phase: 'stopped' }

export async function readExplorer() {
  if (!desktop) return { draft: { ...defaults }, status: { ...defaultStatus } }
  return invoke<{ draft: ExplorerSettings; status: ExplorerStatus }>('explorer_settings')
}

export async function saveExplorer(settings: ExplorerSettings): Promise<ExplorerStatus> {
  if (!desktop) return { ...defaultStatus, mode: settings.mode }
  return invoke('save_explorer_settings', { settings })
}

export function explorerStatus(): Promise<ExplorerStatus> {
  return invoke('explorer_status')
}

export function startExplorer(): Promise<ExplorerStatus> {
  return invoke('start_explorer')
}

export function stopExplorer(): Promise<ExplorerStatus> {
  return invoke('stop_explorer')
}

export function pauseIndex(paused: boolean): Promise<ExplorerStatus> {
  return invoke('set_index_paused', { paused })
}

export function launchExplorer(query: string | null): Promise<void> {
  return invoke('launch_embedded_explorer', { query })
}

export function launchWalletDetail(kind: string, value: string, expected: ExplorerSettings): Promise<void> {
  return invoke('launch_embedded_explorer', { query: null, detail: { kind, value, expected } })
}

export function normalizeSettings(settings: ExplorerSettings): ExplorerSettings {
  return {
    ...settings,
    fullnode_url: settings.fullnode_url.trim(),
    contract_node_url: settings.contract_node_url?.trim() || null,
    external_hascan_url: settings.external_hascan_url?.trim() || null,
  }
}

export function isHttpEndpoint(value: string): boolean {
  try {
    const url = new URL(value)
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash
  } catch {
    return false
  }
}

export function validLightBlocks(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 1 && value <= 100_000
}

type Validation = 'invalidNode' | 'invalidContract' | 'invalidIndex' | 'invalidRetained'

export function validateSettings(settings: ExplorerSettings): Validation | undefined {
  if (!isHttpEndpoint(settings.fullnode_url)) return 'invalidNode'
  if (settings.contract_node_url && !isHttpEndpoint(settings.contract_node_url)) return 'invalidContract'
  if (settings.external_hascan_url ? !isHttpEndpoint(settings.external_hascan_url) : settings.mode === 'external') {
    return 'invalidIndex'
  }
  if (!validLightBlocks(settings.light_blocks)) {
    return 'invalidRetained'
  }
}
