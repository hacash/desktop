import { invoke, isTauri } from '@tauri-apps/api/core'

export type Phase = 'stopped' | 'starting' | 'running' | 'stopping' | 'failed'

export interface NodeSnapshot {
  phase: Phase
  embedded?: boolean
  height: string | null
  error: string | null
  network: string
  local_peer?:boolean
  directory?:string
  url?:string
  free_gib?:number
  sync?:string
  stable?:number
  timestamp?:number
  stalled?:boolean
  tip?:string
  peers?:{direction:string;group:string;idle_seconds:number;connected_seconds:number}[]
}

export type NodeCommand = 'node_snapshot' | 'node_start' | 'node_stop' | 'node_directory'

export const desktop = isTauri()

const browserSnapshot: NodeSnapshot = {
  phase: 'stopped',
  height: null,
  error: null,
  network: 'sample-b',
}

export async function nodeCommand(command: NodeCommand): Promise<NodeSnapshot> {
  if (desktop) return invoke<NodeSnapshot>(command)

  if (command === 'node_start') {
    browserSnapshot.phase = 'running'
    browserSnapshot.height = '0'
  } else if (command === 'node_stop') {
    browserSnapshot.phase = 'stopped'
    browserSnapshot.height = null
  }
  return { ...browserSnapshot }
}
