// Only count the node's own height. Peer advertisements are estimates.
export interface Sample { time: number; height: number }

export function sampleRate(history: Sample[], height: number | null, time: number) {
  const last = history.at(-1)
  if (height === null || (last && (last.height > height || time - last.time > 12000))) history.length = 0
  if (height === null) return null
  history.push({ time, height })
  while (history.length > 1 && history[0].time < time - 30000) history.shift()
  const elapsed = (time - history[0].time) / 1000
  return elapsed >= 4 ? (height - history[0].height) / elapsed : null
}

// Compare the most recent six seconds with the earlier part of the window.
// A sudden change in block workload makes the old ETA misleading.
export function speedChanged(history: Sample[]) {
  const last = history.at(-1)
  if (!last) return false
  const first = history[0]
  const split = history.slice().reverse().find(sample => last.time - sample.time >= 6000)
  if (!split || split.time - first.time < 6000) return false
  const before = (split.height - first.height) / (split.time - first.time)
  const recent = (last.height - split.height) / (last.time - split.time)
  return Math.max(before, recent) > 4 * Math.min(before, recent)
}

export function progress(height: string | null, target: number | null | undefined, synced: boolean) {
  if (height === null || target == null || !Number.isSafeInteger(target) || target < 0) return null
  const remaining = Math.max(0, target - Number(height))
  // Reaching the announced height alone doesn't mean that application has finished.
  const percent = !remaining && synced ? 100
    : !remaining ? null : Math.min(99.99, Math.floor(Number(height) * 10000 / target) / 100)
  return { remaining, percent }
}

export function duration(seconds: number, zh: boolean) {
  const minutes = Math.ceil(seconds / 60)
  if (minutes < 1 || seconds < 60) return zh ? '不到 1 分钟' : '< 1 min'
  if (minutes < 60) return zh ? `${minutes} 分钟` : `${minutes} min`
  const hours = Math.floor(minutes / 60)
  const rest = minutes % 60
  return (zh ? `${hours} 小时` : `${hours} h`) + (!rest ? '' : zh ? ` ${rest} 分钟` : ` ${rest} min`)
}
