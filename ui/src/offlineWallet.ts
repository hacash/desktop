import { onMounted, onUnmounted, ref } from 'vue'
import { offlineApi, walletErrorCode, walletNative, type WalletPreview, type WalletSnapshot } from './wallet'

export function useOfflineWallet() {
  const snapshot = ref<WalletSnapshot | null>(null)
  const pending = ref(false)
  const error = ref('')
  const preview = ref<WalletPreview | null>(null)
  let generation = 0

  function setSnapshot(value: WalletSnapshot) {
    snapshot.value = value
    if (value.status === 'locked') preview.value = null
  }

  async function run(task: () => Promise<void>) {
    if (!walletNative || pending.value) return false
    generation++
    pending.value = true
    error.value = ''
    try {
      await task()
      return true
    } catch (cause) {
      const code = walletErrorCode(cause)
      if (code !== 'cancelled') error.value = code
      if (code === 'locked') preview.value = null
      return false
    } finally {
      pending.value = false
    }
  }

  function refresh() {
    return run(async () => setSnapshot(await offlineApi.status()))
  }

  let timer: number | undefined
  let polling = false
  onMounted(() => {
    if (!walletNative) return
    void refresh()
    timer = window.setInterval(async () => {
      if (polling || pending.value || !snapshot.value) return
      polling = true
      const observed = generation
      try {
        const state = await offlineApi.status()
        if (observed === generation) setSnapshot(state)
      } catch {
        // An explicit retry or the next operation reports command failures.
      } finally {
        polling = false
      }
    }, 3000)
  })
  onUnmounted(() => window.clearInterval(timer))

  function update(action: () => Promise<WalletSnapshot>) {
    return run(async () => setSnapshot(await action()))
  }

  function openPreview(action: () => Promise<WalletPreview>) {
    return run(async () => { preview.value = await action() })
  }

  function confirmPreview() {
    const id = preview.value?.previewId
    if (!id || pending.value) return Promise.resolve(false)
    return run(async () => {
      try {
        setSnapshot(await offlineApi.confirm(id))
      } finally {
        preview.value = null
      }
    })
  }

  function discardPreview() {
    const id = preview.value?.previewId
    preview.value = null
    return id ? run(async () => { await offlineApi.cancel(id) }) : Promise.resolve(true)
  }

  return { snapshot, pending, error, preview, refresh, update, openPreview, confirmPreview, discardPreview, run }
}
