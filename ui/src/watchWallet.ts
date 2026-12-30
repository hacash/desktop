import { computed, ref } from 'vue'
import type { Locale } from './messages'
import { walletErrorCode, walletNative, watchApi, type PublicAccount } from './wallet'

export function useWatchWallet() {
  const accounts = ref<PublicAccount[]>([])
  const selectedAddress = ref('')
  const selected = computed(() => accounts.value.find(account => account.address === selectedAddress.value))
  const pending = ref(false)
  const loaded = ref(!walletNative)
  const error = ref('')

  function setAccounts(next: PublicAccount[], prefer = selectedAddress.value) {
    const index = accounts.value.findIndex(account => account.address === selectedAddress.value)
    accounts.value = next
    selectedAddress.value = next.find(account => account.address === prefer)?.address
      ?? next[Math.min(Math.max(index, 0), next.length - 1)]?.address
      ?? ''
  }

  async function run(action: () => Promise<void>) {
    if (pending.value) return false
    pending.value = true
    error.value = ''
    try {
      await action()
      return true
    } catch (cause) {
      const code = walletErrorCode(cause)
      if (code !== 'cancelled') error.value = code
      return false
    } finally {
      pending.value = false
    }
  }

  function load() {
    return run(async () => {
      if (walletNative) setAccounts((await watchApi.status()).accounts)
      loaded.value = true
    })
  }

  function add(address: string, label: string) {
    return run(async () => {
      if (walletNative) {
        setAccounts((await watchApi.add(address, label)).accounts, address)
      } else {
        if (!/^[1-9A-HJ-NP-Za-km-z]{26,38}$/.test(address)) throw 'invalidAddress'
        if (accounts.value.some(account => account.address === address)) throw 'duplicateAddress'
        setAccounts([...accounts.value, { id: address, address, label, kind: 'watch' }], address)
      }
    })
  }

  function remove(address: string) {
    return run(async () => {
      setAccounts(walletNative
        ? (await watchApi.remove(address)).accounts
        : accounts.value.filter(account => account.address !== address))
    })
  }

  function rename(address: string, label: string) {
    return run(async () => setAccounts((await watchApi.rename(address, label)).accounts, address))
  }

  function importPublic(locale: Locale) {
    return run(async () => {
      const existing = new Set(accounts.value.map(account => account.address))
      const imported = (await watchApi.importPublic(locale)).accounts
      setAccounts(imported, imported.find(account => !existing.has(account.address))?.address)
    })
  }

  function exportPublic(id: string, locale: Locale) {
    return run(async () => { await watchApi.exportPublic([id], locale) })
  }

  return { accounts, selectedAddress, selected, pending, loaded, error, load, add, remove, rename, importPublic, exportPublic }
}

export type WatchWalletState = ReturnType<typeof useWatchWallet>
