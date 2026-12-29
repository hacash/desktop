<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { launchWalletDetail, readExplorer, type ExplorerSettings } from './explorer'
import { useI18n } from './i18n'
import type { TxCenterState } from './txCenter'

const props = withDefaults(defineProps<{
  tx: TxCenterState
  query: string
  profile?: string
  kind?: 'tx' | 'address' | 'block'
}>(), { kind: 'address' })
const { locale } = useI18n()
const zh = computed(() => locale.value === 'zh-CN')
const error = ref('')
const busy = ref(false)
const pending = ref<{ expected: ExplorerSettings; destinations: string[] } | null>(null)
const source = computed(() => props.tx.source.value)
const enabled = computed(() => source.value?.chainId === '0' && source.value.chainIdentityVerified &&
  (!props.profile || props.profile === 'hac-mainnet-v1'))
const walletUrl = computed(() => {
  const report = props.tx.sourceReport.value
  return report?.sources.find(s => s.id === report.activeId)?.url
})
watch([walletUrl, enabled, () => props.query, () => props.kind], () => {
  pending.value = null
  error.value = ''
})
async function open(confirmed = false) {
  if (!enabled.value || busy.value) return
  const { query, kind } = props
  const url = walletUrl.value
  busy.value = true
  error.value = ''
  try {
    const expected = confirmed && pending.value ? pending.value.expected : (await readExplorer()).draft
    if (!enabled.value || url !== walletUrl.value || query !== props.query || kind !== props.kind) return
    const destinations = [...new Set([expected.fullnode_url, expected.contract_node_url,
      expected.mode === 'external' ? expected.external_hascan_url : null].filter((s): s is string => !!s))]
    if (!confirmed && destinations.some(s => s !== url)) {
      pending.value = { expected, destinations }
      return
    }
    pending.value = null
    await launchWalletDetail(kind, query, expected)
  } catch (e) {
    error.value = String(e)
  } finally {
    busy.value = false
  }
}
</script>
<template>
  <button v-if="enabled && !pending" type="button" class="text-button" :disabled="busy" @click="open()">{{ zh ? '浏览器核对' : 'View in explorer' }} ↗</button>
  <span v-if="enabled && pending" class="notice">
    {{ zh ? '允许浏览器向以下服务查询此信息？' : 'Allow Explorer to share this query with these services?' }}
    <code v-for="url in pending.destinations" :key="url">{{ url }}</code>
    <button type="button" class="button secondary" :disabled="busy" @click="open(true)">{{ zh ? '允许本次查询' : 'Allow once' }}</button>
    <button type="button" class="text-button" @click="pending = null">{{ zh ? '取消' : 'Cancel' }}</button>
  </span>
  <small v-if="error" role="alert">{{ error }}</small>
</template>
<style scoped>
code { display: block; overflow-wrap: anywhere; white-space: normal; }
</style>
