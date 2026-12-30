<script setup lang="ts">
import { computed, ref } from 'vue'
import { Activity, ArrowRight, CheckCircle2, Globe2, HardDrive, Play, RefreshCw, Server, Square } from 'lucide-vue-next'
import { useI18n } from './i18n'
import { desktop, type NodeCommand, type NodeSnapshot } from './node'
import { copyWalletText } from './wallet'
import { duration, progress } from './sync'

const props = defineProps<{
  node: NodeSnapshot
  pending: NodeCommand | null
  error: string
  status: string
  rate: number | null
  variableRate: boolean
}>()
defineEmits<{ command: [command: NodeCommand, local?: boolean] }>()
const { m, locale, number } = useI18n()
const labels = computed(() => m.value.node)
const local = ref(!!props.node.local_peer)
const running = computed(() => props.node.phase === 'running')
const editable = computed(() => ['stopped', 'failed'].includes(props.node.phase) && !props.pending)
const synced = computed(() => running.value && props.node.sync === 'synced')
const stats = computed(() => progress(props.node.height, props.node.sync_target, synced.value))
const timestamp = computed(() => props.node.timestamp ? new Date(props.node.timestamp * 1000).toLocaleString(locale.value) : '—')
const friendlyError = computed(() => {
  const error = props.error || props.node.error
  if (!error) return ''
  if (error === 'Loopback API unavailable') return labels.value.waiting
  if (error === 'Mainnet directory locked') return labels.value.lockedDir
  if (error === 'Less than 1 GiB free') return labels.value.space
  if (/address already in use|addrinuse/i.test(error)) return labels.value.port
  return error
})
const report = computed(() => {
  const {network, phase, sync, height, sync_target, stable, free_gib, peers} = props.node
  return JSON.stringify({network, phase, sync, height, sync_target, stable, free_gib, peers}, null, 2)
})
const copied = ref(false)
</script>

<template>
  <div class="page-heading">
    <div><h1>{{ m.nav.node }}</h1><p>{{ node.embedded === false ? labels.externalOnly : labels.resume }}</p></div>
    <span class="chip" :class="friendlyError ? 'danger' : synced ? 'ready' : 'network'" role="status"><i></i>{{ status }}</span>
  </div>
  <section v-if="node.embedded !== false" class="panel workspace-panel node-panel">
    <fieldset v-if="!running && desktop" class="sync-options" :disabled="!editable || node.local_peer_locked">
      <legend>{{ labels.source }}</legend>
      <div>
        <label v-for="choice in [false, true]" :key="String(choice)" :class="{ selected: local === choice }">
          <component :is="choice ? Server : Globe2" :size="19" />
          <strong>{{ choice ? labels.local : labels.public }}</strong>
          <input v-model="local" type="radio" name="sync-peer" :value="choice" />
          <small>{{ choice ? labels.localHint : labels.publicHint }}</small>
        </label>
      </div>
      <p v-if="node.local_peer_locked" class="wallet-muted">{{ labels.locked }}</p>
    </fieldset>
    <div v-else class="sync-board">
      <div class="panel-heading">
        <span class="module-icon violet"><Activity :size="22" /></span>
        <div><h2>{{ labels.progress }}</h2><p>{{ node.local_peer ? '127.0.0.1:3337' : labels.public }} · {{ labels.peers }} {{ node.peers?.length ?? '—' }}</p></div>
        <strong v-if="stats?.percent != null" class="panel-end sync-percent">{{ number(stats.percent) }}%</strong>
      </div>
      <div v-if="stats?.percent != null" class="progress-meter" role="progressbar" :aria-label="labels.progress" :aria-valuenow="stats.percent">
        <span v-if="stats.percent" :style="{width: stats.percent + '%'}"></span>
      </div>
      <p v-else class="wallet-muted">{{ stats ? labels.finalizing : labels.noTarget }}</p>
      <dl class="sync-numbers">
        <div><dt>{{ labels.height }}</dt><dd data-testid="node-height">{{ node.height == null ? '—' : number(Number(node.height)) }}</dd></div>
        <div><dt>{{ labels.target }}</dt><dd data-testid="node-target">{{ node.sync_target == null ? '—' : number(node.sync_target) }}</dd></div>
        <div><dt>{{ labels.remaining }}</dt><dd>{{ stats ? number(stats.remaining) : '—' }}</dd></div>
        <div v-if="!synced"><dt>{{ labels.speed }}</dt><dd>{{ rate == null ? '—' : number(Math.round(rate * 10) / 10) + ' ' + labels.perSecond }}</dd></div>
        <div v-if="!synced"><dt>{{ labels.eta }}</dt><dd>{{ variableRate && stats?.remaining ? labels.variable : rate && stats?.remaining ? duration(stats.remaining / rate, locale === 'zh-CN') : '—' }}</dd></div>
        <div v-else><dt>{{ labels.stable }}</dt><dd>{{ node.stable == null ? '—' : number(node.stable) }}</dd></div>
      </dl>
      <p v-if="node.stalled" class="notice error" role="alert">{{ labels.stalled }}</p>
      <p v-else-if="synced" class="form-feedback"><CheckCircle2 :size="16" /> {{ labels.ready }}</p>
      <p v-else-if="!node.error && node.peers?.length === 0" class="notice">{{ node.local_peer ? labels.localWait : labels.networkWait }}</p>
      <p v-else-if="stats" class="wallet-muted">
        <template v-if="node.tx_count != null">{{ labels.lastBlock }} {{ number(node.tx_count) }} {{ labels.transactions }} · </template>{{ labels.estimate }}
      </p>
    </div>
    <p v-if="friendlyError" class="notice error" role="alert">{{ friendlyError }}</p>
    <p v-if="node.free_gib != null && node.free_gib < 5" class="notice error">{{ labels.low }}</p>
    <div class="action-row">
      <a v-if="synced" href="#explorer" class="button primary">{{ labels.next }}<ArrowRight :size="16"/></a>
      <button v-if="!running && node.phase !== 'stopping'" type="button" class="button primary" :disabled="!editable" @click="$emit('command','node_start',local)"><Play :size="16" />{{ labels.start }}</button>
      <button v-if="running || ['starting','stopping'].includes(node.phase)" type="button" class="button secondary" :disabled="!!pending || node.phase === 'stopping'" @click="$emit('command','node_stop')"><Square :size="15" />{{ labels.stop }}</button>
      <button type="button" class="button secondary" :disabled="!!pending" @click="$emit('command','node_snapshot')"><RefreshCw :size="15" />{{ m.shared.refresh }}</button>
    </div>
  </section>
  <section v-if="desktop && node.embedded !== false" class="panel workspace-panel node-panel">
    <h2><HardDrive :size="18" /> {{ labels.storage }}</h2>
    <dl class="node-meta">
      <div><dt>{{ labels.directory }}</dt><dd><code>{{ node.directory }}</code> · {{ node.free_gib ?? '—' }} GiB {{ labels.free }}
        <button v-if="editable" class="text-button" @click="$emit('command','node_directory')">{{ labels.choose }}</button></dd></div>
      <div><dt>{{ labels.api }}</dt><dd><code>{{ node.url }}</code> · {{ labels.apiHint }}</dd></div>
      <div v-if="node.tip"><dt>{{ labels.latest }}</dt><dd>{{ timestamp }} · {{ labels.stable }} #{{ node.stable }}<br><code>{{ node.tip }}</code></dd></div>
    </dl>
    <details v-if="node.peers?.length"><summary>{{ labels.peers }} · {{ node.peers.length }}</summary>
      <p v-for="(peer, i) in node.peers" :key="i">{{ peer.direction }} · {{ peer.group }} · {{ locale === 'zh-CN' ? '在线' : 'Connected' }} {{ peer.connected_seconds }}s · {{ locale === 'zh-CN' ? '空闲' : 'Idle' }} {{ peer.idle_seconds }}s</p>
    </details>
    <details><summary>{{ labels.diagnostics }}</summary><pre>{{ report }}</pre>
      <button class="text-button" @click="copyWalletText(report).then(ok => copied = ok)">{{ labels.copy }} {{ copied ? '✓' : '' }}</button>
    </details>
  </section>
</template>

<style scoped>
.node-panel { grid-template-columns: minmax(0, 1fr); gap: 17px; }
.sync-options { margin: 0; padding: 0; width: 100%; border: 0; min-width: 0; }
.sync-options legend { font-size: 17px; font-weight: 700; margin-bottom: 13px; }
.sync-options > div { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(100%,230px),1fr)); gap: 12px; }
.sync-options label { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 9px; border: 1px solid var(--line); padding: 17px; border-radius: 10px; font-size: 14px; cursor: pointer; }
.sync-options label.selected { background: #f6f5ff; border-color: #7764d9; color: var(--accent); }
.sync-options input { accent-color: var(--accent); width: 16px; height: 16px; }
.sync-options small { grid-column: 1/-1; font-size: 13px; color: var(--muted); line-height: 1.6; }
.sync-board { display: grid; width: 100%; gap: 17px; }
.sync-percent { font-size: 26px; color: var(--accent); font-variant-numeric: tabular-nums; }
.progress-meter { height: 9px; }
.progress-meter span { background: linear-gradient(95deg,#5146ba,#8c72ec); }
@media (prefers-reduced-motion: no-preference) { .progress-meter span { transition: width .4s ease; } }
.sync-numbers { display: grid; grid-template-columns: repeat(auto-fit,minmax(113px,1fr)); gap: 16px; margin: 0; }
.sync-numbers dd { margin-top: 5px; font-size: 17px; font-weight: 680; font-variant-numeric: tabular-nums; }
.node-meta { width: 100%; margin: 0; }
.node-meta > div { display: grid; grid-template-columns: 128px 1fr; padding: 9px 0; gap: 6px; align-items: baseline; }
.node-meta > div + div { border-top: 1px solid var(--line); }
dt, details { color: var(--muted); font-size: 13px; }
dd { margin: 0; overflow-wrap: anywhere; }
.node-meta dd { font-size: 13px; line-height: 1.7; }
summary { cursor: pointer; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
