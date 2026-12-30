<script setup lang="ts">
import {
  Activity, ArrowUpRight, Check, CircleAlert, Compass, Database, Globe2, HardDrive, History,
  Layers3, Link2, Pause, Play, RefreshCw, Search, Server, Settings2, Square, Trophy, Unplug,
} from 'lucide-vue-next'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { desktop, type NodeSnapshot } from './node'
import { interpolate, useI18n } from './i18n'
import {
  defaultStatus, explorerStatus, isHttpEndpoint, launchExplorer, normalizeSettings, pauseIndex, readExplorer,
  saveExplorer, startExplorer, stopExplorer, validLightBlocks, validateSettings,
  type ExplorerSettings, type ExplorerStatus, type IndexMode,
} from './explorer'

const props = defineProps<{ node: NodeSnapshot | null; search: { text: string; id: number } }>()
const emit = defineEmits<{ mode: [value: IndexMode]; 'search-handled': [id: number] }>()
const { m, locale, number } = useI18n()

const modes = [
  { id: 'none', icon: Compass },
  { id: 'light', icon: Layers3 },
  { id: 'full', icon: Database },
  { id: 'external', icon: Link2 },
] as const

const draft = ref<ExplorerSettings | null>(null)
const committed = ref<ExplorerSettings | null>(null)
const status = ref<ExplorerStatus>(defaultStatus)
const request = ref<'load' | 'save' | 'start' | 'stop' | 'open' | 'pause' | 'resume' | null>(null)
const actionError = ref('')
const refreshError = ref('')
const feedback = ref<'saved' | 'previewSaved' | null>(null)
const validationError = ref<ReturnType<typeof validateSettings>>()
const search = ref(props.search.text)
const busy = computed(() => request.value !== null)
const editable = computed(() => !busy.value && !['starting', 'stopping'].includes(phase.value))
const statusMode = computed(() => status.value.mode ?? committed.value?.mode ?? 'none')
const phase = computed(() => status.value.phase)
const active = computed(() => status.value.running ?? (!['stopped', 'failed', 'error', 'disconnected', 'paused'].includes(phase.value) || !!status.value.origin))
const canOpen = computed(() => desktop && !busy.value && !!status.value.origin && !['starting', 'stopping'].includes(phase.value))
const localEndpoint = computed(() => !!props.node?.url && draft.value?.fullnode_url.trim() === props.node.url)
const localReady = computed(() => props.node?.phase === 'running' && props.node.height != null)
const zh = computed(() => locale.value === 'zh-CN')
const launchLabel = computed(() => {
  if (request.value === 'start') return statusLabel.value
  if (request.value === 'open') return zh.value ? '正在打开…' : 'Opening…'
  if (canOpen.value) return m.value.explorer.open
  if (dirty.value) return zh.value ? '保存、启动并打开' : 'Save, start and open'
  return zh.value ? '启动并打开浏览器' : 'Start and open Explorer'
})
const statusTone = computed(() => ['failed', 'error'].includes(phase.value) ? 'danger' : active.value && !['starting', 'connecting', 'stopping'].includes(phase.value) ? 'ready' : 'neutral')
const dirty = computed(() => !!draft.value && JSON.stringify(normalizeSettings(draft.value)) !== JSON.stringify(committed.value))
const statusLabel = computed(() => {
  const labels = m.value.phase
  if (request.value === 'start') return draft.value?.mode === 'external' ? labels.connecting : labels.starting
  if (request.value === 'stop') return labels.stopping
  if (request.value === 'pause') return labels.pausing
  if (request.value === 'resume') return labels.resuming
  if (phase.value === 'running' && statusMode.value === 'external') return labels.connected
  return Object.hasOwn(labels, phase.value) ? labels[phase.value as keyof typeof labels] : m.value.shared.unknown
})
const coverage = computed(() => status.value.coverage_state ? m.value.explorer.coverageState[status.value.coverage_state] ?? '—' : '—')
const first = computed(() => status.value.first_height ?? (statusMode.value === 'full' ? 1 : null))
const current = computed(() => status.value.checkpoint_height)
const target = computed(() => status.value.target_height)
const progress = computed(() => {
  if (target.value == null || first.value == null || target.value < first.value) return null
  return Math.max(0, Math.min(1, ((current.value ?? first.value - 1) - first.value + 1) / (target.value - first.value + 1)))
})
const remaining = computed(() => target.value != null && first.value != null && target.value >= first.value
  ? Math.max(0, target.value - (current.value ?? first.value - 1))
  : null)
const percentage = computed(() => progress.value == null ? '—'
  : progress.value === 1 ? '100%'
  : progress.value > 0 && progress.value < 0.001 ? '<0.1%'
  : `${(Math.floor(progress.value * 1000) / 10).toFixed(1)}%`)
const isLocal = computed(() => ['light', 'full'].includes(statusMode.value))
const sourceSettings = computed(() => committed.value ?? draft.value)
const issue = computed(() => validationError.value ? m.value.explorer[validationError.value] : actionError.value || status.value.error || refreshError.value)
const rankLabel = computed(() => {
  if (statusMode.value === 'none') return m.value.explorer.rankRequired
  if (status.value.ranking_height != null) {
    const snapshot = `#${height(status.value.ranking_height)}`
    const progress = status.value.ranking_state === 'building' ? m.value.explorer.rankBuilding
      : status.value.ranking_state === 'stale' ? m.value.explorer.rankStale : ''
    return [snapshot, progress, m.value.explorer.rankScope].filter(Boolean).join(' · ')
  }
  if (status.value.ranking_state === 'unavailable') return m.value.explorer.rankUnavailable
  if (status.value.ranking_state === 'building') return m.value.explorer.rankBuilding
  return m.value.explorer.rankNotReported
})

function height(value: number | null | undefined): string {
  return value == null ? '—' : number(value)
}

function assignDraft(settings: ExplorerSettings) {
  committed.value = normalizeSettings(settings)
  draft.value = { ...committed.value }
  emit('mode', settings.mode)
}

async function load() {
  request.value = 'load'
  actionError.value = ''
  try {
    const value = await readExplorer()
    assignDraft(value.draft)
    status.value = value.status
  } catch (error) {
    actionError.value = String(error)
  } finally {
    request.value = null
  }
  acceptSearch()
}

let refreshing = false
let poll: number | undefined
let revision = 0
async function refresh() {
  if (!desktop || busy.value || refreshing || !draft.value || document.visibilityState !== 'visible') return
  refreshing = true
  const previous = revision
  try {
    const next = await explorerStatus()
    if (previous === revision) {
      status.value = next
      refreshError.value = ''
    }
  } catch (error) {
    if (previous === revision) refreshError.value = String(error)
  } finally {
    refreshing = false
    if (previous !== revision) void refresh()
  }
}

watch(locale, () => {
  revision++
  refreshError.value = ''
  actionError.value = ''
  void refresh()
})

async function configure(action: 'save' | 'start' | 'stop', launch = false, query: string | null = null) {
  if (busy.value || !draft.value) return
  const settings = normalizeSettings(draft.value)
  validationError.value = undefined
  if (action !== 'stop') {
    const validation = validateSettings(settings)
    validationError.value = validation
    if (validation) return
  }
  if (!desktop && action !== 'save') return
  actionError.value = ''
  feedback.value = null
  revision++
  request.value = action
  try {
    if (action === 'save' || (action === 'start' && dirty.value)) {
      status.value = await saveExplorer(settings)
      assignDraft(settings)
    }
    if (action === 'save') feedback.value = desktop ? 'saved' : 'previewSaved'
    if (action === 'start') {
      status.value = await startExplorer()
      if (launch && status.value.origin && !status.value.error) {
        request.value = 'open'
        await launchExplorer(query)
      }
    }
    if (action === 'stop') status.value = await stopExplorer()
  } catch (error) {
    actionError.value = String(error)
  } finally {
    request.value = null
    void refresh()
  }
}

async function open(withSearch = false) {
  if (busy.value || !draft.value || (withSearch && !search.value.trim())) return
  if (!active.value) return configure('start', true, withSearch ? search.value.trim() : null)
  if (!canOpen.value) return
  request.value = 'open'
  actionError.value = ''
  try {
    await launchExplorer(withSearch ? search.value.trim() || null : null)
  } catch (error) {
    actionError.value = String(error)
  } finally {
    request.value = null
  }
}

async function togglePause() {
  if (!active.value || busy.value) return
  const paused = phase.value !== 'paused'
  actionError.value = ''
  revision++
  request.value = paused ? 'pause' : 'resume'
  try {
    status.value = await pauseIndex(paused)
  } catch (error) {
    actionError.value = String(error)
  } finally {
    request.value = null
    void refresh()
  }
}

function selectMode(mode: IndexMode) {
  if (!editable.value || !draft.value) return
  if (mode !== 'light' && !validLightBlocks(draft.value.light_blocks) && committed.value) {
    draft.value.light_blocks = committed.value.light_blocks
  }
  const external = draft.value.external_hascan_url?.trim()
  if (mode !== 'external' && external && !isHttpEndpoint(external)) {
    draft.value.external_hascan_url = committed.value?.external_hascan_url ?? null
  }
  draft.value.mode = mode
  validationError.value = undefined
  actionError.value = ''
  feedback.value = null
}

function acceptSearch() {
  if (!props.search.id) return
  search.value = props.search.text
  emit('search-handled', props.search.id)
  if (canOpen.value) void open(true)
  else document.querySelector('.explorer-search')?.scrollIntoView({ block: 'center' })
}

watch(() => props.search.id, () => {
  if (draft.value) acceptSearch()
})

onMounted(() => {
  void load()
  if (desktop) {
    document.addEventListener('visibilitychange', refresh)
    poll = window.setInterval(refresh, 1500)
  }
})
onUnmounted(() => {
  document.removeEventListener('visibilitychange', refresh)
  window.clearInterval(poll)
})
</script>

<template>
  <div class="page-heading explorer-heading">
    <div><h1>{{ m.nav.explorer }}</h1><p>{{ m.explorer.description }}</p></div>
    <button type="button" class="button primary" :disabled="!desktop || !draft || busy || (active && !canOpen)" @click="open()"><Compass :size="16" />{{ launchLabel }}<ArrowUpRight :size="15" /></button>
  </div>

  <p v-if="!desktop" class="notice explorer-preview"><CircleAlert :size="17" />{{ m.explorer.preview }}</p>
  <p v-if="!draft && issue" class="notice error" role="alert">{{ issue }} <button class="text-button" type="button" @click="load">{{ m.shared.retry }}</button></p>
  <p v-else-if="!draft" class="notice" role="status">{{ m.explorer.loading }}</p>
  <template v-else>
    <div v-if="desktop && node?.embedded" class="notice explorer-local">
      <Server :size="17" />
      <template v-if="localEndpoint">
        <span v-if="localReady">{{ m.nav.node }} · #{{ number(Number(node.height)) }} · {{ node.sync === 'synced' ? m.node.sync.synced : (zh ? '仅可查询本机已有数据' : 'Only locally available data can be queried') }}</span>
        <span v-else>{{ zh ? '本机查询接口尚未就绪。请启动本机节点，或在下方填写其他节点的 HTTP 地址。' : 'Start the local node or enter another HTTP endpoint below.' }}</span>
        <a class="text-button" href="#node">{{ m.overview.viewNode }} ↗</a>
      </template>
      <template v-else>
        <span>{{ zh ? '当前配置使用其他查询地址。' : 'Using a different query endpoint.' }}</span>
        <button type="button" class="text-button" :disabled="!editable" @click="draft.fullnode_url = node.url!">{{ zh ? '填入本机地址' : 'Use local URL' }} · {{ node.url }}</button>
      </template>
      <a v-if="canOpen" class="text-button" href="#wallet">{{ m.overview.walletAction }} →</a>
    </div>
    <fieldset class="mode-picker" :disabled="!editable" aria-labelledby="mode-heading">
      <legend id="mode-heading">{{ m.explorer.modeHeading }}</legend>
      <div class="mode-grid">
        <label v-for="mode in modes" :key="mode.id" class="index-mode" :class="{ selected: draft.mode === mode.id }">
          <input type="radio" name="index-mode" :value="mode.id" :checked="draft.mode === mode.id" @change="selectMode(mode.id)" />
          <span class="mode-head"><component :is="mode.icon" :size="19" /><span class="mode-radio"><Check :size="11" /></span></span>
          <span class="mode-title">{{ m.explorer.modes[mode.id].label }}</span>
          <span class="mode-detail">{{ m.explorer.modes[mode.id].detail }}</span>
          <span class="mode-note">{{ m.explorer.modes[mode.id].note }}</span>
        </label>
      </div>
    </fieldset>

    <div class="explorer-grid">
      <section class="panel workspace-panel explorer-config" aria-labelledby="explorer-config-title">
        <div class="panel-heading"><span class="module-icon violet"><Settings2 :size="20" /></span>
          <div><h2 id="explorer-config-title">{{ m.explorer.sourceConfig }}</h2><p>{{ m.explorer.sourceDescription }}</p></div>
        </div>
        <form class="settings-form" novalidate @submit.prevent="configure('save')">
          <label class="field"><span>{{ m.explorer.nodeUrl }}</span><input v-model="draft.fullnode_url" type="url" placeholder="http://127.0.0.1:8082" required :disabled="!editable" spellcheck="false" /></label>
          <label v-if="draft.mode === 'external'" class="field"><span>{{ m.explorer.indexUrl }}</span><input v-model="draft.external_hascan_url" type="url" placeholder="http://127.0.0.1:18082" required :disabled="!editable" spellcheck="false" /></label>
          <label v-if="draft.mode === 'light'" class="field"><span>{{ m.explorer.retainedBlocks }}</span><input v-model.number="draft.light_blocks" type="number" min="1" max="100000" step="1" required :disabled="!editable" /><small>{{ m.explorer.retainedHint }}</small></label>
          <details class="advanced-options" :open="draft.contract_node_url ? true : undefined">
            <summary>{{ m.explorer.advanced }}</summary>
            <label class="field">
              <span>{{ m.explorer.backend }}</span>
              <select v-model="draft.runtime" :disabled="!editable">
                <option value="tokio">{{ m.explorer.runtimeTokio }}</option>
                <option value="async">{{ m.explorer.runtimeAsync }}</option>
              </select>
            </label>
            <label class="field"><span>{{ m.explorer.contractUrl }}</span><input v-model="draft.contract_node_url" type="url" :placeholder="m.explorer.contractHint" :disabled="!editable" spellcheck="false" /></label>
            <label class="check-field"><input v-model="draft.cache_enabled" type="checkbox" :disabled="!editable" /><span>{{ m.explorer.cache }}<small>{{ m.explorer.cacheHint }}</small></span></label>
            <p class="mode-explainer">{{ m.explorer.directoryHint }}</p>
          </details>
          <div class="explorer-config-footer">
            <button class="button secondary" type="submit" :disabled="!editable || !dirty">{{ active ? m.explorer.saveApply : m.explorer.save }}</button>
            <span class="config-feedback" role="status">{{ dirty ? m.explorer.dirty : feedback ? m.explorer[feedback] : '' }}</span>
          </div>
        </form>
      </section>

      <section class="panel workspace-panel explorer-runtime" aria-labelledby="explorer-runtime-title">
        <div class="panel-heading">
          <span class="module-icon cyan"><Activity :size="20" /></span>
          <div><h2 id="explorer-runtime-title">{{ m.explorer.runtime }}</h2><p>{{ m.explorer.modes[statusMode].label }}
            <template v-if="dirty && draft.mode !== statusMode"> → {{ m.explorer.modes[draft.mode].label }}{{ zh ? '（待应用）' : ' (pending)' }}</template>
          </p></div>
          <span class="chip panel-end" :class="statusTone" role="status"><i></i>{{ statusLabel }}</span>
        </div>
        <p v-if="isLocal && active" class="wallet-muted">{{ zh ? '索引只跟踪稳定区块，高度可能低于节点。最新区块仍可直接查询。' : 'The index follows stable blocks and can trail the node. You can still look up newer blocks directly.' }}</p>
        <div v-if="isLocal" class="index-progress">
          <div class="progress-head"><span>{{ m.explorer.progress }}</span><strong data-testid="index-percent">{{ percentage }}</strong></div>
          <div v-if="progress !== null" class="progress-meter" role="progressbar" :aria-valuenow="progress * 100" :aria-valuetext="percentage" aria-valuemin="0" aria-valuemax="100" :aria-label="m.explorer.progressLabel">
            <span v-if="progress > 0" :style="{ width: `${progress * 100}%` }"></span>
          </div>
          <div v-else class="progress-empty"></div>
        </div>
        <dl v-if="isLocal" class="height-grid">
          <div><dt>{{ m.explorer.indexed }}</dt><dd data-testid="checkpoint-height">{{ height(current) }}</dd></div>
          <div><dt>{{ m.explorer.target }}</dt><dd data-testid="target-height">{{ height(target) }}</dd></div>
          <div><dt>{{ m.explorer.remaining }}</dt><dd data-testid="remaining-blocks">{{ height(remaining) }}</dd></div>
        </dl>
        <dl v-else-if="statusMode === 'external'" class="height-grid external-heights">
          <div><dt>{{ m.explorer.remoteHeight }}</dt><dd data-testid="checkpoint-height">{{ height(current) }}</dd></div>
          <div><dt>{{ m.explorer.remoteCoverage }}</dt><dd>{{ coverage }}</dd></div>
        </dl>
        <p v-else class="mode-explainer">{{ m.explorer.noIndex }}</p>
        <dl class="runtime-meta">
          <div><dt><Server :size="15" />{{ m.explorer.mainnetNode }}</dt><dd>{{ sourceSettings?.fullnode_url || '—' }}</dd></div>
          <div v-if="statusMode === 'external' || status.index_origin"><dt><Globe2 :size="15" />{{ m.explorer.indexService }}</dt><dd>{{ status.index_origin ?? sourceSettings?.external_hascan_url ?? '—' }}</dd></div>
          <div v-if="status.height_at_start != null"><dt>Next · ID 0</dt><dd>{{ locale === 'zh-CN' ? '只读 · 启动时高度' : 'Read only · Height at start' }} #{{ status.height_at_start }}</dd></div>
          <div v-if="status.identity && status.identity !== 'not_applicable'"><dt><Link2 :size="15" />{{ m.explorer.identity }}</dt><dd>{{ status.identity === 'verified' ? m.explorer.verified : m.explorer.unverified }}</dd></div>
          <div v-if="isLocal"><dt><HardDrive :size="15" />{{ m.explorer.directory }}</dt><dd data-testid="index-directory">{{ status.database_path ?? status.data_dir ?? m.explorer.directoryPending }}</dd></div>
          <div v-if="statusMode !== 'none' && (first != null || status.coverage_state)"><dt><History :size="15" />{{ m.explorer.coverage }}</dt><dd>{{ first != null ? interpolate(m.explorer.coverageFrom, { height: height(first) }) : coverage }}</dd></div>
          <div><dt><Trophy :size="15" />{{ m.explorer.ranking }}</dt><dd data-testid="ranking-height">{{ rankLabel }}</dd></div>
        </dl>
        <p v-if="status.message && !status.error" class="run-message">{{ status.message }}</p>
        <p v-if="status.ranking_error && !status.error" class="notice error" role="alert"><CircleAlert :size="16" />{{ m.explorer.rankFailure }} · {{ status.ranking_error }}</p>
        <p v-if="issue" class="notice error" role="alert" :aria-label="m.explorer.failure"><CircleAlert :size="16" />{{ issue }}</p>
        <div class="action-row runtime-actions">
          <button v-if="!active" class="button primary" type="button" :disabled="!desktop || busy" @click="configure('start')"><Play :size="15" />{{ draft.mode === 'external' ? m.explorer.connect : m.explorer.start }}</button>
          <button v-else class="button secondary" type="button" :disabled="busy || phase === 'stopping'" @click="configure('stop')"><component :is="statusMode === 'external' ? Unplug : Square" :size="15" />{{ statusMode === 'external' ? m.explorer.disconnect : m.explorer.stop }}</button>
          <button v-if="active && isLocal" class="button secondary" type="button" :disabled="busy || ['starting', 'stopping', 'error'].includes(phase)" @click="togglePause"><component :is="phase === 'paused' ? Play : Pause" :size="15" />{{ phase === 'paused' ? m.explorer.resume : m.explorer.pause }}</button>
          <button class="button secondary" type="button" :disabled="!desktop || busy" @click="refresh"><RefreshCw :size="14" />{{ m.explorer.refresh }}</button>
        </div>
      </section>
    </div>

    <section class="panel workspace-panel explorer-search" aria-labelledby="explorer-search-title">
      <div class="panel-heading"><span class="module-icon cyan"><Search :size="20" /></span><div><h2 id="explorer-search-title">{{ m.explorer.searchTitle }}</h2><p>{{ m.explorer.searchDescription }}</p></div></div>
      <form class="search-form" novalidate @submit.prevent="open(true)">
        <input v-model="search" :aria-label="m.explorer.searchLabel" :placeholder="m.explorer.searchPlaceholder" />
        <button class="button primary" type="submit" :disabled="!desktop || busy || (active && !canOpen) || !search.trim()"><Search :size="15" />{{ active ? m.explorer.search : (zh ? '启动并搜索' : 'Start and search') }}</button>
      </form>
    </section>
  </template>
</template>

<style scoped>
.explorer-local { margin-bottom: 15px; flex-wrap: wrap; gap: 10px; }
.explorer-local a:last-child { margin-left: auto; }
</style>
