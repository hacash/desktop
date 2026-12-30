<script setup lang="ts">
import { version as appVersion } from '../package.json'
import {
  Activity, ArrowRight, ChevronRight, CircleHelp, Compass, Globe2,
  HardDrive, House, Layers3, Radio, RefreshCw, Search, Server, Settings, ShieldCheck,
  WalletCards,
} from 'lucide-vue-next'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import NodeDetails from './NodeDetails.vue'
import Brand from './Brand.vue'
import ExplorerPanel from './ExplorerPanel.vue'
import LanguageSwitch from './LanguageSwitch.vue'
import TransferForm from './TransferForm.vue'
import TxCenter from './TxCenter.vue'
import WatchWallet from './WatchWallet.vue'
import { interpolate, useI18n } from './i18n'
import { readExplorer, type IndexMode } from './explorer'
import { desktop, nodeCommand, type NodeCommand, type NodeSnapshot } from './node'
import { progress, sampleRate, speedChanged, type Sample } from './sync'
import { useTxCenter } from './txCenter'
import { useWatchWallet } from './watchWallet'

const { m, locale, number } = useI18n()

const navigation = [
  { id: 'overview', icon: House },
  { id: 'node', icon: Server },
  { id: 'explorer', icon: Compass },
  { id: 'wallet', icon: WalletCards },
  { id: 'settings', icon: Settings },
] as const

type Page = (typeof navigation)[number]['id']

// §4.3 sub-pages route like the P1 pages: #/wallet/transfer and
// #/wallet/txcenter. The active wallet view and an unfinished transfer draft
// stay in memory for the session (persistence is a later wave).
const walletViews = ['accounts', 'transfer', 'txcenter'] as const
type WalletView = (typeof walletViews)[number]

function pageFromHash(): Page {
  const hash = window.location.hash
  return navigation.find(({ id }) => `#${id}` === hash || hash.startsWith(`#/${id}/`))?.id ?? 'overview'
}

function walletViewFromHash(): WalletView | null {
  const hash = window.location.hash
  return walletViews.find(view => view !== 'accounts' && `#/wallet/${view}` === hash.split("?")[0]) ?? null
}

const page = ref<Page>(pageFromHash())
const walletView = ref<WalletView>(walletViewFromHash() ?? 'accounts')
const activePageLabel = computed(() => m.value.nav[page.value])
const snapshot = ref<NodeSnapshot | null>(null)
const pending = ref<NodeCommand | null>(null)
const nodeError = ref('')
const status = computed(() => pending.value === 'node_start' ? 'starting' : pending.value === 'node_stop' ? 'stopping' : snapshot.value?.phase)
const synced = computed(() => status.value === 'running' && snapshot.value?.sync === 'synced')
const nodeStatus = computed(() => {
  const sync = snapshot.value?.sync
  if (status.value === 'running' && sync && Object.hasOwn(m.value.node.sync, sync))
    return m.value.node.sync[sync as keyof typeof m.value.node.sync]
  return status.value ? m.value.phase[status.value] : m.value.shared.loading
})
const nodeTone = computed(() => status.value === 'failed' || nodeError.value || snapshot.value?.error ? 'danger' : synced.value ? 'ready' : 'neutral')
const stats = computed(() => progress(snapshot.value?.height ?? null, snapshot.value?.sync_target, synced.value))
const rate = ref<number | null>(null)
const variableRate = ref(false)
const samples: Sample[] = []
const network = computed(() => {
  const name = snapshot.value?.network
  return !name ? m.value.shared.pending : name === 'sample-b' ? m.value.node.sampleNetwork : name
})
// Background reads must not disable Stop or overwrite a later user action.
let revision = 0
let reading = false
async function updateNode(command: NodeCommand, local?: boolean, background = false) {
  if (pending.value || (background && reading)) return
  const request = ++revision
  if (background) reading = true
  else pending.value = command
  try {
    const next = await nodeCommand(command, local)
    if (request !== revision) return
    snapshot.value = next
    nodeError.value = ''
    const tracking = next.phase === 'running' && (next.sync === 'synchronizing' || next.sync === 'publishing') && next.height != null
    rate.value = sampleRate(samples, tracking ? Number(next.height) : null, performance.now())
    variableRate.value = speedChanged(samples)
  } catch (error) {
    if (request === revision) nodeError.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (background) reading = false
    else pending.value = null
  }
}

void updateNode('node_snapshot')

function syncPage() {
  page.value = pageFromHash()
  const view = walletViewFromHash()
  if (page.value === 'wallet') walletView.value = view ?? 'accounts'
}

function go(nextPage: Page) {
  window.location.hash = nextPage
  page.value = nextPage
}

// The sidebar and browser Back both restore the account list at #wallet.
function goWalletHome() {
  walletView.value = 'accounts'
  window.location.hash = 'wallet'
  page.value = 'wallet'
}

function refreshWhenVisible() {
  if (document.visibilityState === 'visible') void updateNode('node_snapshot', undefined, true)
}

let poll: number | undefined
onMounted(() => {
  window.addEventListener('hashchange', syncPage)
  document.addEventListener('visibilitychange', refreshWhenVisible)
  poll = window.setInterval(() => {
    if (status.value === 'running' || status.value === 'starting' || status.value === 'stopping') refreshWhenVisible()
  }, 1500)
})

onUnmounted(() => {
  window.removeEventListener('hashchange', syncPage)
  document.removeEventListener('visibilitychange', refreshWhenVisible)
  window.clearInterval(poll)
})

const modules = [
  { id: 'node', icon: Server, color: 'violet', description: 'nodeDescription', action: 'nodeAction' },
  { id: 'explorer', icon: Compass, color: 'cyan', description: 'explorerDescription', action: 'explorerAction' },
  { id: 'wallet', icon: WalletCards, color: 'gold', description: 'walletDescription', action: 'walletAction' },
] as const

const headerQuery = ref('')
const explorerSearch = ref({ text: '', id: 0 })
const sourceMode = ref<IndexMode | null>(null)
const sourceFailed = ref(false)
watch(page, async current => {
  if (current !== 'overview' && current !== 'settings') return
  try {
    const { draft } = await readExplorer()
    if (page.value === current) sourceMode.value = draft.mode
    sourceFailed.value = false
  } catch { sourceFailed.value = true }
}, { immediate: true })
watch([page, walletView], () => window.scrollTo(0, 0))
const sourceLabel = computed(() => sourceMode.value ? m.value.explorer.modes[sourceMode.value].label : sourceFailed.value ? m.value.shared.unknown : m.value.shared.pending)
let nextSearchId = 0

function submitGlobalSearch() {
  const text = headerQuery.value.trim()
  if (!text) return
  explorerSearch.value = { text, id: ++nextSearchId }
  headerQuery.value = ''
  go('explorer')
}

function acknowledgeSearch(id: number) {
  if (explorerSearch.value.id === id) explorerSearch.value.id = 0
}

const watchWallet = useWatchWallet()
const txCenter = useTxCenter()
let txStarted = false
const watchSummary = computed(() => {
  if (!watchWallet.loaded.value) return m.value.shared.pending
  const count = watchWallet.accounts.value.length
  return count ? interpolate(m.value.overview.tracked, { count: number(count) }) : m.value.overview.noAccounts
})
watch(page, current => {
  if ((current === 'overview' || current === 'wallet') && !watchWallet.loaded.value) void watchWallet.load()
  if (current === 'wallet' && !txStarted) {
    txStarted = true
    void txCenter.loadSource()
    void txCenter.loadRecords()
  }
}, { immediate: true })

let txTimer: number | undefined
onMounted(() => {
  txTimer = window.setInterval(() => {
    if (page.value !== 'wallet' || document.visibilityState !== 'visible' || txCenter.pending.value) return
    if (walletView.value === 'txcenter') void txCenter.loadRecords(true)
    void txCenter.loadSource(true)
  }, 5000)
})
onUnmounted(() => window.clearInterval(txTimer))

const diagnostic = ref(false)
</script>

<template>
  <div class="app-shell">
    <aside class="sidebar">
      <Brand />
      <nav class="side-group" :aria-label="m.shared.workspace">
        <span class="side-label">{{ m.shared.workspace }}</span>
        <a v-for="item in navigation" :key="item.id" :href="`#${item.id}`" class="nav-item" :class="{ active: page === item.id }" :aria-current="page === item.id ? 'page' : undefined">
          <component :is="item.icon" :size="18" />
          <span>{{ m.nav[item.id] }}</span>
        </a>
      </nav>
      <a v-if="status === 'running'" class="side-sync" href="#node">
        <strong><Activity :size="15"/> {{ nodeStatus }}</strong>
        <span v-if="snapshot?.height != null">#{{ number(Number(snapshot.height)) }} <b v-if="stats?.percent != null">{{ number(stats.percent) }}%</b></span>
        <div v-if="stats?.percent != null" class="progress-meter"><span :style="{width: stats.percent + '%'}"></span></div>
      </a>
      <div class="side-footer"><Layers3 :size="17" /><span>{{ m.shared.development }}</span><small>v{{ appVersion }}</small></div>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <span class="breadcrumb">{{ m.shared.workspace }} <ChevronRight :size="14" /> <strong>{{ activePageLabel }}</strong></span>
        <div class="topbar-actions">
          <form class="search-box" role="search" @submit.prevent="submitGlobalSearch">
            <button type="submit" :aria-label="m.explorer.submitGlobalSearch"><Search :size="16" /></button>
            <input v-model="headerQuery" :aria-label="m.explorer.globalSearch" :placeholder="m.explorer.globalSearchPlaceholder" />
          </form>
          <span v-if="page !== 'wallet'" class="chip network"><Radio :size="15" />{{ page === 'explorer' ? m.shared.mainnet : network }}</span>
          <LanguageSwitch />
          
        </div>
      </header>

      <main id="main-content" class="workspace">
        <template v-if="page === 'overview'">
          <section class="hero">
            <div class="hero-art" aria-hidden="true"><i></i><i></i><i></i></div>
            <div class="hero-content">
              <div class="hero-kicker"><span></span>{{ desktop ? m.overview.desktop : m.shared.browserPreview }}</div>
              <h1>{{ m.overview.heading }}</h1>
              <p v-if="status === 'running'">{{ nodeStatus }} <template v-if="snapshot?.height != null">· #{{ number(Number(snapshot.height)) }}</template> <template v-if="stats?.percent != null">· {{ number(stats.percent) }}%</template></p>
              <p v-else>{{ m.overview.description }}</p>
              <a class="button hero-button" :href="synced || snapshot?.embedded === false ? '#explorer' : '#node'">{{ synced || snapshot?.embedded === false ? m.node.next : m.overview.viewNode }} <ArrowRight :size="16" /></a>
            </div>
          </section>

          <section class="section" aria-labelledby="modules-heading">
            <div class="section-title"><h2 id="modules-heading">{{ m.overview.modules }}</h2></div>
            <div class="module-grid">
              <article v-for="module in modules" :key="module.id" class="module-card">
                <span class="module-icon" :class="module.color"><component :is="module.icon" :size="23" /></span>
                <h3>{{ m.nav[module.id] }}</h3>
                <p>{{ m.overview[module.description] }}</p>
                <a :href="`#${module.id}`">{{ m.overview[module.action] }}<ArrowRight :size="16" /></a>
              </article>
            </div>
          </section>

          <section class="section" aria-labelledby="status-heading">
            <div class="section-title"><h2 id="status-heading">{{ m.overview.currentStatus }}</h2><button type="button" class="text-button" :disabled="!!pending" @click="updateNode('node_snapshot')"><RefreshCw :size="15" />{{ m.overview.refreshNode }}</button></div>
            <div class="status-grid panel">
              <div><Server :size="19" /><span>{{ m.nav.node }}</span><span class="chip" :class="nodeTone"><i></i>{{ nodeStatus }}</span></div>
              <div><Globe2 :size="19" /><span>{{ m.overview.source }}</span><strong>{{ sourceLabel }}</strong></div>
              <div><WalletCards :size="19" /><span>{{ m.nav.wallet }}</span><strong>{{ watchSummary }}</strong></div>
            </div>
            <p v-if="nodeError || snapshot?.error" class="notice error" role="alert">{{ m.node.failure }} · {{ nodeError || snapshot?.error }}</p>
          </section>
        </template>

        <template v-else-if="page === 'node'">
          <NodeDetails v-if="snapshot" :node="snapshot" :pending="pending" :error="nodeError" :status="nodeStatus" :rate="rate" :variable-rate="variableRate" @command="updateNode" />
          <p v-else-if="nodeError" class="notice error" role="alert">{{ nodeError }} <button class="text-button" @click="updateNode('node_snapshot')">{{ m.shared.retry }}</button></p>
          <p v-else role="status">{{ m.shared.loading }}</p>
        </template>

        <ExplorerPanel v-else-if="page === 'explorer'" :node="snapshot" :search="explorerSearch" @mode="mode => sourceMode = mode" @search-handled="acknowledgeSearch" />

        <template v-else-if="page !== 'wallet'">
          <div class="page-heading"><h1>{{ m.nav.settings }}</h1><p>{{ m.settings.description }}</p></div>
          <section class="panel workspace-panel" aria-labelledby="language-settings-title">
            <div class="panel-heading">
              <div><h2 id="language-settings-title">{{ m.shared.language }}</h2><p>{{ m.shared.languageHelp }}</p></div>
              <LanguageSwitch class="panel-end" :show-error="false" />
            </div>
          </section>
          <section class="panel workspace-panel">
            <div class="panel-heading"><span class="module-icon violet"><Settings :size="22" /></span><div><h2>{{ m.settings.info }}</h2><p>{{ m.settings.appPreview }}</p></div></div>
            <div class="detail-grid app-metadata">
              <div><HardDrive :size="18" /><span>{{ m.settings.environment }}</span><strong>{{ desktop ? m.settings.native : m.shared.browserPreview }}</strong></div>
              <div><CircleHelp :size="18" /><span>{{ m.settings.build }}</span><strong>{{ appVersion }}</strong></div>

            </div>
            <button class="button secondary" type="button" :aria-expanded="diagnostic" @click="diagnostic = !diagnostic"><ShieldCheck :size="17" />{{ diagnostic ? m.settings.hideDiagnostics : m.settings.showDiagnostics }}</button>
            <div v-if="diagnostic" class="notice" role="status">{{ m.node.network }} · {{ network }} | {{ m.settings.nodeStatus }} · {{ nodeStatus }} | {{ m.overview.source }} · {{ sourceLabel }}</div>
          </section>
        </template>

        <!-- Wallet sub-pages stay mounted so an unfinished transfer draft and
             the transaction-center state survive navigating away and back. -->
        <div v-show="page === 'wallet'" class="wallet-pages">
          <WatchWallet :node="snapshot" v-show="walletView === 'accounts'" :wallet="watchWallet" :tx="txCenter" />
          <TransferForm :active="page === 'wallet' && walletView === 'transfer'" v-show="walletView === 'transfer'" :wallet="watchWallet" :tx="txCenter" @home="goWalletHome" />
          <TxCenter v-show="walletView === 'txcenter'" :wallet="watchWallet" :tx="txCenter" @home="goWalletHome" />
        </div>
      </main>
    </div>
  </div>
</template>
