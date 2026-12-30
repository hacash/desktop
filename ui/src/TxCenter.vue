<script setup lang="ts">
import ChainLink from './ChainLink.vue'
import { AlertTriangle, Archive, ArrowLeft, FileDown, FileUp, History, RefreshCw, Server, Shuffle } from 'lucide-vue-next'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { formatZhu, parseZhu } from './amount'
import { interpolate, useI18n } from './i18n'
import { copyWalletText, normalizeTxHex, walletNative, walletFixture, mainnetPayments, signingEnabled, type SubmitOutcome, type TxStatus } from './wallet'
import type { TxCenterState } from './txCenter'
import type { WatchWalletState } from './watchWallet'

// §4.3 transaction center. Defaults to the current account; the chain-wide
// history section is a collapsible block that stays reachable (and shows its
// explicit "not covered" state) even when the node has no history support.

const nextNode = ref(true)
const { m, locale } = useI18n()
const props = defineProps<{ wallet: WatchWalletState; tx: TxCenterState }>()
defineEmits<{ home: [] }>()
const { selected } = props.wallet
const tx = props.tx
const { source, sourceReport, records, pending, loaded, error, damaged, partialRecords, importResult, retryable } = tx

type Filter = keyof typeof m.value.txCenter.filters
const filters: Filter[] = ['all', 'pending', 'confirmed', 'exceptions']
const filter = ref<Filter>('all')
const detailId = ref('')
const mergeBaseId = ref('')
const mergeIncomingId = ref('')
const actionFeedback = ref('')
const submitFeedback = ref<SubmitOutcome['outcome'] | null>(null)
const allAccounts = ref(false)
// This panel stays mounted while the user reviews a transfer.
function openLinkedDraft() {
  const [route, query] = window.location.hash.split('?')
  if (route !== '#/wallet/txcenter') return
  const id = new URLSearchParams(query).get('draft')
  if (!id || !/^[a-f0-9]{32}$/.test(id)) return
  filter.value = 'all'
  allAccounts.value = true
  detailId.value = id
}
onMounted(() => {
  openLinkedDraft()
  window.addEventListener('hashchange', openLinkedDraft)
})
onUnmounted(() => window.removeEventListener('hashchange', openLinkedDraft))
const rawReturn = ref('')
const rawError = ref(false)
const chosenDraftId = ref('')
const pendingRawReturn = ref<string | undefined>()
const shownHex = ref('')
const hexCopied = ref(false)
const readOnlyUrl = ref('')
const readOnlyLabel = ref('')
const sourceChoice = ref('')
const expanded = ref(false)
const endpoint = computed(() => sourceReport.value?.sources.find(item => item.id === source.value?.sourceId)?.url)
const showSettings = computed(() => !source.value || expanded.value || walletFixture)
watch(() => source.value?.sourceId, () => { expanded.value = false })
const canSubmit = computed(() => !!source.value?.synced && source.value.chainIdentityVerified !== false && source.value.capabilities.includes('submit'))

const payer = computed(() => selected.value)
const detail = computed(() => records.value.find(record => record.draftId === detailId.value) ?? null)

const zh = computed(() => locale.value === 'zh-CN')
const monitor = computed(() => {
  const item = detail.value
  if (!item || (walletNative && !(item.profile === 'hac-mainnet-v1' ? mainnetPayments : walletFixture))) return false
  return ['ready', 'submitted', 'submitting', 'confirmed', 'unknown'].includes(item.status)
})
watch(() => detail.value?.status, status => {
  if (status === 'confirmed') submitFeedback.value = null
})
const payerAccount = computed(() => props.wallet.accounts.value.find(account => account.address === detail.value?.account))
const emitHome = () => {
  if (payerAccount.value) props.wallet.selectedAddress.value = payerAccount.value.address
  window.location.hash = 'wallet'
}
const pendingStatuses: TxStatus[] = ['draft', 'awaitingSignature', 'partial', 'ready', 'submitting', 'submitted']
const exceptionStatuses: TxStatus[] = ['rejected', 'unknown', 'replaced']

const scopedRecords = computed(() => {
  const account = payer.value?.address
  return account && !allAccounts.value ? records.value.filter(record => record.account === account || record.feePayer === account) : records.value
})

const visibleRecords = computed(() => {
  switch (filter.value) {
    case 'pending': return scopedRecords.value.filter(record => pendingStatuses.includes(record.status))
    case 'confirmed': return scopedRecords.value.filter(record => record.status === 'confirmed')
    case 'exceptions': return scopedRecords.value.filter(record => exceptionStatuses.includes(record.status))
    default: return scopedRecords.value
  }
})

// §7.1 tone vocabulary: neutral evidence, ready progress, danger exceptions,
// network for in-flight states.
const statusTone: Record<TxStatus, string> = {
  draft: 'neutral', awaitingSignature: 'network', partial: 'network', ready: 'ready',
  submitting: 'network', submitted: 'ready', unknown: 'danger', confirmed: 'ready',
  rejected: 'danger', replaced: 'neutral', archived: 'neutral',
}

const hasHistoryCapability = computed(() => source.value?.capabilities.includes('address_history') ?? false)
const errorText = computed(() => {
  const labels: Record<string, string> = m.value.walletErrors
  return Object.hasOwn(labels, error.value) ? labels[error.value] : labels.unavailable
})

// §4.2 source line: the live stamped snapshot of the configured source
// (chain id, full genesis hash, tip height, sync flag, capabilities). With
// no configured source the enable action is offered; nothing is ever
// auto-connected.
const capabilityLabels = computed(() => {
  const labels: Record<string, string> = {
    balance: m.value.txCenter.capBalance,
    fee_quote: m.value.txCenter.capFeeQuote,
    submit: m.value.txCenter.capSubmit,
    lookup: m.value.txCenter.capLookup,
    address_history: m.value.txCenter.capAddressHistory,
  }
  return (source.value?.capabilities ?? [])
    .map(capability => labels[capability] ?? capability)
    .join('、')
})
const sourceEnablePending = ref(false)

async function enableSource() {
  if (sourceEnablePending.value) return
  sourceEnablePending.value = true
  try {
    const ok = await tx.enableEmbeddedSource()
    if (ok) actionFeedback.value = m.value.txCenter.sourceEnabled
  } finally {
    sourceEnablePending.value = false
  }
}

async function chooseSource() {
  if (!sourceChoice.value) return
  await tx.selectSource({ id: sourceChoice.value, locale: locale.value })
}

async function connectReadOnly() {
  if (!readOnlyUrl.value.trim()) return
  if (await tx.selectSource({ kind: nextNode.value?'next-http':'legacy-http-readonly', url: readOnlyUrl.value.trim(), label: readOnlyLabel.value.trim() || undefined, locale: locale.value })) {
    readOnlyUrl.value = ''
    readOnlyLabel.value = ''
  }
}

function formatTime(sec: number) {
  return new Date(sec * 1000).toLocaleString(locale.value, { hour12: false })
}

function amountText(record: { amountZhu: string }) {
  const value = parseZhu(record.amountZhu)
  return `${value === null ? m.value.shared.unknown : formatZhu(value)} HAC`
}

function feeText(record: { feeZhu: string }) {
  const value = parseZhu(record.feeZhu)
  return `${value === null ? m.value.shared.unknown : formatZhu(value)} HAC`
}

function totalText(record: { amountZhu: string; feeZhu: string }) {
  const amount = parseZhu(record.amountZhu)
  const fee = parseZhu(record.feeZhu)
  if (amount === null || fee === null) return m.value.shared.unknown
  return `${formatZhu(amount + fee)} HAC`
}

function openDetail(draftId: string) {
  detailId.value = detailId.value === draftId ? '' : draftId
  actionFeedback.value = ''
  submitFeedback.value = null
  shownHex.value = ''
}

async function withFeedback(action: () => Promise<boolean>, message: string) {
  actionFeedback.value = ''
  if (await action()) actionFeedback.value = message
}

function reexport(record: { draftId: string }) {
  void withFeedback(() => tx.exportDraft(record.draftId, locale.value), m.value.txCenter.reexported)
}

function recheck(record: { draftId: string }) {
  void withFeedback(() => tx.lookupRecord(record.draftId), m.value.txCenter.rechecked)
}

// §7.1 explicit retry: resubmits the exact same bytes, only when the state
// machine allows it (ready, or unknown after a prior attempt).
async function retry(record: { draftId: string }) {
  actionFeedback.value = ''
  submitFeedback.value = null
  const result = await tx.submitDraft(record.draftId, locale.value)
  if (result) submitFeedback.value = result.outcome
}

function archive(record: { draftId: string }) {
  void withFeedback(() => tx.archiveDraft(record.draftId), m.value.txCenter.archived)
}

async function importReturned(raw?: string, draftId?: string) {
  actionFeedback.value = ''
  if (!draftId) chosenDraftId.value = ''
  pendingRawReturn.value = raw
  if (await tx.importReturned(locale.value, raw, draftId)) {
    const result = importResult.value
    if (result?.summary && !result.requiresSelection) {
      detailId.value = result.summary.draftId
      window.scrollTo(0, 0)
      allAccounts.value = true
      filter.value = 'all'
      rawReturn.value = ''
    }
  }
}

function importRaw() {
  const normalized = normalizeTxHex(rawReturn.value)
  rawError.value = normalized === null
  if (normalized) void importReturned(normalized)
}

async function revealHex() {
  if (!detail.value) return
  shownHex.value = await tx.exportHex(detail.value.draftId, locale.value) ?? ''
  hexCopied.value = false
}

async function intake(raw?: string) {
  if (raw !== undefined && !normalizeTxHex(raw)) {
    rawError.value = true
    return
  }
  const record = await tx.intakeExternal(locale.value, raw === undefined ? undefined : normalizeTxHex(raw) ?? undefined)
  if (record) {
    detailId.value = record.draftId
    filter.value = 'all'
    allAccounts.value = true
    rawReturn.value = ''
  }
}

async function copyHex() { hexCopied.value = await copyWalletText(shownHex.value) }

function mergePartials() {
  if (!mergeBaseId.value || !mergeIncomingId.value || mergeBaseId.value === mergeIncomingId.value) return
  actionFeedback.value = ''
  void tx.mergeDrafts(mergeBaseId.value, mergeIncomingId.value).then(ok => {
    if (ok) actionFeedback.value = m.value.txCenter.mergeDone
  })
}

const canMerge = computed(() =>
  partialRecords.value.some(record => record.draftId === mergeBaseId.value)
  && partialRecords.value.some(record => record.draftId === mergeIncomingId.value)
  && mergeBaseId.value !== mergeIncomingId.value)
</script>

<template>
  <section class="tx-flow" aria-labelledby="txcenter-heading">
    <div class="page-heading">
      <div><h1 id="txcenter-heading">{{ m.txCenter.title }}</h1><p>{{ m.txCenter.description }}</p></div>
      <button type="button" class="button secondary" @click="$emit('home')"><ArrowLeft :size="15" />{{ m.txCenter.back }}</button>
    </div>

    <p class="wallet-muted">{{ m.txCenter.scope }}<template v-if="payer && !allAccounts"> · <code>{{ payer.address }}</code></template></p>
    <label v-if="payer" class="tx-inline-choice"><input v-model="allAccounts" type="checkbox" />{{ m.txCenter.allAccounts }}</label>
    <p v-if="!walletNative" class="notice" role="status">{{ m.txCenter.previewNote }}</p>
    <p v-if="error" class="notice error" role="alert">{{ errorText }}</p>
    <p v-if="damaged" class="notice error" role="alert">{{ interpolate(m.txCenter.damagedRecords, { count: damaged }) }}</p>
    <p v-if="actionFeedback" class="form-feedback" role="status">{{ actionFeedback }}</p>
    <p v-if="submitFeedback && (!monitor || submitFeedback === 'rejected' || submitFeedback === 'unknown')" class="notice" :class="{ error: submitFeedback === 'rejected' || submitFeedback === 'unknown' }" role="status">{{ m.txCenter.submitOutcomes[submitFeedback] }}</p>

    <section v-if="detail && monitor" class="panel receipt" aria-live="polite" data-testid="tx-progress">
      <div class="receipt-line">
        <strong>{{ amountText(detail) }} → <code>{{ detail.recipient }}</code></strong>
        <span class="chip" :class="detail.confirmationStale ? 'danger' : statusTone[detail.status]">{{ m.txCenter.statuses[detail.status] }}</span>
      </div>
      <p>{{ m.txCenter.detail.fee }} · {{ feeText(detail) }} · {{ m.txCenter.detail.reviewShort }} <code>{{ detail.reviewShortCode }}</code></p>
      <p v-if="detail.confirmationStale" class="notice error">{{ m.txCenter.confirmationStale }}</p>
      <p v-else-if="detail.status === 'confirmed'">
        #{{ detail.includedHeight }} · {{ m.txCenter.detail.confirmations }} {{ detail.confirmations }}
        · {{ detail.stable ? (zh ? '已稳定' : 'Stable') : (zh ? '已入块，等待稳定' : 'Included, waiting for stability') }}
      </p>
      <p v-else-if="detail.status === 'ready'">{{ zh ? '签名已就绪。请核对金额、收款地址和手续费，并在原生窗口确认广播。' : 'Check the amount, recipient and fee, then confirm broadcast in the native window.' }}</p>
      <p v-else-if="detail.status === 'unknown'" class="notice error">{{ zh ? '暂时无法确认提交结果。请先重新检查，避免重复付款。' : 'Submission is uncertain. Re-check before making another payment.' }}</p>
      <p v-else>{{ zh ? '等待交易入块。此页面每 5 秒更新，请勿重复付款。' : 'Waiting for inclusion. This page refreshes every 5 seconds. Avoid paying twice.' }}</p>
      <div class="action-row">
        <button v-if="detail.status === 'ready'" type="button" class="button primary" :disabled="pending > 0 || !canSubmit" @click="retry(detail)">{{ detail.profile === 'hac-mainnet-v1' ? (zh ? '核对并广播' : 'Review and broadcast') : m.txCenter.actions.retry }}</button>
        <span v-if="detail.status === 'ready' && !canSubmit">{{ m.transfer.readOnlySource }}</span>
        <button v-if="detail.status === 'confirmed' && payerAccount" class="button primary" type="button" @click="emitHome">{{ zh ? '查看付款账户' : 'View payer account' }}</button>
        <button class="button secondary" type="button" :disabled="pending > 0" @click="recheck(detail)"><RefreshCw :size="15" />{{ m.txCenter.actions.recheck }}</button>
      </div>
    </section>
    <section class="panel workspace-panel tx-source-panel" aria-labelledby="txcenter-source-title">
      <div class="panel-heading">
        <span class="module-icon cyan"><Server :size="22" /></span>
        <div><h2 id="txcenter-source-title">{{ m.transfer.source }}</h2>
          <p v-if="source">
            <code>{{ endpoint || source.sourceId }}</code> · #{{ source.tipHeight ?? '—' }} · {{ source.synced ? m.txCenter.sourceSynced : m.txCenter.sourceUnsynced }}
            <template v-if="source.chainId === '0'"> · {{ source.chainIdentityVerified ? (zh ? '已核验主网' : 'Mainnet verified') : m.txCenter.sourceUnverified }}
              · {{ source.capabilities.includes('submit') ? (zh ? '主网真实付款' : 'Live mainnet payments') : (zh ? '只读' : 'Read only') }}</template>
          </p>
          <p v-else>{{ m.txCenter.sourceEnableHint }}</p>
        </div>
        <button v-if="source && !walletFixture" type="button" class="text-button panel-end" :aria-expanded="showSettings" @click="expanded = !expanded">
          {{ expanded ? (zh ? '收起' : 'Collapse') : (zh ? '详情与设置' : 'Details and settings') }}
        </button>
      </div>
      <div v-show="showSettings" class="source-settings">
      <p v-if="sourceReport?.activeId && !sourceReport.sources.some(item => item.id === sourceReport?.activeId)" class="notice" role="status">
        {{ locale === 'zh-CN' ? '之前选择的节点已不可用。请手动选择其他节点。' : 'The previous source is unavailable. Select another node to continue.' }}
      </p>
      <p v-else-if="sourceReport?.activeId && !source && !pending" class="notice error" role="status">
        {{ locale === 'zh-CN' ? '已选择数据源，暂时无法核验。请检查节点及网络。' : 'The selected source could not be verified. Check the node and network.' }}
        <button type="button" class="text-button" @click="tx.loadSource()">{{ m.shared.refresh }}</button>
      </p>
      <template v-if="source">
        <dl class="wallet-details" data-tx-source>
          <div><dt>{{ m.transfer.source }}</dt><dd><strong>{{ interpolate(m.txCenter.sourceChip, { source: source.sourceId }) }}</strong></dd></div>
          <div><dt>{{ m.transfer.chainConstraint }}</dt><dd><code :title="source.genesisHash">{{ interpolate(m.transfer.chainLine, { chainId: source.chainId || m.shared.unknown, genesis: source.genesisHash || m.shared.unknown }) }}</code></dd></div>
          <div v-if="source.chainId==='0'"><dt>{{m.txCenter.sourceVerification}}</dt><dd>{{source.chainIdentityVerified ? (locale==='zh-CN'?'已核验链 ID 与创世块':'Chain ID and genesis verified') : m.txCenter.sourceUnverified}} · {{source.capabilities.includes('submit') ? (locale==='zh-CN'?'主网真实付款':'Live mainnet payments') : (locale==='zh-CN'?'只读':'Read only')}}</dd></div>
          <div v-else-if="source.chainIdentityVerified === false"><dt>{{ m.txCenter.sourceVerification }}</dt><dd>{{ m.txCenter.sourceUnverified }}</dd></div>
          <div><dt>{{ m.txCenter.sourceTipLabel }}</dt><dd>#{{ source.tipHeight ?? m.shared.unknown }}<template v-if="source.tipTime !== null"> · {{ formatTime(source.tipTime) }}</template></dd></div>
          <div><dt>{{ m.txCenter.sourceSyncLabel }}</dt><dd><span class="chip" :class="source.synced ? 'ready' : 'danger'"><i></i>{{ source.synced ? m.txCenter.sourceSynced : m.txCenter.sourceUnsynced }}</span><span class="wallet-muted"> · {{ m.txCenter.sourceGenesisLabel }}: <code class="tx-mono">{{ source.genesisHash }}</code></span></dd></div>
          <div><dt>{{ m.txCenter.sourceCapsLabel }}</dt><dd>{{ capabilityLabels || m.shared.unknown }}</dd></div>
        </dl>
        <div class="action-row">
          <button type="button" class="button secondary" :disabled="pending > 0" @click="tx.loadSource()"><RefreshCw :size="15" />{{ m.shared.refresh }}</button>
          <button v-if="walletFixture && source.chainIdentityVerified === false" type="button" class="button secondary" :disabled="pending > 0" @click="enableSource">{{ m.txCenter.sourceEnable }}</button>
        </div>
      </template>
      <template v-if="walletNative">
        <form v-if="sourceReport?.sources.length" class="wallet-form" @submit.prevent="chooseSource">
          <label class="field"><span>{{ m.txCenter.sourceChoice }}</span><select v-model="sourceChoice"><option value="">—</option><option v-for="item in sourceReport.sources" :key="item.id" :value="item.id">{{ item.label || item.id }} · {{ item.url || m.txCenter.sourceEnable }}</option></select></label>
          <button type="submit" class="button secondary" :disabled="!sourceChoice || pending > 0">{{ m.txCenter.sourceSelect }}</button>
        </form>
        <details class="advanced-options" :open="!source && !sourceReport?.activeId && !walletFixture">
          <summary>{{ m.txCenter.mainnetReadOnly }}</summary>
          <p class="notice">{{ m.txCenter.mainnetReadOnlyNote }}</p>
          <form class="wallet-form" @submit.prevent="connectReadOnly">
            <label><input v-model="nextNode" type="checkbox"/> Next · {{locale==='zh-CN'?'核验主网创世块，取消勾选仅供旧版查询':'Verify genesis. Uncheck for legacy read-only.'}}</label>
            <label class="field"><span>{{ m.explorer.nodeUrl }}</span><input v-model="readOnlyUrl" type="url" placeholder="http://127.0.0.1:8082" required /></label>
            <label class="field"><span>{{ m.wallet.accountLabel }}</span><input v-model="readOnlyLabel" maxlength="48" /></label>
            <button type="submit" class="button secondary" :disabled="pending > 0">{{ m.txCenter.connectReadOnly }}</button>
          </form>
        </details>
      </template>
      <template v-if="!source">
        <p v-if="!sourceReport?.activeId" class="wallet-empty">{{ m.txCenter.sourceMissing }}</p>
        <div class="action-row">
          <button v-if="walletFixture" type="button" class="button primary" data-tx-source-enable :disabled="sourceEnablePending || pending > 0" @click="enableSource">
            <Server :size="15" />{{ m.txCenter.sourceEnable }}
          </button>
          <button type="button" class="button secondary" :disabled="pending > 0" @click="tx.loadSource()"><RefreshCw :size="15" />{{ m.shared.refresh }}</button>
        </div>
      </template>
      </div>
    </section>

    <div class="tx-filter-row" role="group" :aria-label="m.txCenter.title">
      <button v-for="item in filters" :key="item" type="button" class="chip button-like"
              :class="[filter === item ? 'network' : 'neutral', { selected: filter === item }]"
              :aria-pressed="filter === item" @click="filter = item">
        {{ m.txCenter.filters[item] }}
      </button>
      <span class="tx-filter-spacer"></span>
      <button v-if="signingEnabled" type="button" class="button secondary" :disabled="pending > 0 || !loaded" @click="importReturned()">
        <FileUp :size="15" />{{ m.txCenter.importReturned }}
      </button>
      <button type="button" class="button secondary" :disabled="pending > 0" @click="tx.loadRecords()">
        <RefreshCw :size="15" />{{ m.shared.refresh }}
      </button>
    </div>

    <details v-if="signingEnabled" class="panel workspace-panel">
      <summary>{{ m.txCenter.rawReturn }}</summary>
      <form class="wallet-form" @submit.prevent="importRaw">
        <label class="field"><span>{{ m.sign.rawHexLabel }}</span><textarea v-model="rawReturn" rows="4" autocomplete="off" spellcheck="false" /></label>
        <p v-if="rawError" class="notice error" role="alert">{{ m.sign.rawHexInvalid }}</p>
        <button type="submit" class="button secondary" :disabled="pending > 0 || !loaded">{{ m.txCenter.importRaw }}</button>
      </form>
    </details>
    <details v-if="walletNative && signingEnabled" class="panel workspace-panel">
      <summary>{{ m.txCenter.intakeExternal }}</summary>
      <p class="notice">{{ m.txCenter.intakeNote }}</p>
      <button type="button" class="button secondary" :disabled="!canSubmit || pending > 0" @click="intake()">{{ m.txCenter.intakeFile }}</button>
      <button type="button" class="button secondary" :disabled="!canSubmit || pending > 0 || !rawReturn.trim()" @click="intake(rawReturn)">{{ m.txCenter.intakeRaw }}</button>
    </details>
    <section v-if="importResult?.requiresSelection" class="panel workspace-panel" aria-live="polite">
      <p class="notice">{{ m.txCenter.unboundSelect }}<template v-if="!pendingRawReturn"> {{ m.txCenter.rechooseFile }}</template></p>
      <label class="field"><span>{{ m.txCenter.draftChoice }}</span>
        <select v-model="chosenDraftId"><option value="">—</option><option v-for="candidate in importResult.matches ?? []" :key="candidate.draftId" :value="candidate.draftId">{{ candidate.reviewShortCode }} · {{ amountText(candidate) }} · {{ candidate.draftId }}</option></select>
      </label>
      <div class="action-row">
        <button type="button" class="button primary" :disabled="!chosenDraftId || pending > 0" @click="importReturned(pendingRawReturn, chosenDraftId)">{{ m.txCenter.bindReturn }}</button>
        <button type="button" class="button secondary" @click="importResult = null">{{ m.wallet.cancel }}</button>
      </div>
    </section>

    <div v-if="(!walletNative || walletFixture) && partialRecords.length >= 1" class="panel workspace-panel tx-merge-panel">
      <p class="wallet-muted"><Shuffle :size="15" /> {{ m.txCenter.mergeTitle }} — {{ m.txCenter.mergePick }}</p>
      <div class="tx-merge-row">
        <select v-model="mergeBaseId" :aria-label="m.txCenter.mergeTitle">
          <option value="" disabled>—</option>
          <option v-for="record in partialRecords" :key="record.draftId" :value="record.draftId">
            {{ record.reviewShortCode }} · {{ amountText(record) }}
          </option>
        </select>
        <select v-model="mergeIncomingId" :aria-label="m.txCenter.mergeTitle">
          <option value="" disabled>—</option>
          <option v-for="record in partialRecords" :key="record.draftId" :value="record.draftId">
            {{ record.reviewShortCode }} · {{ amountText(record) }}
          </option>
        </select>
        <button type="button" class="button secondary" :disabled="!canMerge || pending > 0" @click="mergePartials">{{ m.txCenter.mergeRun }}</button>
      </div>
    </div>

    <div class="wallet-grid tx-center-grid">
      <section class="panel workspace-panel wallet-panel" aria-labelledby="txcenter-list-title">
        <div class="panel-heading">
          <span class="module-icon gold"><History :size="22" /></span>
          <div><h2 id="txcenter-list-title">{{ m.txCenter.title }}</h2><p>{{ source ? interpolate(m.txCenter.sourceChip, { source: source.sourceId }) : m.txCenter.sourceMissing }}</p></div>
        </div>
        <ul v-if="visibleRecords.length" class="tx-record-list">
          <li v-for="record in visibleRecords" :key="record.draftId">
            <button type="button" class="tx-record" :aria-pressed="record.draftId === detailId" @click="openDetail(record.draftId)">
              <span class="tx-record-amount"><strong>{{ amountText(record) }}</strong><small>{{ feeText(record) }}</small></span>
              <span class="chip" :class="statusTone[record.status]"><i></i>{{ m.txCenter.statuses[record.status] }}</span>
              <code class="tx-mono">{{ record.reviewShortCode }}</code>
              <time :datetime="new Date(record.createdAt * 1000).toISOString()">{{ formatTime(record.createdAt) }}</time>
            </button>
          </li>
        </ul>
        <p v-else-if="loaded && scopedRecords.length" class="wallet-empty">{{ m.txCenter.emptyFiltered }}</p>
        <p v-else-if="loaded" class="wallet-empty">{{ m.txCenter.empty }}</p>
        <p v-else class="wallet-muted" role="status">{{ m.shared.loading }}</p>

        <details class="tx-history-block">
          <summary><History :size="15" />{{ m.txCenter.noIndexTitle }}</summary>
          <p class="wallet-muted">{{ m.txCenter.noIndexSource }}</p>
          <p class="wallet-muted">{{ m.txCenter.historyNote }}</p>
          <p v-if="!hasHistoryCapability" class="wallet-empty">{{ m.txCenter.noIndexCoverage }}</p>
          <p v-else class="wallet-empty">{{ m.txCenter.historyNotQueried }}</p>
        </details>
      </section>

      <section class="panel workspace-panel wallet-panel" aria-labelledby="txcenter-detail-title">
        <div class="panel-heading">
          <span class="module-icon violet"><AlertTriangle :size="22" /></span>
          <div><h2 id="txcenter-detail-title">{{ m.txCenter.detailHeading }}</h2><p>{{ m.txCenter.timeline }}</p></div>
        </div>
        <template v-if="detail">
          <p v-if="detail.parentDraftId" class="notice" role="note">{{ m.txCenter.replacedNote }}</p>
          <dl class="wallet-details">
            <div><dt>{{ m.txCenter.detail.account }}</dt><dd><code>{{ detail.account }}</code></dd></div>
            <div><dt>{{ m.sign.fields.feePayer }}</dt><dd><code>{{ detail.feePayer ?? detail.account }}</code></dd></div>
            <div><dt>{{ m.txCenter.detail.recipient }}</dt><dd><code>{{ detail.recipient }}</code></dd></div>
            <div><dt>{{ m.txCenter.detail.amount }}</dt><dd>{{ amountText(detail) }}</dd></div>
            <div><dt>{{ m.txCenter.detail.fee }}</dt><dd>{{ feeText(detail) }}</dd></div>
            <div><dt>{{ m.txCenter.detail.total }}</dt><dd><strong>{{ totalText(detail) }}</strong></dd></div>
            <div><dt>{{ m.txCenter.detail.status }}</dt><dd><span class="chip" :class="statusTone[detail.status]"><i></i>{{ m.txCenter.statuses[detail.status] }}</span></dd></div>
            <div><dt>{{ m.txCenter.detail.reviewShort }}</dt><dd><code class="tx-mono">{{ detail.reviewShortCode }}</code></dd></div>
            <div v-if="detail.reviewId"><dt>{{ m.txCenter.detail.reviewId }}</dt><dd><code class="tx-mono">{{ detail.reviewId }}</code></dd></div>
            <div><dt>{{ m.txCenter.detail.txId }}</dt><dd><code class="tx-mono">{{ detail.txId }}</code> <ChainLink kind="tx" :tx="tx" :query="detail.txId" :profile="detail.profile??'unknown'"/></dd></div>
            <div><dt>{{ m.txCenter.detail.txHash }}</dt><dd><code class="tx-mono">{{ detail.txHash }}</code></dd></div>
            <div><dt>{{ m.txCenter.detail.draftId }}</dt><dd><code class="tx-mono">{{ detail.draftId }}</code></dd></div>
            <div v-if="detail.parentDraftId"><dt>{{ m.txCenter.detail.parent }}</dt><dd><code class="tx-mono">{{ detail.parentDraftId }}</code></dd></div>
            <div><dt>{{ m.txCenter.detail.created }}</dt><dd>{{ formatTime(detail.createdAt) }}</dd></div>
            <div v-if="detail.includedHeight !== null"><dt>{{ m.txCenter.detail.includedHeight }}</dt><dd>#{{ detail.includedHeight }} <ChainLink kind="block" :tx="tx" :query="String(detail.includedHeight)" :profile="detail.profile??'unknown'"/></dd></div>
            <div v-if="detail.includedBlockHash"><dt>{{ m.txCenter.blockHash }}</dt><dd><code>{{ detail.includedBlockHash }}</code></dd></div>
            <div v-if="detail.confirmations !== null"><dt>{{ m.txCenter.detail.confirmations }}</dt><dd>{{detail.confirmations}} · {{locale==='zh-CN'?'后续块':'Subsequent blocks'}} {{Math.max(0,detail.confirmations-1)}} · {{locale==='zh-CN'?'稳定':'Stable'}} {{detail.stable == null ? '—' : detail.stable ? (zh ? '是' : 'Yes') : (zh ? '否' : 'No')}}</dd></div>
            <div v-if="detail.lastError"><dt>{{ m.txCenter.detail.lastError }}</dt><dd><code>{{ detail.lastError }}</code></dd></div>
          </dl>
          <p v-if="detail.confirmationStale" class="notice error" role="status">{{ m.txCenter.confirmationStale }}</p>

          <p class="wallet-muted">{{ interpolate(m.txCenter.evidenceCount, { count: detail.history.length }) }}<template v-if="detail.history.length"> · {{ interpolate(m.txCenter.lastChange, { time: formatTime(detail.history[detail.history.length - 1].at) }) }}</template></p>
          <ol v-if="detail.history.length" class="tx-timeline">
            <li v-for="(item, index) in detail.history" :key="index">
              <strong>{{ m.txCenter.statuses[item.status] }}</strong>
              <span>{{ interpolate(m.txCenter.timelineAt, { time: formatTime(item.at), source: item.source }) }}</span>
              <code v-if="item.note" class="tx-mono">{{ item.note }}</code>
            </li>
          </ol>

          <p v-if="walletNative && !(detail.profile === 'hac-mainnet-v1' ? mainnetPayments : walletFixture)" class="notice">
            {{ locale === 'zh-CN' ? '该网络未启用付款，仅可查看历史记录。' : 'Payments are disabled for this network. This record is read-only.' }}
          </p>
          <div v-else class="action-row">
            <button type="button" class="button secondary" :disabled="pending > 0" @click="reexport(detail)"><FileDown :size="15" />{{ m.txCenter.actions.reexport }}</button>
            <button v-if="walletNative" type="button" class="button secondary" :disabled="pending > 0" @click="revealHex">{{ m.transfer.rawExport }}</button>
            <button v-if="!monitor" type="button" class="button secondary" :disabled="pending > 0" @click="recheck(detail)"><RefreshCw :size="15" />{{ m.txCenter.actions.recheck }}</button>
            <button v-if="detail.status === 'unknown' && retryable.has(detail.draftId)" type="button" class="button primary" :disabled="pending > 0 || !canSubmit" @click="retry(detail)">
              {{ m.txCenter.resend }}
            </button>
            <button v-if="detail.status !== 'archived'" type="button" class="button secondary" :disabled="pending > 0" @click="archive(detail)"><Archive :size="15" />{{ m.txCenter.actions.archive }}</button>
          </div>
          <template v-if="shownHex">
            <p class="notice error">{{ m.sign.copyWarning }}</p>
            <label class="field"><span>{{ m.sign.rawHexLabel }}</span><textarea readonly :value="shownHex" rows="4" spellcheck="false" @focus="($event.target as HTMLTextAreaElement).select()" /></label>
            <button type="button" class="button secondary" @click="copyHex">{{ m.sign.copyHex }}</button>
            <p v-if="hexCopied" class="form-feedback">{{ m.sign.copyDone }}</p>
          </template>
        </template>
        <p v-else class="wallet-empty">{{ m.txCenter.detailEmpty }}</p>
      </section>
    </div>
  </section>
</template>

<style scoped>
.tx-source-panel { grid-template-columns: minmax(0,1fr); padding: 15px 20px; margin-bottom: 0; gap: 0; }
.tx-source-panel .panel-heading { overflow-wrap: anywhere; }
.tx-source-panel .panel-end { flex-shrink: 0; }
.source-settings { width: 100%; display: grid; grid-template-columns: minmax(0,1fr); gap: 14px; padding-top: 16px; }
.receipt { display: grid; gap: 10px; border-left: 4px solid var(--accent); padding: 18px 20px; font-size: 13px; line-height: 1.6; overflow-wrap: anywhere; }
.receipt-line { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; font-size: 15px; }
</style>
