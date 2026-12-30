<script setup lang="ts">
import { AlertTriangle, ArrowLeft, RefreshCw, WalletCards } from 'lucide-vue-next'
import { computed, nextTick, ref, watch } from 'vue'
import {
  addZhu, feeExceedsOnePercent, feeRatioPercentText, formatZhu, parseZhu,
  subtractZhu, zhuFromHacInput,
} from './amount'
import { interpolate, useI18n } from './i18n'
import { copyWalletText, walletNative, walletFixture } from './wallet'
import type { TxCenterState } from './txCenter'
import type { WatchWalletState } from './watchWallet'

// §4.3 transfer flow: fill in → review → save and export. The stage machine is local to
// this component; App.vue keeps the instance mounted so an unfinished draft
// survives leaving and returning (persistence is a later wave).
// Client-side rules mirror plan §3.2 (see amount.ts); Rust re-validates every
// field before a draft is created.

const { m, locale } = useI18n()
const props = defineProps<{ active: boolean; wallet: WatchWalletState; tx: TxCenterState }>()
defineEmits<{ home: [] }>()
const { selected, accounts } = props.wallet
const tx = props.tx
const { source, feeQuote, balances, error: txError, recipients } = tx
const txPending = computed(() => tx.pending.value > 0)

type Stage = 'form' | 'review' | 'export'
const stages: Stage[] = ['form', 'review', 'export']
const stage = ref<Stage>('form')
const recipient = ref('')
const amount = ref('')
const fee = ref('')
const customTime = ref('')
const recipientError = ref('')
const amountError = ref('')
const feeError = ref('')
const timeError = ref('')
const reviewed = ref(false)
const feeRatioConfirmed = ref(false)
const saved = ref<{ draftId: string; reviewShortCode: string } | null>(null)
const exported = ref(false)
const feePayerAddress = ref('')
const reviewTime = ref(0)
const feePayer = computed(() => accounts.value.find(account => account.address === feePayerAddress.value) ?? null)
const sponsored = computed(() => !!feePayerAddress.value)
const profile = computed(() => source.value?.chainId==='0' ? 'hac-mainnet-v1' as const : sponsored.value ? 'hac-sponsored-v1' as const : 'hac-v1' as const)
const rawExport = ref('')
const rawCopied = ref(false)

const payer = computed(() => selected.value)
const payerBalance = computed(() => payer.value ? balances.value[payer.value.address] ?? null : null)
const sponsorBalance = computed(() => feePayer.value ? balances.value[feePayer.value.address] ?? null : null)
// Snapshot generations are observation IDs, which change on a routine poll.
// The payment intent is scoped to the selected node and verified chain.
const sourceIdentity = computed(() => source.value ? [source.value.sourceId, source.value.chainId, source.value.genesisHash].join(':') : '')
const sourceCanDraft = computed(() => !!source.value?.synced && source.value.chainIdentityVerified !== false && source.value.capabilities.includes('submit'))
// §4.3: the selected account shows its balance with provenance (covering
// height + read time); stale and unknown states are explicit, never zero.
const payerBalanceProvenance = computed(() => {
  const balance = payerBalance.value
  if (!balance || balance.height === null || balance.readAt === null) return ''
  const pieces = [interpolate(m.value.transfer.balanceProvenance, { height: balance.height })]
  pieces.push(interpolate(m.value.transfer.balanceUpdatedAt, { time: formatTime(balance.readAt) }))
  return ` · ${pieces.join(' · ')}`
})
// Source registries only return cached balances for implicit reads. Keep
// the persistent draft component idle while a different page is visible.
watch(() => payer.value?.address, address => {
  if (address === feePayerAddress.value) feePayerAddress.value = ''
})
watch([profile, sourceIdentity, sourceCanDraft, () => props.active], () => {
  if (source.value?.chainId === '0') feePayerAddress.value = ''
  if (props.active && sourceCanDraft.value) void tx.loadFeeQuote(profile.value)
}, { immediate: true })
watch([() => props.active, sourceIdentity, () => payer.value?.address, feePayerAddress], () => {
  if (!props.active || !source.value || !walletNative) return
  for (const account of [payer.value, feePayer.value]) {
    if (account && !balances.value[account.address]) void tx.refreshBalance(account.address)
  }
}, { immediate: true })
watch(stage, () => {
  if (props.active) window.scrollTo(0, 0)
}, { flush: 'post' })
const suggestedFee = computed(() => {
  const quote = feeQuote.value
  if (quote?.unit !== 'zhu' || !quote.suggestedZhu) return null
  const zhu = parseZhu(quote.suggestedZhu)
  return zhu ? formatZhu(zhu) : null
})
const balanceKnown = computed(() => (payerBalance.value?.state === 'value' || payerBalance.value?.state === 'zero') && parseZhu(payerBalance.value.amountZhu) !== null)
const amountZhu = computed(() => amount.value.trim() ? zhuFromHacInput(amount.value) : null)
const feeZhu = computed(() => fee.value.trim() ? zhuFromHacInput(fee.value) : null)
const totalZhu = computed(() => amountZhu.value && feeZhu.value ? addZhu(amountZhu.value, feeZhu.value) : null)
const balanceZhu = computed(() => balanceKnown.value && payerBalance.value ? parseZhu(payerBalance.value.amountZhu) : null)
const payerDebit = computed(() => sponsored.value ? amountZhu.value : totalZhu.value)
const remainingZhu = computed(() => balanceZhu.value !== null && payerDebit.value !== null ? subtractZhu(balanceZhu.value, payerDebit.value) : null)
const sponsorZhu = computed(() => sponsorBalance.value && ['value', 'zero'].includes(sponsorBalance.value.state) ? parseZhu(sponsorBalance.value.amountZhu) : null)
const sponsorRemaining = computed(() => sponsorZhu.value !== null && feeZhu.value !== null ? subtractZhu(sponsorZhu.value, feeZhu.value) : null)
const insufficient = computed(() => (balanceZhu.value !== null && payerDebit.value !== null && remainingZhu.value === null) ||
  (sponsored.value && sponsorZhu.value !== null && feeZhu.value !== null && sponsorRemaining.value === null))
const feeRatio = computed(() => amountZhu.value && feeZhu.value ? feeExceedsOnePercent(amountZhu.value, feeZhu.value) : false)
const feeRatioPercent = computed(() => amountZhu.value && feeZhu.value ? feeRatioPercentText(amountZhu.value, feeZhu.value) : '')
const absoluteMaxZhu = computed(() => feeQuote.value ? parseZhu(feeQuote.value.absoluteMaxZhu) : null)
const feeTooHigh = computed(() => feeZhu.value !== null && absoluteMaxZhu.value !== null && feeZhu.value > absoluteMaxZhu.value)
const genesisShort = computed(() => source.value?.genesisHash || m.value.shared.unknown)
const useCustomTimeValue = computed(() => customTime.value.trim() !== '')
const customTimeValid = computed(() => !useCustomTimeValue.value || /^\d{1,12}$/.test(customTime.value.trim()))
const timestampSec = computed(() => reviewTime.value)
const acknowledged = ref(false)
const participants = computed(() => [...new Set([payer.value?.address, feePayer.value?.address]
  .filter((a): a is string => !!a))])
const outstanding = computed(() => tx.records.value.filter(r =>
  !['rejected', 'archived', 'replaced'].includes(r.status) &&
  (r.status !== 'confirmed' || r.confirmationStale) &&
  (r.profile === 'hac-mainnet-v1') === (source.value?.chainId === '0') &&
  participants.value.some(a => r.account === a || r.feePayer === a)))
const duplicates = computed(() => outstanding.value.filter(r =>
  r.account === payer.value?.address && r.recipient === recipient.value.trim() && parseZhu(r.amountZhu) === amountZhu.value))
const commitments = computed(() => participants.value.map(address => ({
  address,
  total: outstanding.value.reduce((sum, r) => {
    const amount = r.account === address ? parseZhu(r.amountZhu) : 0n
    const fee = (r.feePayer || r.account) === address ? parseZhu(r.feeZhu) : 0n
    return sum + (amount ?? 0n) + (fee ?? 0n)
  }, 0n),
})))
watch(() => JSON.stringify([sourceIdentity.value, recipient.value, amount.value, fee.value, participants.value,
  outstanding.value.map(r => [r.draftId, r.status])]), () => { acknowledged.value = false })
const canExport = computed(() => (!outstanding.value.length || acknowledged.value) &&
  reviewed.value && !!payer.value && sourceCanDraft.value && (!sponsored.value || !!feePayer.value) &&
  !saved.value && !insufficient.value && !feeTooHigh.value && (!feeRatio.value || feeRatioConfirmed.value))

// Any reviewed field change revokes the confirmation (§4.3: recipient change
// revokes; the other reviewed fields are included for the same reason).
watch([recipient, amount, fee, customTime, feePayerAddress, () => payer.value?.address, sourceIdentity], () => {
  reviewed.value = false
  feeRatioConfirmed.value = false
  if (!saved.value) stage.value = 'form'
})

function formatTime(sec: number) {
  return new Date(sec * 1000).toLocaleString(locale.value, { hour12: false })
}

function displayZhu(value: bigint | null) {
  return value === null ? m.value.shared.unknown : `${formatZhu(value)} HAC`
}

function goReview() {
  recipientError.value = ''
  amountError.value = ''
  feeError.value = ''
  timeError.value = ''
  // Base58 shape pre-check, same rule as the P1 watch-address form.
  if (!/^[1-9A-HJ-NP-Za-km-z]{26,38}$/.test(recipient.value.trim())) recipientError.value = m.value.transfer.errorRecipient
  if (recipient.value.trim() === payer.value?.address || (sponsored.value && recipient.value.trim() === feePayer.value?.address)) recipientError.value = m.value.transfer.errorRecipient
  if (amountZhu.value === null) amountError.value = m.value.transfer.errorAmount
  if (feeZhu.value === null) feeError.value = m.value.transfer.errorFee
  else if (feeTooHigh.value) feeError.value = interpolate(m.value.transfer.errorFeeMax, { max: formatZhu(absoluteMaxZhu.value ?? 0n) })
  if (useCustomTimeValue.value && !customTimeValid.value) timeError.value = m.value.transfer.timestampHint
  if (recipientError.value || amountError.value || feeError.value || timeError.value) {
    void nextTick(() => document.querySelector<HTMLInputElement>('.tx-panel input[aria-invalid="true"]')?.focus())
    return
  }
  if (!payer.value || !sourceCanDraft.value || (sponsored.value && !feePayer.value)) return
  reviewTime.value = useCustomTimeValue.value ? Number(customTime.value.trim()) : Math.floor(Date.now() / 1000)
  stage.value = 'review'
}

function backToForm() {
  stage.value = 'form'
  reviewed.value = false
  feeRatioConfirmed.value = false
}

async function doExport() {
  if (!canExport.value || !payer.value || !amountZhu.value || !feeZhu.value) return
  const created = await tx.createDraft({
    accountId: payer.value.id,
    address: payer.value.address,
    recipient: recipient.value.trim(),
    amountZhu: String(amountZhu.value),
    feeZhu: String(feeZhu.value),
    timestampSec: timestampSec.value,
    profile: profile.value,
    feePayer: feePayer.value?.address,
  })
  if (!created) return
  saved.value = { draftId: created.draftId, reviewShortCode: created.reviewShortCode }
  exported.value = await tx.exportDraft(created.draftId, locale.value)
}

async function reexport() {
  if (saved.value) exported.value = await tx.exportDraft(saved.value.draftId, locale.value)
}

async function showRaw() {
  if (!saved.value) return
  rawExport.value = await tx.exportHex(saved.value.draftId, locale.value) ?? ''
  rawCopied.value = false
}

async function copyRaw() {
  rawCopied.value = await copyWalletText(rawExport.value)
}

function resetAll() {
  stage.value = 'form'
  recipient.value = ''
  amount.value = ''
  fee.value = ''
  customTime.value = ''
  feePayerAddress.value = ''
  rawExport.value = ''
  rawCopied.value = false
  recipientError.value = ''
  amountError.value = ''
  feeError.value = ''
  timeError.value = ''
  reviewed.value = false
  feeRatioConfirmed.value = false
  saved.value = null
  exported.value = false
}

const stageLabels = computed(() => m.value.transfer.stages)
</script>

<template>
  <section class="tx-flow" aria-labelledby="transfer-heading" :data-source-generation="source?.generation">
    <div class="page-heading">
      <div><h1 id="transfer-heading">{{ m.transfer.title }}</h1><p>{{ m.transfer.description }}</p></div>
      <button type="button" class="button secondary" @click="$emit('home')"><ArrowLeft :size="15" />{{ m.transfer.back }}</button>
    </div>

    <ol class="stage-strip" :aria-label="m.transfer.title">
      <li v-for="(item, index) in stages" :key="item">
        <button type="button" :class="{ selected: stage === item }" :aria-current="stage === item ? 'step' : undefined"
                :disabled="(!!saved && item !== 'export') || stages.indexOf(stage) < index" @click="stage = item">
          {{ index + 1 }}. {{ stageLabels[item] }}
        </button>
      </li>
    </ol>
    <p class="wallet-muted">{{ m.transfer.stageHint[stage] }}</p>
    <p v-if="!walletNative" class="notice" role="status">{{ m.txCenter.previewNote }}</p>

    <section v-if="stage === 'form'" class="panel workspace-panel tx-panel" aria-labelledby="transfer-form-title">
      <div class="panel-heading"><span class="module-icon gold"><WalletCards :size="22" /></span>
        <div><h2 id="transfer-form-title">{{ m.transfer.payer }}</h2><p>{{ m.transfer.balanceNote }}</p></div>
      </div>
      <template v-if="payer">
        <dl class="wallet-details">
          <div><dt>{{ m.transfer.payer }}</dt><dd><strong>{{ payer.label || m.wallet.watchAddress }}</strong></dd></div>
          <div><dt>{{ m.wallet.publicAddress }}</dt><dd><code>{{ payer.address }}</code></dd></div>
          <div>
            <dt>{{ m.transfer.balance }}</dt>
            <dd class="tx-balance-line" data-wallet-balance>
              <template v-if="payerBalance">
                <span v-if="balanceKnown">{{ balanceZhu !== null ? formatZhu(balanceZhu, payerBalance.zhuFraction) + " HAC" : "—" }}<small v-if="payerBalanceProvenance" class="wallet-muted">{{ payerBalanceProvenance }}</small></span>
                <span v-else-if="payerBalance.state === 'stale'" class="chip danger">{{ m.transfer.balanceStale }}<small v-if="payerBalanceProvenance" class="wallet-muted">{{ payerBalanceProvenance }}</small></span>
                <span v-else class="chip neutral">{{ m.transfer.balanceUnchecked }}</span>
              </template>
              <span v-else class="chip neutral">{{ m.transfer.balanceUnchecked }}</span>
              <button type="button" class="text-button" :disabled="txPending || !payer || !source" @click="tx.refreshBalance(payer.address, true)">
                <RefreshCw :size="14" />{{ m.shared.refresh }}
              </button>
            </dd>
          </div>
        </dl>

        <form class="wallet-form" novalidate @submit.prevent="goReview">
          <label class="field">
            <span>{{ m.transfer.recipient }}</span>
            <input v-model="recipient" @input="recipientError = ''" autocomplete="off" spellcheck="false" list="transfer-recipient-history"
                   :aria-invalid="!!recipientError" :aria-describedby="recipientError ? 'transfer-recipient-error' : undefined" required />
          </label>
          <p v-if="recipientError" id="transfer-recipient-error" class="notice error" role="alert">{{ recipientError }}</p>
          <datalist id="transfer-recipient-history">
            <option v-for="item in recipients" :key="item" :value="item" />
          </datalist>
          <p class="wallet-muted">{{ m.transfer.recipientHint }}<template v-if="recipients.length"> {{ m.transfer.recipientHistory }}.</template></p>

          <label class="field">
            <span>{{ m.transfer.amount }}</span>
            <input v-model="amount" @input="amountError = ''" inputmode="decimal" autocomplete="off" spellcheck="false"
                   :aria-invalid="!!amountError" :aria-describedby="amountError ? 'transfer-amount-error' : undefined" required />
          </label>
          <p v-if="amountError" id="transfer-amount-error" class="notice error" role="alert">{{ amountError }}</p>
          <p class="wallet-muted">{{ m.transfer.amountRule }}</p>

          <label class="field">
            <span>{{ m.transfer.fee }}</span>
            <input v-model="fee" @input="feeError = ''" inputmode="decimal" autocomplete="off" spellcheck="false"
                   :aria-invalid="!!feeError" :aria-describedby="feeError ? 'transfer-fee-error' : undefined" required />
          </label>
          <p v-if="feeError" id="transfer-fee-error" class="notice error" role="alert">{{ feeError }}</p>
          <p class="wallet-muted">{{ m.transfer.feeRule }}</p>
          <label v-if="!walletNative || walletFixture" class="field"><span>{{ m.sign.fields.feePayer }}</span>
            <select v-model="feePayerAddress" :disabled="source?.chainId==='0'">
              <option value="">{{ m.transfer.ownFee }}</option>
              <option v-for="account in accounts.filter(item => item.address !== payer?.address)" :key="account.id" :value="account.address">{{ account.label || m.wallet.watchAddress }} · {{ account.address }}</option>
            </select>
          </label>
          <p v-if="sponsored" class="notice">{{ m.transfer.sponsorNote }}<template v-if="feePayer"><br />{{ m.transfer.balance }} · {{ displayZhu(sponsorZhu) }} <button class="text-button" type="button" :disabled="txPending" @click="tx.refreshBalance(feePayer.address, true)">{{ m.shared.refresh }}</button></template></p>
          <div class="tx-quote-row" role="group" :aria-label="m.transfer.fee">
            <template v-if="feeQuote">
              <span class="chip neutral">{{ m.transfer.feeFloor }} · {{ displayZhu(parseZhu(feeQuote.floorZhu ?? '')) }}</span>
              <button v-if="suggestedFee" type="button" class="text-button" @click="fee = suggestedFee; feeError = ''">{{ locale === 'zh-CN' ? '填入建议手续费' : 'Use suggested fee' }} · {{ suggestedFee }} HAC</button>
              <span class="chip danger">{{ m.transfer.feeAbsoluteMax }} · {{ displayZhu(absoluteMaxZhu) }}</span>
              <span v-if="feeQuote.applicableHeight !== null" class="wallet-muted">{{ m.transfer.quoteHeight }} #{{ feeQuote.applicableHeight }}</span>
            </template>
            <span v-else class="wallet-muted">{{ m.transfer.quoteMissing }}</span>
            <button type="button" class="text-button" :disabled="txPending || !sourceCanDraft" @click="tx.loadFeeQuote(profile)">
              <RefreshCw :size="14" />{{ m.transfer.quoteRefresh }}
            </button>
          </div>

          <details class="advanced-options">
            <summary>{{ m.transfer.advanced }}</summary>
            <label class="field">
              <span>{{ m.transfer.customTime }}</span>
              <input v-model="customTime" inputmode="numeric" autocomplete="off" spellcheck="false" :placeholder="m.transfer.timestampNow" />
            </label>
            <p class="wallet-muted">{{ m.transfer.timestampHint }}</p>
          </details>

          <dl class="wallet-details">
            <div><dt>{{ m.transfer.chainConstraint }}</dt><dd><code :title="source?.genesisHash">{{ interpolate(m.transfer.chainLine, { chainId: source?.chainId ?? m.shared.unknown, genesis: genesisShort }) }}</code></dd></div>
            <div><dt>{{ m.transfer.source }}</dt><dd>{{ source ? interpolate(m.txCenter.sourceChip, { source: source.sourceId }) : m.transfer.sourceMissing }}<template v-if="source && !source.synced"> · {{ m.transfer.balanceStale }}</template></dd></div>
          </dl>

          <p v-if="timeError" class="notice error" role="alert">{{ timeError }}</p>
          <p v-if="txError" class="notice error" role="alert">{{ txError }}</p>
          <p v-if="!sourceCanDraft" class="notice" role="status">{{ m.transfer.readOnlySource }} <a class="text-button" href="#/wallet/txcenter">{{ m.wallet.txCenterEntry }} →</a></p>
          <div class="action-row">
            <button class="button primary" type="submit" :disabled="txPending || !payer || !sourceCanDraft || (sponsored && !feePayer) || (useCustomTimeValue && !customTimeValid)">{{ m.transfer.toReview }}</button>
          </div>
        </form>
      </template>
      <p v-else class="wallet-empty">{{ m.transfer.missingAccount }}</p>
    </section>

    <section v-else-if="stage === 'review'" class="panel workspace-panel tx-panel" aria-labelledby="transfer-review-title">
      <div class="panel-heading"><span class="module-icon violet"><AlertTriangle :size="22" /></span>
        <div><h2 id="transfer-review-title">{{ m.transfer.reviewHeading }}</h2><p>{{ m.transfer.stageHint.review }}</p></div>
      </div>
      <dl class="wallet-details tx-review-list">
        <div><dt>{{ m.transfer.payer }}</dt><dd><code>{{ payer?.address }}</code><span class="tx-inspect-amount">{{ displayZhu(payerDebit) }}</span></dd></div>
        <div><dt>{{ m.transfer.reviewRecipient }}</dt><dd><code>{{ recipient.trim() }}</code></dd></div>
        <div><dt>{{ m.transfer.reviewAmount }}</dt><dd>{{ displayZhu(amountZhu) }}</dd></div>
        <div><dt>{{ m.transfer.reviewFee }}</dt><dd>{{ displayZhu(feeZhu) }}</dd></div>
        <div><dt>{{ m.sign.fields.feePayer }}</dt><dd><code>{{ feePayer?.address ?? payer?.address }}</code></dd></div>
        <div><dt>{{ m.transfer.reviewTotal }}</dt><dd><strong>{{ displayZhu(totalZhu) }}</strong></dd></div>
        <div>
          <dt>{{ m.transfer.reviewRemaining }}</dt>
          <dd class="tx-balance-line">
            <span v-if="balanceKnown">{{ remainingZhu === null ? '—' : `${formatZhu(remainingZhu, payerBalance?.zhuFraction)} HAC` }}</span>
            <span v-else class="chip neutral">{{ m.transfer.balanceUnchecked }}</span>
          </dd>
        </div>
        <div v-if="sponsored"><dt>{{ m.transfer.sponsorRemaining }}</dt><dd>{{ displayZhu(sponsorRemaining) }}</dd></div>
        <div><dt>{{ m.transfer.reviewTime }}</dt><dd>{{ formatTime(timestampSec) }} · {{ new Date(timestampSec * 1000).toISOString() }}</dd></div>
        <div><dt>{{ m.transfer.reviewChain }}</dt><dd><code :title="source?.genesisHash">{{ interpolate(m.transfer.chainLine, { chainId: source?.chainId ?? m.shared.unknown, genesis: genesisShort }) }}</code></dd></div>
        <div><dt>{{ m.transfer.reviewSource }}</dt><dd>{{ source ? interpolate(m.txCenter.sourceChip, { source: source.sourceId }) : m.transfer.sourceMissing }}</dd></div>
      </dl>

      <p v-if="insufficient" class="notice error" role="alert">{{ m.transfer.insufficient }}</p>
      <p v-if="!balanceKnown" class="notice" role="status">{{ m.transfer.uncheckedNote }}</p>

      <div v-if="feeRatio" class="tx-ratio-warning" role="alert">
        <p><AlertTriangle :size="17" /><strong>{{ interpolate(m.transfer.feeRatioWarning, { percent: feeRatioPercent }) }}</strong></p>
        <button type="button" class="button secondary" :disabled="feeRatioConfirmed || txPending" @click="feeRatioConfirmed = true">
          {{ feeRatioConfirmed ? m.transfer.reviewConfirmed : m.transfer.feeRatioConfirm }}
        </button>
      </div>

      <div class="action-row">
        <div class="notice" v-if="outstanding.length">
          <strong>{{locale==='zh-CN'?'未决付款估算（含草稿，可能已扣款）':'Outstanding estimates including drafts. Some may already be debited.'}}</strong>
          <p v-for="c in commitments" :key="c.address">{{c.address}} · {{displayZhu(c.total)}}</p>
          <p class="notice error" v-if="duplicates.length">{{locale==='zh-CN'?'同一付款人、收款人及金额的未决记录':'Possible duplicate payments'}} × {{duplicates.length}}</p>
          <p v-for="r in outstanding" :key="r.draftId"><a :href="'#/wallet/txcenter?draft='+r.draftId">{{r.reviewShortCode}}</a> · {{r.status}} · {{r.recipient}}</p>
          <label><input type="checkbox" v-model="acknowledged"/> {{locale==='zh-CN'?'已核对未决付款，仍需另建一笔':'I checked pending payments and need another payment'}}</label>
        </div>
        <button type="button" class="button primary" :disabled="reviewed || txPending" @click="reviewed = true">{{ reviewed ? m.transfer.reviewConfirmed : m.transfer.confirmReview }}</button>
      </div>
      <p class="notice" role="note">{{ m.transfer.submitPending }} <span class="chip neutral">{{ m.transfer.submitDisabled }}</span></p>

      <p v-if="txError" class="notice error" role="alert">{{ txError }}</p>
      <div class="action-row">
        <button type="button" class="button secondary" :disabled="txPending" @click="backToForm"><ArrowLeft :size="15" />{{ m.transfer.backToForm }}</button>
        <button type="button" class="button primary" :disabled="!canExport || txPending" @click="stage = 'export'">{{ m.transfer.toExport }}</button>
      </div>
    </section>

    <section v-else class="panel workspace-panel tx-panel" aria-labelledby="transfer-export-title">
      <div class="panel-heading"><span class="module-icon cyan"><WalletCards :size="22" /></span>
        <div><h2 id="transfer-export-title">{{ m.transfer.exportHeading }}</h2><p>{{ m.transfer.exportNote }}</p></div>
      </div>
      <template v-if="saved">
        <dl class="wallet-details">
          <div><dt>{{ m.transfer.reviewCode }}</dt><dd><code class="tx-mono">{{ saved.reviewShortCode }}</code></dd></div>
          <div><dt>{{ m.transfer.draftIdLabel }}</dt><dd><code class="tx-mono">{{ saved.draftId }}</code></dd></div>
          <div><dt>{{ m.transfer.unsignedFile }}</dt><dd><code>*.hacunsigned</code></dd></div>
        </dl>
        <p v-if="exported" class="form-feedback" role="status">{{ m.transfer.exported }}</p>
        <p v-else-if="txPending" class="wallet-muted" role="status">{{ m.transfer.exportPendingFile }}</p>
        <p v-else-if="txError" class="notice error" role="alert">{{ txError }}<template v-if="!walletNative"> {{ m.transfer.exportFailed }}</template></p>
        <p v-else class="notice" role="status">{{ m.transfer.exportFailed }}</p>
        <div v-if="exported" class="notice">
          <span>{{ locale === 'zh-CN' ? '请在离线钱包核对并签名，再到交易中心导入 .hacsigned 文件。' : 'Review and sign in the offline wallet, then import the .hacsigned file in the transaction center.' }}</span>
          <a class="button primary" :href="'#/wallet/txcenter?draft=' + saved.draftId">{{ m.wallet.txCenterEntry }} →</a>
        </div>
        <div class="action-row">
          <button type="button" class="button secondary" :disabled="txPending" @click="reexport">{{ m.txCenter.actions.reexport }}</button>
          <button v-if="walletNative" type="button" class="button secondary" :disabled="txPending" @click="showRaw">{{ m.transfer.rawExport }}</button>
          <button type="button" class="button primary" :disabled="txPending" @click="resetAll">{{ m.transfer.anotherOne }}</button>
        </div>
        <template v-if="rawExport">
          <label class="field"><span>{{ m.sign.rawHexLabel }}</span><textarea readonly :value="rawExport" rows="4" spellcheck="false" @focus="($event.target as HTMLTextAreaElement).select()" /></label>
          <button class="button secondary" type="button" @click="copyRaw">{{ m.sign.copyHex }}</button>
          <p v-if="rawCopied" class="form-feedback" role="status">{{ m.sign.copyDone }}</p>
        </template>
      </template>
      <template v-else>
        <p v-if="txPending" class="wallet-muted" role="status">{{ m.shared.loading }}</p>
        <p v-else-if="txError" class="notice error" role="alert">{{ txError }}</p>
        <div class="action-row">
          <button type="button" class="button secondary" :disabled="txPending" @click="stage = 'review'"><ArrowLeft :size="15" />{{ m.transfer.backToReview }}</button>
          <button type="button" class="button primary" :disabled="txPending || !canExport" @click="doExport">{{ m.transfer.startExport }}</button>
        </div>
      </template>
    </section>
  </section>
</template>
