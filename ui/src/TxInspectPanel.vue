<script setup lang="ts">
import { Eye, EyeOff, LockKeyhole } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'
import { formatZhu, parseZhu } from './amount'
import { interpolate, useI18n } from './i18n'
import type { PublicAccount, InspectReport } from './wallet'

// §6.1 shared offline review layout. Field order is fixed by the plan:
// source / review code / transaction time / asset source / recipient / fee payer / this authorization /
// action list / signed n/m + missing + disclaimer + actions. Works locked: the
// account picker only appears for unlocked signing accounts.

const { m, locale } = useI18n()
const props = defineProps<{
  report: InspectReport
  sourceKind: 'file' | 'raw' | 'local'
  unsignedHex: string | null
  reviewId: string | null
  accounts: PublicAccount[] // empty when the vault is locked
  pending: boolean
}>()
const emit = defineEmits<{ cancel: []; append: [accountId: string] }>()

const chosen = ref('')
const showOriginal = ref(false)

const amountHac = computed(() => {
  const value = parseZhu(props.report.amountZhu)
  return value === null ? m.value.shared.unknown : formatZhu(value)
})
const feeHac = computed(() => {
  const value = parseZhu(props.report.feeZhu)
  return value === null ? m.value.shared.unknown : formatZhu(value)
})
const totalHac = computed(() => {
  const value = parseZhu(props.report.amountZhu)
  const fee = parseZhu(props.report.feeZhu)
  return value === null || fee === null ? m.value.shared.unknown : formatZhu(value + fee)
})
const signedTotal = computed(() => props.report.signaturesDone.length + props.report.signaturesMissing.length)
const expired = computed(() => props.report.warnings.includes('signing_expired'))
const eligible = computed(() => expired.value ? [] : props.accounts.filter(account => props.report.signaturesMissing.includes(account.address)))
const warningText = computed(() => {
  const labels: Record<string, string> = m.value.sign.warningCodes
  return props.report.warnings.map(code => labels[code] ?? code).join(' · ')
})
const chosenAccount = computed(() => eligible.value.find(account => account.id === chosen.value) ?? null)
watch(eligible, list => { if (!list.some(account => account.id === chosen.value)) chosen.value = '' })
const isSponsor = computed(() => !!chosenAccount.value && chosenAccount.value.address === props.report.feePayer && props.report.payer !== props.report.feePayer)
const coversFee = computed(() => chosenAccount.value ? chosenAccount.value.address === props.report.feePayer : props.report.payer === props.report.feePayer)

function formatTime(sec: number) {
  return new Date(sec * 1000).toLocaleString(locale.value, { hour12: false })
}

function addressLabel(address: string) {
  const account = props.accounts.find(item => item.address === address)
  return account?.label || address
}

function submitAppend() {
  const account = chosenAccount.value
  if (!account) return
  emit('append', account.id)
}
</script>

<template>
  <div class="tx-inspect">
    <p v-if="report.chainId==='0'" class="notice error">Hacash MAINNET · 主网真实付款</p>
    <p class="wallet-muted tx-inspect-line">{{ interpolate(m.sign.offlineLine, { chainId: report.chainId, genesis: report.genesisHash }) }}</p>
    <p v-if="sourceKind === 'raw'" class="notice error" role="alert">{{ m.sign.rawHexBanner }}</p>
    <p v-if="report.warnings.length" class="notice" role="status">{{ m.sign.warnings }} · {{ warningText }}</p>

    <dl class="wallet-details tx-inspect-list">
      <div><dt>{{ m.sign.fields.source }}</dt><dd>{{ sourceKind === 'local' ? m.sign.sourceLocal : sourceKind === 'raw' ? m.sign.sourceRaw : m.sign.sourceFile }} · {{ m.sign.stage[report.stage] }}</dd></div>
      <div><dt>{{ m.sign.fields.review }}</dt><dd><code class="tx-mono">{{ report.reviewShortCode }}</code></dd></div>
      <div><dt>{{ m.sign.fields.time }}</dt><dd>{{ formatTime(report.timestampSec) }}<br /><span class="wallet-muted">{{ new Date(report.timestampSec * 1000).toISOString() }}</span></dd></div>
      <div><dt>{{ m.sign.fields.payer }}</dt><dd><code>{{ report.payer }}</code><span class="tx-inspect-amount">{{ m.txCenter.directionOut }} {{ amountHac }} HAC</span></dd></div>
      <div><dt>{{ m.sign.fields.recipient }}</dt><dd><code>{{ report.recipient }}</code><span class="tx-inspect-amount">{{ m.txCenter.directionIn }} {{ amountHac }} HAC</span></dd></div>
      <div><dt>{{ m.sign.fields.feePayer }}</dt><dd><code>{{ report.feePayer }}</code><span class="tx-inspect-amount">{{ feeHac }} HAC</span></dd></div>
      <div>
        <dt>{{ m.sign.fields.authorization }}</dt>
        <dd>
          <span v-if="report.stage === 'signed'">{{ m.sign.authorizationComplete }}</span>
          <template v-else-if="chosenAccount || report.payer === report.feePayer">
            <strong>{{ chosenAccount?.address ?? report.payer }}</strong> · {{ isSponsor ? m.sign.feeAuthorization : m.txCenter.directionOut }} {{ isSponsor ? feeHac : (coversFee ? totalHac : amountHac) }} HAC
            <span class="wallet-muted">{{ coversFee ? m.sign.coversFeeYes : m.sign.coversFeeNo }}</span>
          </template>
          <span v-else>{{ m.sign.chooseMatchingAccount }}<br />{{ report.payer }} · {{ m.sign.coversFeeNo }}<br />{{ report.feePayer }} · {{ m.sign.coversFeeYes }}</span>
        </dd>
      </div>
      <div>
        <dt>{{ m.sign.fields.actions }}</dt>
        <dd class="tx-inspect-actions">
          <span>1. {{ interpolate(m.sign.actionChainAllow, { chainId: report.chainId }) }}</span>
          <span>2. {{ interpolate(m.sign.actionTransfer, { from: report.payer, to: report.recipient }) }}</span>
        </dd>
      </div>
      <div>
        <dt>{{ m.sign.fields.signatures }}</dt>
        <dd>
          <strong>{{ interpolate(m.sign.signedOf, { done: report.signaturesDone.length, total: signedTotal }) }}</strong>
          <ul class="tx-signer-list">
            <li v-for="who in report.signaturesDone" :key="who" class="tx-signer-done"><code>{{ who }}</code><span>{{ interpolate(m.sign.verified, { who: addressLabel(who) }) }}</span></li>
            <li v-for="who in report.signaturesMissing" :key="who" class="tx-signer-missing"><code>{{ who }}</code><span>{{ interpolate(m.sign.missing, { who: addressLabel(who) }) }}</span></li>
          </ul>
        </dd>
      </div>
    </dl>

    <p class="notice tx-disclaimer" role="note">{{ m.sign.disclaimer }}</p>

    <button type="button" class="text-button" :aria-expanded="showOriginal" @click="showOriginal = !showOriginal">
      <component :is="showOriginal ? EyeOff : Eye" :size="15" />{{ showOriginal ? m.sign.hideOriginal : m.sign.viewOriginal }}
    </button>
    <div v-if="showOriginal" class="tx-original">
      <dl class="wallet-details">
        <div><dt>{{ m.sign.unsignedHex }}</dt><dd><code class="tx-mono">{{ unsignedHex ?? m.shared.unknown }}</code></dd></div>
        <div><dt>{{ m.sign.reviewIdFull }}</dt><dd><code class="tx-mono">{{ reviewId ?? m.shared.unknown }}</code></dd></div>
      </dl>
    </div>

    <div class="action-row">
      <button type="button" class="button secondary" :disabled="pending" @click="emit('cancel')">{{ m.sign.cancel }}</button>
      <template v-if="eligible.length && report.stage !== 'signed'">
        <label class="field tx-account-field">
          <span>{{ m.sign.chooseAccount }}</span>
          <select v-model="chosen">
            <option value="" disabled>—</option>
            <option v-for="account in eligible" :key="account.id" :value="account.id">
              {{ account.label || m.wallet.signingAccount }} · {{ account.address }}
            </option>
          </select>
        </label>
        <button type="button" class="button primary" :disabled="pending || !chosenAccount" @click="submitAppend">
          {{ interpolate(m.sign.appendWith, { account: chosenAccount?.label || m.wallet.signingAccount }) }}
        </button>
      </template>
      <span v-else-if="report.stage !== 'signed'" class="wallet-muted"><LockKeyhole :size="15" /> {{ expired ? m.sign.expiredWarning : (accounts.length ? m.sign.missingMatchingKeys : m.sign.lockedNote) }}</span>
    </div>
  </div>
</template>
