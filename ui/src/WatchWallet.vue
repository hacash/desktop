<script setup lang="ts">
import QrcodeVue from 'qrcode.vue'
import ChainLink from './ChainLink.vue'
import { ArrowRight, Copy, Eye, FileDown, FileUp, History, Pencil, Plus, RefreshCw, Trash2, WalletCards, WifiOff } from 'lucide-vue-next'
import { computed, nextTick, ref } from 'vue'
import { useI18n } from './i18n'
import { copyWalletText, walletNative } from './wallet'
import { formatZhu, parseZhu } from './amount'
import type { TxCenterState } from './txCenter'
import type { WatchWalletState } from './watchWallet'

const { m, locale } = useI18n()
const props = defineProps<{ wallet: WatchWalletState; tx: TxCenterState }>()
const { accounts, selected, selectedAddress, error, pending, loaded } = props.wallet
const offlineHint = computed(() => m.value.wallet.offlineHint.split('{option}'))
const showAdd = ref(accounts.value.length === 0)
const addressInput = ref<HTMLInputElement | null>(null)
const addButton = ref<HTMLButtonElement | null>(null)
const address = ref('')
const label = ref('')
const confirmingRemoval = ref(false)
const editing = ref(false)
const exportDone = ref(false)
const copied = ref(false)
const receiving=ref(false)
const qr=ref<HTMLElement>()
function download(){
 const canvas=qr.value?.querySelector('canvas')
 if(!canvas || !selected.value)return
 const a=document.createElement('a')
 a.download='Hacash-'+selected.value.address+'.png'
 a.href=canvas.toDataURL('image/png')
 a.click()
}
const endpoint=computed(()=>props.tx.sourceReport.value?.sources.find(s=>s.id===props.tx.source.value?.sourceId)?.url)

const balance = computed(() => selected.value ? props.tx.balances.value[selected.value.address] : undefined)
const balanceText = computed(() => {
  if (!balance.value || balance.value.state === 'unknown') return m.value.shared.unknown
  const amount = parseZhu(balance.value.amountZhu)
  return amount === null ? m.value.shared.unknown : `${formatZhu(amount, balance.value.zhuFraction)} HAC`
})
const errorText = computed(() => {
  if (error.value === 'invalidAddress' || error.value === 'duplicateAddress') return m.value.wallet[error.value]
  const errors: Record<string, string> = m.value.walletErrors
  return Object.hasOwn(errors, error.value) ? errors[error.value] : errors.unavailable
})

function selectAccount(accountAddress: string) {
  selectedAddress.value = accountAddress
  confirmingRemoval.value = false
  editing.value = false
  exportDone.value = false
  copied.value = false
}

async function openAdd() {
  showAdd.value = true
  error.value = ''
  await nextTick()
  addressInput.value?.focus()
}

async function addAddress() {
  if (!await props.wallet.add(address.value.trim(), label.value.trim())) {
    addressInput.value?.focus()
    return
  }
  selectAccount(selectedAddress.value)
  resetForm()
  void nextTick(() => addButton.value?.focus())
}

function resetForm() {
  address.value = ''
  label.value = ''
  error.value = ''
  showAdd.value = false
}

async function removeAccount() {
  if (!selected.value || !await props.wallet.remove(selected.value.address)) return
  selectAccount(selectedAddress.value)
  void nextTick(() => addButton.value?.focus())
}

const newLabel = ref('')
function startRename() {
  newLabel.value = selected.value?.label ?? ''
  editing.value = true
  confirmingRemoval.value = false
}

async function rename() {
  if (selected.value && await props.wallet.rename(selected.value.address, newLabel.value.trim())) editing.value = false
}

async function exportAccount() {
  exportDone.value = !!selected.value && await props.wallet.exportPublic(selected.value.id, locale.value)
}
</script>

<template>
  <div class="wallet-page">
  <div class="page-heading">
    <div><h1>{{ m.nav.wallet }}</h1><p>{{ m.wallet.description }}</p></div>
    <span class="chip neutral"><Eye :size="15" />{{ m.wallet.watch }}</span>
  </div>
  <div class="action-row wallet-entries">
    <a class="button secondary" href="#/wallet/transfer"><ArrowRight :size="15" />{{ m.wallet.transferEntry }}</a>
    <a class="button secondary" href="#/wallet/txcenter"><History :size="15" />{{ m.wallet.txCenterEntry }}</a>
  </div>
  <div class="wallet-grid">
    <section class="panel workspace-panel wallet-panel" aria-labelledby="watch-accounts-title">
      <div class="panel-heading wallet-panel-header">
        <div><h2 id="watch-accounts-title">{{ m.wallet.accounts }}</h2><p>{{ walletNative ? m.wallet.watchStored : m.wallet.watchDescription }}</p></div>
        <button ref="addButton" type="button" class="button secondary" :disabled="!loaded || pending" :aria-expanded="showAdd" aria-controls="watch-address-form" @click="openAdd">
          <Plus :size="16" />{{ m.wallet.addAddress }}
        </button>
      </div>
      <form v-show="loaded && showAdd" id="watch-address-form" class="wallet-form" novalidate @submit.prevent="addAddress">
        <label class="field">
          <span>{{ m.wallet.publicAddress }}</span>
          <input ref="addressInput" v-model="address" autocomplete="off" spellcheck="false" :placeholder="m.wallet.addressPlaceholder"
                 :aria-invalid="!!error" :aria-describedby="error ? 'watch-address-error' : 'watch-address-hint'" required @input="error = ''" />
        </label>
        <p id="watch-address-hint" class="wallet-muted">{{ walletNative ? m.wallet.publicOnly : m.wallet.addressHint }}</p>
        <label class="field"><span>{{ m.wallet.accountLabel }}</span><input v-model="label" maxlength="48" autocomplete="off" /></label>
        <div class="action-row">
          <button class="button primary" type="submit" :disabled="pending">{{ m.wallet.saveAddress }}</button>
          <button class="button secondary" type="button" :disabled="pending" @click="resetForm(); addButton?.focus()">{{ m.wallet.cancel }}</button>
        </div>
      </form>
      <p v-if="error" id="watch-address-error" class="notice error" role="alert">{{ errorText }}</p>
      <button v-if="!loaded && !pending" type="button" class="button secondary" @click="wallet.load">{{ m.shared.retry }}</button>
      <span v-else-if="!loaded" role="status">{{ m.shared.loading }}</span>
      <ul v-if="accounts.length" class="wallet-account-list">
        <li v-for="account in accounts" :key="account.address">
          <button type="button" :aria-pressed="account.address === selectedAddress" @click="selectAccount(account.address)">
            <WalletCards :size="18" aria-hidden="true" />
            <span><strong>{{ account.label || m.wallet.watchAddress }}</strong><code>{{ account.address }}</code></span>
          </button>
        </li>
      </ul>
      <p v-else-if="loaded" class="wallet-empty">{{ m.wallet.noWatchAccounts }}</p>
      <button v-if="walletNative && loaded" type="button" class="button secondary" :disabled="pending" @click="wallet.importPublic(locale)">
        <FileDown :size="15" />{{ m.wallet.importPublic }}
      </button>
    </section>

    <section class="panel workspace-panel wallet-panel" aria-labelledby="watch-details-title">
      <div class="panel-heading">
        <span class="module-icon gold"><Eye :size="22" /></span>
        <div><h2 id="watch-details-title">{{ m.wallet.accountDetails }}</h2><p>{{ m.wallet.watchDetails }}</p></div>
      </div>
      <template v-if="selected">
        <dl class="wallet-details" aria-live="polite">
          <div v-if="selected.label"><dt>{{ m.wallet.label }}</dt><dd>{{ selected.label }}</dd></div>
          <div><dt>{{ m.wallet.publicAddress }}</dt><dd><code>{{ selected.address }}</code></dd></div>
          <div><dt>{{ m.transfer.balance }}</dt><dd>
            {{ balanceText }} <span v-if="balance?.state === 'stale'" class="chip danger">{{ m.transfer.balanceStale }}</span>
            <p v-if="balance?.wireAmount" class="wallet-muted">{{ m.transfer.reportedAmount }} <code>{{ balance.wireAmount }}</code></p>
            <span v-if="balance?.height != null" class="wallet-muted"> · #{{ balance.height }}</span>
            <p v-if="balance?.readAt != null" class="wallet-muted">{{ new Date(balance.readAt * 1000).toLocaleString(locale) }}</p>
          </dd></div>
          <div><dt>{{ m.transfer.source }}</dt><dd>{{ endpoint ?? tx.source.value?.sourceId ?? m.txCenter.sourceMissing }} <span v-if="tx.source.value"> · Chain {{ tx.source.value.chainId }} · {{tx.source.value.chainIdentityVerified ? (locale==='zh-CN'?'已核验创世':'Genesis verified'):m.txCenter.sourceUnverified}}</span></dd></div>
          <template v-if="balance?.holdings">
           <div><dt>SAT</dt><dd>{{balance.holdings.satoshi}}</dd></div>
           <div><dt>HACD</dt><dd>{{balance.holdings.diamond_count}} <code style="overflow-wrap:anywhere">{{balance.holdings.diamonds}}</code></dd></div>
           <div><dt>{{locale==='zh-CN'?'扩展资产':'Assets'}}</dt><dd><p v-if="!balance.holdings.assets.length">0</p>
            <p v-for="a in balance.holdings.assets" :key="a.serial">#{{a.serial}} · {{a.name}} {{a.ticket}} · {{a.amount}} {{locale==='zh-CN'?'最小单位，精度':'base units, decimals'}} {{a.decimal??'—'}}</p></dd></div>
          </template>
          <div v-else><dt>SAT · HACD · {{locale==='zh-CN'?'资产':'Assets'}}</dt><dd>{{m.shared.unknown}}</dd></div>
        </dl>
        <div class="action-row">
         <button type="button" class="button secondary" :aria-expanded="receiving" @click="receiving=!receiving">{{locale==='zh-CN'?'收款码':'Receive'}}</button>
         <ChainLink :tx="tx" :query="selected.address"/>
        </div>
        <section v-if="receiving" ref="qr" class="notice" :key="selected.address">
          <p>{{locale==='zh-CN'?'仅观察，请确认你掌握该地址的私钥':'Watch only. Verify that you control this address.'}} · {{tx.source.value?.chainIdentityVerified ? (tx.source.value.chainId==='0'?'Hacash Mainnet':'DevKit') : m.shared.unknown}}</p>
          <QrcodeVue :value="selected.address" :size="228" :margin="4" level="M" />
          <p><code>{{selected.address}}</code></p>
          <button type="button" class="text-button" @click="download">{{locale==='zh-CN'?'保存二维码':'Save QR'}} PNG</button>
        </section>
        <div v-if="!confirmingRemoval && !editing" class="action-row">
          <button type="button" class="button secondary" :disabled="!tx.source.value || tx.pending.value > 0" @click="tx.refreshBalance(selected.address, true)"><RefreshCw :size="15" />{{ m.shared.refresh }}</button>
          <button type="button" class="button secondary" @click="copyWalletText(selected.address).then(result => copied = result)"><Copy :size="15" />{{ m.wallet.copyAddress }}</button>
          <button type="button" class="button secondary wallet-remove" :disabled="pending" @click="confirmingRemoval = true">
            <Trash2 :size="15" />{{ m.wallet.removeAddress }}
          </button>
          <button v-if="walletNative" type="button" class="button secondary" :disabled="pending" @click="startRename">
            <Pencil :size="15" />{{ m.wallet.rename }}
          </button>
          <button v-if="walletNative" type="button" class="button secondary" :disabled="pending" @click="exportAccount">
            <FileUp :size="15" />{{ m.wallet.exportAddresses }}
          </button>
        </div>
        <p v-if="exportDone" class="form-feedback" role="status">{{ m.wallet.exported }}</p>
        <p v-if="copied" class="form-feedback" role="status">{{ m.wallet.addressCopied }}</p>
        <form v-if="editing" class="wallet-form" @submit.prevent="rename">
          <label class="field"><span>{{ m.wallet.accountLabel }}</span><input v-model="newLabel" maxlength="48" autocomplete="off" /></label>
          <div class="action-row">
            <button type="button" class="button secondary" :disabled="pending" @click="editing = false">{{ m.wallet.cancel }}</button>
            <button type="submit" class="button primary" :disabled="pending">{{ m.wallet.saveLabel }}</button>
          </div>
        </form>
        <div v-if="confirmingRemoval" class="wallet-confirm" role="group" :aria-label="m.wallet.removeAddress">
          <p>{{ m.wallet.confirmRemove }}</p>
          <div class="action-row">
            <button class="button secondary" type="button" @click="confirmingRemoval = false">{{ m.wallet.cancel }}</button>
            <button class="button secondary wallet-remove" type="button" :disabled="pending" @click="removeAccount">{{ m.wallet.confirmAction }}</button>
          </div>
        </div>
      </template>
      <p v-else class="wallet-empty">{{ m.wallet.noSelection }}</p>
    </section>
  </div>
  <p class="notice"><WifiOff :size="17" /><span>{{ offlineHint[0] }}<code>--offline</code>{{ offlineHint[1] }}</span></p>
  <p class="wallet-muted">{{ m.wallet.nextCapabilities }}</p>
  </div>
</template>
