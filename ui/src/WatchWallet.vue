<script setup lang="ts">
import { invoke } from '@tauri-apps/api/core'
import type { NodeSnapshot } from './node'
import QrcodeVue from 'qrcode.vue'
import ChainLink from './ChainLink.vue'
import { ArrowRight, Copy, Eye, FileDown, FileUp, History, Pencil, Plus, RefreshCw, Trash2, WalletCards, WifiOff } from 'lucide-vue-next'
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from './i18n'
import { copyWalletText, signingEnabled, walletNative } from './wallet'
import { formatZhu, parseZhu } from './amount'
import type { TxCenterState } from './txCenter'
import type { WatchWalletState } from './watchWallet'

const { m, locale } = useI18n()
const props = defineProps<{ node: NodeSnapshot | null; wallet: WatchWalletState; tx: TxCenterState }>()
const { accounts, selected, selectedAddress, error, pending, loaded } = props.wallet
const zh = computed(() => locale.value === 'zh-CN')
const showAdd = ref(!walletNative)
const opening = ref(false)
const offlineState = ref<'opened' | 'existing' | 'failed' | null>(null)
const sourceProblem = ref('')
const querying = ref(false)
const balanceProblem = ref(false)
const source = props.tx.source
const canConnect = computed(() => props.node?.phase === 'running' && props.node.height != null && !!props.node.url)
async function launchOffline() {
  if (opening.value) return
  opening.value = true
  try {
    offlineState.value = await invoke<boolean>('open_offline_wallet') ? 'opened' : 'existing'
  } catch {
    offlineState.value = 'failed'
  } finally {
    opening.value = false
  }
}

async function connectLocal() {
  const url = props.node?.url
  if (!url || !canConnect.value) return
  sourceProblem.value = ''
  const saved = props.tx.sourceReport.value?.sources.find(item => item.kind === 'next-http' && item.url === url)
  const ok = await props.tx.selectSource(saved ? { id: saved.id, locale: locale.value }
    : { kind: 'next-http', url, label: 'Hacash · localhost', locale: locale.value })
  if (!ok) sourceProblem.value = props.tx.error.value
  else if (!source.value?.chainIdentityVerified) sourceProblem.value = 'unavailable'
}

async function queryBalance() {
  const account = selected.value
  if (!account || !source.value || querying.value) return
  const origin = source.value.sourceId
  querying.value = true
  balanceProblem.value = false
  try {
    const ok = await props.tx.refreshBalance(account.address, true)
    if (origin === source.value?.sourceId && selected.value?.address === account.address) {
      balanceProblem.value = !ok || !balance.value || balance.value.state === 'unknown'
    }
  } finally {
    querying.value = false
  }
}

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
watch([selectedAddress, () => source.value?.sourceId], () => {
  balanceProblem.value = false
  receiving.value = false
  copied.value = false
  sourceProblem.value = ''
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
    <a v-if="signingEnabled" class="button primary" href="#/wallet/transfer"><ArrowRight :size="15" />{{ m.wallet.transferEntry }}</a>
    <a class="button secondary" href="#/wallet/txcenter"><History :size="15" />{{ m.wallet.txCenterEntry }}</a>
    <span v-if="!signingEnabled" class="wallet-muted">{{ zh ? '标准版支持查询余额和收款，未开放主网转账。' : 'The standard build supports balance inquiries and receiving. Mainnet payments are disabled.' }}</span>
  </div>
  <section v-if="walletNative && loaded" class="panel wallet-onboard">
    <div class="panel-heading">
      <span class="module-icon violet"><WifiOff :size="20" /></span>
      <div><h2>{{ zh ? '创建或管理账户' : 'Create or manage accounts' }}</h2>
        <p>{{ zh ? '在独立窗口创建加密钱包和随机账户，备份后仅将公开地址导入这里。' : 'Create a wallet and random account in a separate window. Back up the wallet, then import only public addresses here.' }}</p>
        <p>{{ zh ? '独立窗口不会断开设备网络。需要完全离线时，请在断网设备上操作。' : 'Opening a separate window leaves this device online. Use a disconnected device for offline storage.' }}</p>
      </div>
      <button type="button" class="button panel-end" :class="accounts.length ? 'secondary' : 'primary'" :disabled="opening" @click="launchOffline">
        {{ zh ? '打开离线钱包' : 'Open offline wallet' }} <ArrowRight :size="15"/>
      </button>
    </div>
    <p v-if="offlineState === 'failed'" class="notice error" role="alert">{{ zh ? '无法打开离线钱包。如果刚更新了客户端，请重启后再试。也可使用内置界面的桌面版并添加 --offline 启动参数。' : 'Could not open the offline wallet. Restart Desktop if you just updated it, or run the bundled app with --offline.' }}</p>
    <p v-else-if="offlineState" class="notice" role="status">{{ offlineState === 'existing' ? (zh ? '请切换到已打开的离线钱包。' : 'Switch to the existing offline wallet window.') : '' }}{{ zh ? '在「公开地址交接」中导出 .hacwatch 文件，回到这里点击「导入公开地址」。' : 'Use Public address handoff to export a .hacwatch file, then return here and choose Import public addresses.' }}</p>
  </section>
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
      <p v-else-if="loaded && !walletNative" class="wallet-empty">{{ m.wallet.noWatchAccounts }}</p>
      <p v-else-if="loaded && !showAdd" class="wallet-empty">{{ zh ? '已有账户？添加公开地址或导入 .hacwatch 文件。请勿输入私钥、助记词或密码。' : 'Already have an account? Add a public address or import a .hacwatch file. Never enter a private key, recovery phrase or password here.' }}</p>
      <button v-if="walletNative && loaded" type="button" class="button secondary" :disabled="pending" @click="wallet.importPublic(locale)">
        <FileDown :size="15" />{{ m.wallet.importPublic }}
      </button>
    </section>

    <section class="panel workspace-panel wallet-panel" aria-labelledby="watch-details-title">
      <div class="panel-heading">
        <span class="module-icon gold"><Eye :size="22" /></span>
        <div><h2 id="watch-details-title">{{ m.wallet.accountDetails }}</h2><p>{{ m.wallet.watchDetails }}</p></div>
      </div>
      <div v-if="walletNative && !source" class="wallet-connect">
        <strong>{{ m.transfer.sourceMissing }}</strong>
        <p v-if="tx.sourceReport.value?.activeId">{{ zh ? '之前选择的节点暂时不可用，请检查连接或重新选择。' : 'The selected node is unavailable. Check connectivity or choose another source.' }}</p>
        <p v-if="canConnect"><code>{{ node?.url }}</code> · #{{ node?.height }}</p>
        <p>{{ zh ? '选择节点后，点击查询才会发送当前公开地址。' : 'Selecting a node does not send the address. A balance query shares the selected public address.' }}</p>
        <div class="action-row">
          <button v-if="canConnect" type="button" class="button secondary" :disabled="tx.pending.value > 0" @click="connectLocal">{{ zh ? '使用本机节点' : 'Use local node' }}</button>
          <a v-else-if="node?.embedded" class="button secondary" href="#node">{{ m.overview.viewNode }}</a>
          <a class="text-button" href="#/wallet/txcenter">{{ zh ? '选择其他节点' : 'Choose another node' }} →</a>
        </div>
        <p v-if="sourceProblem" role="alert" class="notice error">{{ zh ? '未能连接并核验本机节点，请检查节点状态后重试。' : 'Could not verify the local node. Check its status and try again.' }}</p>
      </div>
      <p v-if="source && !selected" class="wallet-muted">{{ endpoint ?? source.sourceId }} · {{ source.synced ? m.txCenter.sourceSynced : m.txCenter.sourceUnsynced }}</p>
      <template v-if="selected">
        <div class="balance-summary" aria-live="polite">
          <span>{{ m.transfer.balance }} <span v-if="balance?.state === 'stale'" class="chip danger">{{ m.transfer.balanceStale }}</span></span>
          <strong data-testid="account-balance">{{ balance && balance.state !== 'unknown' ? balanceText : balanceProblem ? m.shared.unknown : (zh ? '尚未查询' : 'Not checked') }}</strong>
          <p v-if="source">{{ endpoint ?? source.sourceId }} · {{ source.chainIdentityVerified ? (zh ? '已核验创世' : 'Genesis verified') : m.txCenter.sourceUnverified }} · {{ source.synced ? m.txCenter.sourceSynced : m.txCenter.sourceUnsynced }}</p>
          <p v-if="balance?.readAt != null">{{ balance.height != null ? '#' + balance.height + ' · ' : '' }}{{ new Date(balance.readAt * 1000).toLocaleString(locale) }}</p>
          <p v-if="balanceProblem" class="notice error" role="alert">{{ zh ? '未获取到余额，请检查节点后重试。' : 'Balance unavailable. Check the node and try again.' }}</p>
          <div v-if="source" class="action-row">
            <button type="button" class="button primary" data-query-balance :disabled="querying || tx.pending.value > 0" @click="queryBalance"><RefreshCw :size="15" />{{ querying ? m.shared.loading : zh ? '查询余额' : 'Check balance' }}</button>
            <a class="text-button" href="#/wallet/txcenter">{{ zh ? '节点设置' : 'Node settings' }}</a>
          </div>
        </div>
        <dl class="wallet-details" aria-live="polite">
          <div v-if="selected.label"><dt>{{ m.wallet.label }}</dt><dd>{{ selected.label }}</dd></div>
          <div><dt>{{ m.wallet.publicAddress }}</dt><dd><code>{{ selected.address }}</code></dd></div>
          <div v-if="balance?.wireAmount"><dt>{{ m.transfer.reportedAmount }}</dt><dd><code>{{ balance.wireAmount }}</code></dd></div>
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
      <p v-else-if="!walletNative || source" class="wallet-empty">{{ m.wallet.noSelection }}</p>
    </section>
  </div>
  </div>
</template>

<style scoped>
.wallet-onboard { padding: 18px 22px; margin-bottom: 16px; }
.wallet-onboard .panel-heading { flex-wrap: wrap; }
.wallet-onboard .panel-heading div { flex: 1 1 280px; }
.wallet-onboard .notice { margin-top: 12px; }
.wallet-connect, .balance-summary { width: 100%; display: grid; gap: 9px; padding: 16px; background: #f6f5ff; border-radius: 10px; font-size: 13px; color: #504c73; line-height: 1.5; overflow-wrap: anywhere; }
.balance-summary strong { font-size: 21px; color: #302965; font-variant-numeric: tabular-nums; }
.balance-summary p { font-size: 12px; }
</style>
