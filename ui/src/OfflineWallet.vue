<script setup lang="ts">
import { Archive, ArrowLeft, Eye, FileSignature, KeyRound, LockKeyhole, Plus, Share2, ShieldCheck, WalletCards, WifiOff } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'
import Brand from './Brand.vue'
import LanguageSwitch from './LanguageSwitch.vue'
import TxInspectPanel from './TxInspectPanel.vue'
import { useI18n } from './i18n'
import { useOfflineSign, type SignMode } from './offlineTx'
import { useOfflineWallet } from './offlineWallet'
import { normalizeTxHex, offlineApi, walletNative, mainnetPayments, signingEnabled } from './wallet'

const { m, locale } = useI18n()
const tabs = [
  { id: 'accounts', icon: WalletCards },
  { id: 'backup', icon: Archive },
  { id: 'handoff', icon: Share2 },
  { id: 'sign', icon: FileSignature },
] as const
const accountActions = [
  { id: 'create', icon: Plus },
  { id: 'import', icon: KeyRound },
  { id: 'watch', icon: Eye },
] as const
const tab = ref<(typeof tabs)[number]['id']>('accounts')
const action = ref<(typeof accountActions)[number]['id'] | null>(null)
const { snapshot, preview, pending, error, refresh, update, openPreview, confirmPreview, discardPreview, run } = useOfflineWallet()
const isUnlocked = computed(() => snapshot.value?.status === 'unlocked')
const addresses = computed(() => snapshot.value?.accounts ?? [])
const needsBackup = computed(() => {
  if (!isUnlocked.value || addresses.value.length === 0) return false
  const value = snapshot.value
  return value?.revision === undefined || value.backupRevision !== value.revision
})
const chosen = ref('')
const selected = computed(() => addresses.value.find(account => account.id === chosen.value))
const exported = ref<string[]>([])
const label = ref('')
const address = ref('')
const editing = ref(false)
const removing = ref(false)
const done = ref<'exported' | 'backupSaved' | null>(null)
const errorText = computed(() => {
  const labels: Record<string, string> = m.value.walletErrors
  return Object.hasOwn(labels, error.value) ? labels[error.value] : labels.unavailable
})

// §6.1 transaction signing tab: public inspection works while locked; the
// signing account picker only renders for an unlocked vault.
const sign = useOfflineSign()
const signMode = ref<SignMode>('inspect')
const signModes: SignMode[] = mainnetPayments ? ['inspect', 'append'] : ['inspect', 'append', 'merge']
const signFeedback = ref('')
const rawHex = ref('')
const rawHexError = ref(false)
const incomingRaw = ref('')
const incomingError = ref(false)
const confirmUnbound = ref(false)
const manualCreate = ref(false)
const manual = ref({ sender: '', recipient: '', feePayer: '', amountHac: '', feeHac: '' })
const signers = computed(() => isUnlocked.value ? addresses.value.filter(account => account.kind === 'signing') : [])
const signErrorText = computed(() => {
  const labels: Record<string, string> = m.value.walletErrors
  return Object.hasOwn(labels, sign.error.value) ? labels[sign.error.value] : labels.unavailable
})

function openSign(mode: SignMode) {
  signMode.value = mode
  signFeedback.value = ''
  error.value = ''
  // Merge with a loaded base picks up the incoming file and merges (§6.3);
  // without a base the entry just loads the first file as the base.
  if (mode === 'merge' && !sign.needsBaseSession.value) void sign.inspectIncoming(locale.value)
  else void sign.inspectFile(locale.value)
}

function checkRawHex() {
  const hex = normalizeTxHex(rawHex.value)
  if (hex === null) {
    rawHexError.value = true
    return
  }
  rawHexError.value = false
  signMode.value = 'inspect'
  signFeedback.value = ''
  void sign.inspectRaw(hex).then(ok => { if (ok) rawHex.value = '' })
}

async function signCancel() {
  if (await sign.cancel()) signFeedback.value = ''
  rawHex.value = ''
  incomingRaw.value = ''
  confirmUnbound.value = false
}

async function signAppend(accountId: string) {
  if (await sign.appendWith(sign.session.value?.reviewToken ?? null, accountId, locale.value)) {
    signFeedback.value = m.value.sign.appendDone
  }
}

async function mergeSecond() {
  signFeedback.value = ''
  confirmUnbound.value = false
  await sign.inspectIncoming(locale.value)
}

async function mergeRaw() {
  const normalized = normalizeTxHex(incomingRaw.value)
  incomingError.value = normalized === null
  if (!normalized) return
  signFeedback.value = ''
  confirmUnbound.value = false
  if (await sign.inspectIncoming(locale.value, normalized)) incomingRaw.value = ''
}

async function confirmMerge() {
  if (await sign.mergeIncoming(confirmUnbound.value)) signFeedback.value = m.value.sign.mergeDone
  confirmUnbound.value = false
}

async function exportSignedResult() {
  signFeedback.value = ''
  if (await sign.exportResult()) signFeedback.value = m.value.sign.exportDone
}

async function copySignedHex() {
  signFeedback.value = ''
  if (await sign.copyHex()) signFeedback.value = sign.copied.value ? m.value.sign.copyDone : m.value.sign.copyManual
}

async function createManual() {
  signFeedback.value = ''
  if (await sign.create({ ...manual.value, sender: manual.value.sender.trim(), recipient: manual.value.recipient.trim(), feePayer: manual.value.feePayer.trim() || undefined })) {
    manualCreate.value = false
    manual.value = { sender: '', recipient: '', feePayer: '', amountHac: '', feeHac: '' }
  }
}

watch(addresses, list => {
  if (!list.some(account => account.id === chosen.value)) chosen.value = list[0]?.id ?? ''
  exported.value = exported.value.filter(id => list.some(account => account.id === id))
})
watch(isUnlocked, (unlocked, previous) => {
  if (!unlocked) clearAccountAction()
  signFeedback.value = ''
  if (previous && !unlocked) {
    sign.session.value = null
    sign.incoming.value = null
    sign.clearOutput()
  }
})
watch(locale, language => {
  if (walletNative) void offlineApi.setLocale(language).catch(() => { error.value = 'native_unavailable' })
}, { immediate: true })

function selectTab(next: typeof tab.value) {
  if (pending.value || preview.value || sign.pending.value) return
  tab.value = next
  done.value = null
  error.value = ''
  clearAccountAction()
  if (next !== 'sign') void signCancel()
}

function clearAccountAction() {
  action.value = null
  label.value = ''
  address.value = ''
  editing.value = false
  removing.value = false
}

function selectAction(next: typeof action.value) {
  clearAccountAction()
  error.value = ''
  action.value = next
}

function selectAccount(id: string) {
  chosen.value = id
  selectAction(null)
}

async function submitAccountAction() {
  if (!isUnlocked.value) return
  switch (action.value) {
    case 'create':
      await openPreview(() => offlineApi.generate(label.value.trim()))
      break
    case 'import':
      await openPreview(() => offlineApi.import(label.value.trim()))
      break
    case 'watch': {
      const publicAddress = address.value.trim()
      if (await update(() => offlineApi.addWatch(publicAddress, label.value.trim()))) {
        chosen.value = addresses.value.find(account => account.address === publicAddress)?.id ?? chosen.value
        clearAccountAction()
      }
    }
  }
}

async function savePreview() {
  const accounts = preview.value?.accounts
  if (await confirmPreview()) {
    if (accounts?.length === 1) chosen.value = addresses.value.find(account => account.address === accounts[0].address)?.id ?? chosen.value
    clearAccountAction()
  }
}

function startRename() {
  clearAccountAction()
  label.value = selected.value?.label ?? ''
  editing.value = true
}

async function saveLabel() {
  const id = selected.value?.id
  if (id && await update(() => offlineApi.rename(id, label.value.trim()))) clearAccountAction()
}

async function removeWatch() {
  const id = selected.value?.id
  if (id && await update(() => offlineApi.removeWatch(id))) clearAccountAction()
}

const backupCheck=ref<Awaited<ReturnType<typeof offlineApi.verifyBackup>>|null>(null)
watch([isUnlocked,()=>snapshot.value?.revision],()=>{backupCheck.value=null})
async function verifyBackup(){
 backupCheck.value=null
 done.value=null
 await run(async()=>{const result=await offlineApi.verifyBackup();if(isUnlocked.value)backupCheck.value=result})
}
async function exportBackup() {
  done.value = null
  if (await run(async () => { await offlineApi.exportBackup() })) {
    done.value = 'backupSaved'
    await refresh()
  }
}

async function exportAddresses() {
  done.value = null
  if (await run(async () => { await offlineApi.exportPublic(exported.value) })) done.value = 'exported'
}

function toggleExport(id: string, event: Event) {
  const checked = (event.target as HTMLInputElement).checked
  if (checked && !exported.value.includes(id)) exported.value = [...exported.value, id]
  if (!checked) exported.value = exported.value.filter(selectedId => selectedId !== id)
}
</script>

<template>
  <div class="app-shell offline-shell">
    <aside class="sidebar">
      <Brand />
      <div class="side-group">
        <span class="side-label">{{ m.shared.offlineWorkspace }}</span>
        <span class="nav-item active" aria-current="page"><WalletCards :size="18" />{{ m.wallet.offlineWallet }}</span>
      </div>
      <div class="side-footer"><ShieldCheck :size="17" /><span>{{ m.wallet.localWorkspace }}</span></div>
    </aside>
    <div class="main-area">
      <header class="topbar">
        <span class="breadcrumb">{{ m.shared.workspace }} <span>/</span> <strong>{{ m.wallet.offlineWallet }}</strong></span>
        <div class="topbar-actions"><span class="chip ready"><WifiOff :size="15" />{{ m.wallet.offlineMode }}</span><LanguageSwitch /></div>
      </header>
      <main class="workspace offline-workspace" id="main-content">
        <div class="page-heading">
          <h1>{{ m.wallet.offlineWallet }}</h1>
          <p>{{ m.wallet.offlineDescription }}</p>
        </div>
        <p class="notice wallet-offline-notice"><ShieldCheck :size="17" /><span>{{ m.wallet.offlineIsolation }}</span></p>
        <nav class="tab-strip wallet-tabs" :aria-label="m.wallet.offlineTools">
          <button v-for="item in tabs.filter(tab => signingEnabled || tab.id !== 'sign')" :key="item.id" type="button" :aria-pressed="item.id === tab" :class="{ selected: item.id === tab }" @click="selectTab(item.id)">
            <component :is="item.icon" :size="16" />{{ m.wallet[item.id] }}
          </button>
        </nav>
        <p v-if="error" class="notice error wallet-offline-notice" role="alert">{{ errorText }}</p>
        <p v-if="pending" class="wallet-muted wallet-offline-notice" role="status">{{ m.wallet.walletBusy }}</p>
        <p v-if="done" class="form-feedback wallet-offline-notice" role="status">{{ m.wallet[done] }}</p>
        <div v-if="needsBackup" class="notice wallet-offline-notice wallet-backup-status" role="status">
          <Archive :size="17" /><span>{{ m.wallet.backupNeeded }}</span>
          <button v-if="tab !== 'backup'" type="button" class="text-button" :disabled="pending || !!preview" @click="selectTab('backup')">{{ m.wallet.backup }}</button>
        </div>

        <p v-if="walletNative && tab === 'accounts' && !preview && !action && !addresses.length" class="notice wallet-offline-notice">
          <template v-if="snapshot?.status === 'missing'">{{ locale === 'zh-CN' ? '先创建加密钱包，再随机创建或导入账户。解锁密码用于打开钱包，请单独妥善保管。' : 'Create an encrypted wallet first, then generate or import an account. Keep the unlock password separately.' }}</template>
          <template v-else-if="isUnlocked">{{ locale === 'zh-CN' ? '下一步，选择「随机创建账户」生成新地址，或导入已有账户。' : 'Choose Create random account for a new address, or import an existing account.' }}</template>
          <template v-else>{{ m.wallet.unlockToView }}</template>
        </p>
        <p v-if="done === 'exported'" class="notice wallet-offline-notice">{{ locale === 'zh-CN' ? '回到联网钱包，选择「导入公开地址」并打开刚才的 .hacwatch 文件。请将加密备份留在安全位置。' : 'In the online wallet, choose Import public addresses and open the .hacwatch file. Keep the encrypted backup separate.' }}</p>
        <section v-if="preview" class="panel workspace-panel wallet-panel" aria-labelledby="offline-preview-title">
          <div class="panel-heading"><span class="module-icon violet"><ShieldCheck :size="21" /></span><div>
            <h2 id="offline-preview-title">{{ m.wallet.previewTitles[preview.kind] }}</h2>
            <p>{{ m.wallet.confirmPublicDetails }}</p>
          </div></div>
          <p v-if="preview.source" class="wallet-muted" data-wallet-source>{{ m.wallet.importSource[preview.source] }}</p>
          <p v-if="preview.passwordLooksLikeMnemonic" class="notice error" role="alert">{{ m.wallet.passwordLooksLikeMnemonic }}</p>
          <dl class="wallet-details">
            <div v-for="account in preview.accounts" :key="account.address">
              <dt>{{ account.label || m.wallet.publicAddress }}</dt><dd><code>{{ account.address }}</code></dd>
            </div>
          </dl>
          <div class="action-row">
            <button type="button" class="button primary" :disabled="pending" @click="savePreview">{{ m.wallet.confirmWallet }}</button>
            <button type="button" class="button secondary" :disabled="pending" @click="discardPreview">{{ m.wallet.cancel }}</button>
          </div>
        </section>

        <div v-else-if="tab === 'accounts'" class="wallet-grid offline-wallet-grid">
          <section class="panel workspace-panel wallet-panel" aria-labelledby="offline-accounts-title">
            <div class="panel-heading"><span class="module-icon gold"><WalletCards :size="22" /></span>
              <div><h2 id="offline-accounts-title">{{ m.wallet.accounts }}</h2><p>{{ m.wallet.offlineAccounts }}</p></div>
            </div>
            <ul v-if="addresses.length" class="wallet-account-list">
              <li v-for="account in addresses" :key="account.id">
                <button type="button" :aria-pressed="account.id === chosen" @click="selectAccount(account.id)">
                  <Eye v-if="account.kind === 'watch'" :size="18" />
                  <WalletCards v-else :size="18" />
                  <span><strong>{{ account.label || m.wallet[account.kind === 'watch' ? 'watchAddress' : 'signingAccount'] }}</strong><code>{{ account.address }}</code></span>
                </button>
              </li>
            </ul>
            <p v-else class="wallet-empty">{{ !walletNative ? m.wallet.offlineEmpty : isUnlocked ? m.wallet.emptyVault : m.wallet.unlockToView }}</p>
            <div class="action-row" :aria-label="m.wallet.accountActions">
              <button v-for="item in accountActions" :key="item.id" type="button"
                      :class="['button', isUnlocked && !addresses.length && item.id === 'create' ? 'primary' : 'secondary']" :aria-pressed="action === item.id" :disabled="pending || (walletNative && !isUnlocked)" @click="selectAction(item.id)">
                <component :is="item.icon" :size="16" />{{ m.wallet.flows[item.id].title }}
              </button>
            </div>
          </section>
          <section v-if="action" class="panel workspace-panel wallet-panel" aria-labelledby="offline-action-title">
            <div class="panel-heading"><div><h2 id="offline-action-title">{{ m.wallet.flows[action].title }}</h2><p>{{ m.wallet.flows[action].detail }}</p></div></div>
            <dl v-if="action === 'import'" class="wallet-details">
              <div><dt>{{ m.wallet.recoverySecret }}</dt><dd>{{ m.wallet.recoveryHelp }}</dd></div>
              <div><dt>{{ m.wallet.unlockPassword }}</dt><dd>{{ m.wallet.unlockHelp }}</dd></div>
            </dl>
            <form v-if="walletNative" class="wallet-form" @submit.prevent="submitAccountAction">
              <label v-if="action === 'watch'" class="field"><span>{{ m.wallet.publicAddress }}</span><input v-model="address" autocomplete="off" spellcheck="false" required /></label>
              <label class="field"><span>{{ m.wallet.accountLabel }}</span><input v-model="label" maxlength="48" autocomplete="off" /></label>
              <div class="action-row">
                <button type="submit" class="button primary" :disabled="pending">{{ action === 'watch' ? m.wallet.saveAddress : m.wallet.continueLocal }}</button>
                <button type="button" class="button secondary" :disabled="pending" @click="selectAction(null)">{{ m.wallet.cancel }}</button>
              </div>
            </form>
            <template v-else>
              <p class="notice">{{ m.wallet.previewNotice }}</p>
              <button type="button" class="button secondary" @click="selectAction(null)"><ArrowLeft :size="16" />{{ m.wallet.back }}</button>
            </template>
          </section>
          <section v-else class="panel workspace-panel wallet-panel" aria-labelledby="offline-lock-title">
            <div class="panel-heading"><span class="module-icon violet"><LockKeyhole :size="22" /></span>
              <div><h2 id="offline-lock-title">{{ m.wallet.vault }}</h2><p>{{ m.wallet.vaultDescription }}</p></div>
            </div>
            <strong class="chip" :class="isUnlocked ? 'ready' : 'neutral'" data-vault-status>{{ !walletNative ? m.wallet.notAvailable : snapshot ? m.wallet.vaultStatus[snapshot.status] : pending ? m.shared.loading : m.walletErrors.unavailable }}</strong>
            <div class="action-row">
              <button v-if="walletNative && snapshot?.status === 'missing'" type="button" class="button primary" :disabled="pending" @click="update(offlineApi.create)">{{ m.wallet.createVault }}</button>
              <button v-if="!walletNative || snapshot?.status === 'unlocked'" type="button" class="button secondary" :disabled="!walletNative || pending" @click="update(offlineApi.lock)">{{ m.wallet.lock }}</button>
              <button v-if="!walletNative || snapshot?.status === 'locked'" type="button" class="button primary" :disabled="!walletNative || pending" @click="update(offlineApi.unlock)">{{ m.wallet.unlock }}</button>
              <button v-if="walletNative && !snapshot && !pending" type="button" class="button secondary" @click="refresh">{{ m.shared.retry }}</button>
            </div>
            <template v-if="selected">
              <dl class="wallet-details"><div><dt>{{ selected.label || m.wallet.publicAddress }}</dt><dd><code>{{ selected.address }}</code></dd></div></dl>
              <div v-if="!editing && !removing" class="action-row">
                <button type="button" class="button secondary" :disabled="pending" @click="startRename">{{ m.wallet.rename }}</button>
                <button v-if="selected.kind === 'watch'" type="button" class="button secondary wallet-remove" :disabled="pending" @click="removing = true">{{ m.wallet.removeAddress }}</button>
              </div>
              <form v-if="editing" class="wallet-form" @submit.prevent="saveLabel">
                <label class="field"><span>{{ m.wallet.accountLabel }}</span><input v-model="label" maxlength="48" autocomplete="off" /></label>
                <div class="action-row">
                  <button type="button" class="button secondary" :disabled="pending" @click="clearAccountAction">{{ m.wallet.cancel }}</button>
                  <button type="submit" class="button primary" :disabled="pending">{{ m.wallet.saveLabel }}</button>
                </div>
              </form>
              <div v-if="removing" class="wallet-confirm" role="group" :aria-label="m.wallet.removeAddress">
                <p>{{ m.wallet.confirmRemove }}</p>
                <div class="action-row">
                  <button type="button" class="button secondary" :disabled="pending" @click="clearAccountAction">{{ m.wallet.cancel }}</button>
                  <button type="button" class="button secondary wallet-remove" :disabled="pending" @click="removeWatch">{{ m.wallet.confirmAction }}</button>
                </div>
              </div>
            </template>
          </section>
        </div>

        <section v-else-if="tab === 'backup'" class="panel workspace-panel wallet-panel" aria-labelledby="offline-backup-title">
          <div class="panel-heading"><span class="module-icon violet"><Archive :size="22" /></span>
            <div><h2 id="offline-backup-title">{{ m.wallet.backup }}</h2><p>{{ m.wallet.backupDescription }}</p></div>
          </div>
          <p v-if="walletNative" class="notice">{{ m.wallet.backupNeedsPassword }} {{ m.wallet.restoreEmptyOnly }}</p>
          <p v-else class="notice">{{ m.wallet.previewNotice }}</p>
          <button v-if="walletNative" type="button" class="button secondary" :disabled="!isUnlocked||pending" @click="verifyBackup">{{locale==='zh-CN'?'检查备份，不恢复':'Verify without restoring'}}</button>
          <div role="status" v-if="backupCheck && isUnlocked" class="notice">
           <p>{{locale==='zh-CN'?'解密成功，备份中包含':'Decrypted backup contains'}} {{backupCheck.accounts.length}}</p>
           <p v-for="a in backupCheck.accounts" :key="a"><code>{{a}}</code></p>
           <p v-if="backupCheck.missing.length" class="notice error">{{locale==='zh-CN'?'遗漏账户':'Missing accounts'}} {{backupCheck.missing.join(', ')}}</p>
           <p v-if="backupCheck.changed.length" class="notice error">{{locale==='zh-CN'?'签名权限或标签不同':'Signing access or label differs'}} {{backupCheck.changed.join(', ')}}</p>
          </div>
          <p v-if="isUnlocked && !needsBackup && addresses.length" class="form-feedback" role="status">{{ m.wallet.backupCurrent }}
            <button type="button" class="text-button" :disabled="pending" @click="selectTab('handoff')">{{ m.wallet.handoff }} →</button>
          </p>
          <div class="action-row">
            <button type="button" class="button secondary" :disabled="!isUnlocked || pending" @click="exportBackup">{{ m.wallet.createBackup }}</button>
            <button type="button" class="button secondary" :disabled="snapshot?.status !== 'missing' || pending" @click="openPreview(offlineApi.restore)">{{ m.wallet.restoreBackup }}</button>
          </div>
        </section>

        <section v-else-if="tab === 'sign'" class="panel workspace-panel wallet-panel" aria-labelledby="offline-sign-title">
          <div class="panel-heading"><span class="module-icon violet"><FileSignature :size="22" /></span>
            <div><h2 id="offline-sign-title">{{ m.wallet.sign }}</h2><p>{{ m.sign.description }}</p></div>
          </div>
          <p v-if="!walletNative" class="notice" role="status">{{ m.sign.previewNote }}</p>
          <p v-if="sign.error.value" class="notice error" role="alert">{{ signErrorText }}</p>
          <p v-if="signFeedback" class="form-feedback" role="status">{{ signFeedback }}</p>
          <div v-if="walletNative" class="action-row" data-sign-vault>
            <strong class="chip" :class="isUnlocked ? 'ready' : 'neutral'">{{ snapshot ? m.wallet.vaultStatus[snapshot.status] : m.shared.loading }}</strong>
            <button v-if="snapshot?.status === 'locked'" type="button" class="button primary" :disabled="pending || sign.pending.value" @click="update(offlineApi.unlock)">{{ m.sign.unlockAndReview }}</button>
            <button v-if="isUnlocked" type="button" class="button secondary" :disabled="pending || sign.pending.value" @click="update(offlineApi.lock)">{{ m.sign.lockSession }}</button>
          </div>

          <template v-if="!sign.session.value">
            <div class="action-row tx-sign-entries">
              <button v-for="key in signModes" :key="key" type="button" class="button secondary"
                      :aria-pressed="signMode === key" :disabled="sign.pending.value" @click="openSign(key)">
                <FileSignature :size="16" />{{ m.sign.entries[key] }}
              </button>
              <button v-if="walletNative" type="button" class="button secondary" :disabled="sign.pending.value" :aria-expanded="manualCreate" @click="manualCreate = !manualCreate">{{ m.sign.manualCreate }}</button>
            </div>
            <form v-if="manualCreate" class="wallet-form" @submit.prevent="createManual">
              <p class="notice"><strong>{{ mainnetPayments ? (locale === 'zh-CN' ? '主网 · 真实付款 · 仅单签' : 'MAINNET · Live payment · Single signer') : 'DevKit' }}</strong> · {{ m.sign.manualNote }}</p>
              <label class="field"><span>{{ m.sign.fields.payer }}</span><input v-model="manual.sender" autocomplete="off" spellcheck="false" required /></label>
              <label class="field"><span>{{ m.sign.fields.recipient }}</span><input v-model="manual.recipient" autocomplete="off" spellcheck="false" required /></label>
              <label v-if="!mainnetPayments" class="field"><span>{{ m.sign.manualFeePayer }}</span><input v-model="manual.feePayer" autocomplete="off" spellcheck="false" /></label>
              <label class="field"><span>{{ m.transfer.amount }}</span><input v-model="manual.amountHac" inputmode="decimal" required /></label>
              <label class="field"><span>{{ m.transfer.fee }}</span><input v-model="manual.feeHac" inputmode="decimal" required /></label>
              <button type="submit" class="button primary" :disabled="sign.pending.value">{{ m.sign.manualBuild }}</button>
            </form>
            <dl class="wallet-details">
              <div v-for="key in signModes" :key="key"><dt>{{ m.sign.entries[key] }}</dt><dd>{{ m.sign.entriesDetail[key] }}</dd></div>
            </dl>
            <details class="advanced-options">
              <summary>{{ m.sign.advanced }}</summary>
              <p class="notice error" role="alert">{{ m.sign.rawHexBanner }}</p>
              <form class="wallet-form" novalidate @submit.prevent="checkRawHex">
                <label class="field">
                  <span>{{ m.sign.rawHexLabel }}</span>
                  <textarea v-model="rawHex" rows="4" spellcheck="false" autocomplete="off" wrap="soft"
                            :placeholder="m.sign.rawHexPlaceholder" :aria-invalid="rawHexError"
                            :aria-describedby="rawHexError ? 'raw-hex-error' : undefined"></textarea>
                </label>
                <p v-if="rawHexError" id="raw-hex-error" class="notice error" role="alert">{{ m.sign.rawHexInvalid }}</p>
                <p class="wallet-muted">{{ m.sign.rawHexNote }}</p>
                <div class="action-row">
                  <button type="submit" class="button primary" :disabled="sign.pending.value">{{ m.sign.rawHexCheck }}</button>
                </div>
              </form>
            </details>
            <p v-if="sign.pending.value" class="wallet-muted" role="status">{{ m.shared.loading }}</p>
            <p v-else class="wallet-empty">{{ m.sign.inspectPending }}</p>
          </template>

          <template v-else-if="sign.session.value">
            <TxInspectPanel :report="sign.session.value.report" :source-kind="sign.session.value.report.createdLocally ? 'local' : sign.rawSource.value ? 'raw' : 'file'"
                            :unsigned-hex="sign.session.value.unsignedHex" :review-id="sign.session.value.reviewId"
                            :accounts="signers" :pending="sign.pending.value || !!sign.incoming.value"
                            @cancel="signCancel" @append="signAppend" />
            <details v-if="walletNative && !mainnetPayments" class="advanced-options">
              <summary>{{ m.sign.entries.merge }}</summary>
              <button type="button" class="button secondary" :disabled="sign.pending.value" @click="mergeSecond">{{ m.sign.mergeInspect }}</button>
              <form class="wallet-form" @submit.prevent="mergeRaw">
                <label class="field"><span>{{ m.sign.incomingRaw }}</span><textarea v-model="incomingRaw" rows="3" spellcheck="false" autocomplete="off" /></label>
                <p v-if="incomingError" class="notice error">{{ m.sign.rawHexInvalid }}</p>
                <button type="submit" class="button secondary" :disabled="sign.pending.value">{{ m.sign.rawHexCheck }}</button>
              </form>
              <template v-if="sign.incoming.value">
                <dl class="wallet-details">
                  <div><dt>{{ m.sign.fields.review }}</dt><dd><code>{{ sign.incoming.value.reviewId }}</code></dd></div>
                  <div><dt>{{ m.sign.fields.signatures }}</dt><dd><code v-for="address in sign.incoming.value.report.signaturesDone" :key="address">{{ address }}<br /></code></dd></div>
                </dl>
                <p v-if="!sign.matchingIncoming.value" class="notice error">{{ m.sign.mergeMismatch }}</p>
                <label v-if="sign.mergeUnbound.value" class="tx-inline-choice"><input v-model="confirmUnbound" type="checkbox" />{{ m.sign.unboundMerge }}</label>
                <div class="action-row">
                  <button type="button" class="button primary" :disabled="sign.pending.value || !sign.matchingIncoming.value || (sign.mergeUnbound.value && !confirmUnbound)" @click="confirmMerge">{{ m.sign.mergeConfirm }}</button>
                  <button type="button" class="button secondary" :disabled="sign.pending.value" @click="sign.discardIncoming()">{{ m.wallet.cancel }}</button>
                </div>
              </template>
            </details>
            <div class="action-row">
              <button v-if="sign.session.value.report.stage !== 'signed'" type="button" class="button secondary" :disabled="!walletNative || sign.pending.value || !!sign.incoming.value" @click="exportSignedResult">
                {{ sign.session.value.report.stage === 'unsigned' ? m.sign.exportUnsigned : m.sign.exportPartial }}
              </button>
              <button v-else type="button" class="button secondary" :disabled="!walletNative || sign.pending.value || !!sign.incoming.value" @click="exportSignedResult">
                {{ m.sign.exportSigned }}
              </button>
              <button type="button" class="button secondary" :disabled="!walletNative || sign.pending.value || !!sign.incoming.value" @click="copySignedHex" :title="m.sign.copyWarning">
                {{ m.sign.copyHex }}
              </button>
            </div>
            <p v-if="sign.session.value.report.stage !== 'unsigned'" class="notice error">{{ m.sign.copyWarning }}</p>
            <label v-if="sign.exportedHex.value" class="field"><span>{{ m.sign.rawHexLabel }}</span><textarea :value="sign.exportedHex.value" readonly rows="4" spellcheck="false" @focus="($event.target as HTMLTextAreaElement).select()" /></label>
            <p v-if="!signers.length" class="wallet-muted"><LockKeyhole :size="15" /> {{ m.sign.lockedNote }}</p>
          </template>
        </section>

        <section v-else class="panel workspace-panel wallet-panel" aria-labelledby="offline-handoff-title">
          <div class="panel-heading"><span class="module-icon cyan"><Share2 :size="22" /></span>
            <div><h2 id="offline-handoff-title">{{ m.wallet.handoff }}</h2><p>{{ m.wallet.handoffDescription }}</p></div>
          </div>
          <ul v-if="isUnlocked && addresses.length" class="wallet-account-list wallet-export-list">
            <li v-for="account in addresses" :key="account.id">
              <label>
                <input type="checkbox" :checked="exported.includes(account.id)" :disabled="pending" @change="toggleExport(account.id, $event)" />
                <span><strong>{{ account.label || m.wallet.publicAddress }}</strong><code>{{ account.address }}</code></span>
              </label>
            </li>
          </ul>
          <p v-else class="wallet-empty">{{ !walletNative ? m.wallet.handoffEmpty : isUnlocked ? m.wallet.emptyVault : m.wallet.unlockToView }}</p>
          <button type="button" class="button secondary" :disabled="!isUnlocked || !exported.length || pending" @click="exportAddresses">{{ m.wallet.exportAddresses }}</button>
        </section>
        <p class="offline-language-note"><template v-if="!signingEnabled">{{ m.wallet.transactionsPending }}</template> {{ m.wallet.offlineLanguageHelp }}</p>
      </main>
    </div>
  </div>
</template>
