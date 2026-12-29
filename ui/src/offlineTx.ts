import { computed, ref } from 'vue'
import type { Locale } from './messages'
import { copyWalletText, offlineTxApi, walletErrorCode, walletNative, type InspectOutcome, type InspectReport } from './wallet'

// Offline transaction-signing state (plan §6.1/§6.2, task T06). Native mode
// talks to the Rust signing sessions: the `reviewToken` field of an
// InspectOutcome carries the opaque session id, inspecting public content
// works while the vault is locked, and wallet_tx_append runs the whole
// authorize → native full-semantics confirm → append sequence inside Rust.
// Browser mocks follow the same pattern as watchWallet.ts and never produce
// real signatures or network traffic.

const MOCK_CHAIN_ID = '56832'
const MOCK_GENESIS = '9f2d4e6b8a0c1e3f5a7b9d1f3e5c7a9b1d3f5e7c9a1b3d5f7e9c1a3b5d7f9e1c'
const MOCK_PAYER = '1HacDemoSignerSAddrQrsTuvWxYzAbCdEfGh'
const MOCK_FEE_PAYER = '1HacDemoSponsoredFAddrHjKlMnPqRsTuVw'
const MOCK_RECIPIENT = '1HacDemoRecipientRAddrXyZaBcDeFgHiJk'
const MOCK_UNSIGNED_HEX = '0202e0dd0102010116f00102e0dd0101013b9aca0016f0010213aa3b9aca001b22997a4b9d2431f707ad9acb8a25127e5e737eea6f1c25b0bbcdcb1cf31b8b1ea5df5c1e9d2c3b4a5968778695a4b3c2d1e0f'

function nowSec() {
  return Math.floor(Date.now() / 1000)
}

// §3.1.5: the offline machine renders UTC and local transaction times
// without its own timezone database — the webview supplies the offset.
function utcOffsetSeconds() {
  return -new Date().getTimezoneOffset() * 60
}

// §6.1 worked example: S transfers, F pays the fee, R receives. The sample
// below is mid-flow (F signed, S pending) so every §6.1 line is exercised.
function mockReport(raw: boolean): InspectReport {
  return {
    reviewShortCode: '5f3a9c1d2e47',
    chainId: MOCK_CHAIN_ID,
    genesisHash: MOCK_GENESIS,
    payer: MOCK_PAYER,
    feePayer: MOCK_FEE_PAYER,
    recipient: MOCK_RECIPIENT,
    amountZhu: '125000000', // 1.25 HAC
    feeZhu: '100000', // 0.001 HAC
    timestampSec: nowSec() - 600,
    signaturesDone: [MOCK_FEE_PAYER],
    signaturesMissing: [MOCK_PAYER],
    stage: 'partial',
    coversFee: false, // hac-sponsored-v1: the payer signature does not bind the fee
    warnings: raw ? ['raw-hex: unbound draft'] : [],
    txHex: MOCK_UNSIGNED_HEX,
  }
}

function mockOutcome(raw: boolean): InspectOutcome {
  return {
    report: mockReport(raw),
    reviewToken: null,
    unsignedHex: MOCK_UNSIGNED_HEX,
    reviewId: '5f3a9c1d2e47a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e',
  }
}

export type SignMode = 'inspect' | 'append' | 'merge'

export function useOfflineSign() {
  const session = ref<InspectOutcome | null>(null)
  const pending = ref(false)
  const error = ref('')
  const rawSource = ref(false)
  const incoming = ref<InspectOutcome | null>(null)
  const exportedHex = ref('')
  const copied = ref(false)
  const matchingIncoming = computed(() => {
    if (!session.value || !incoming.value) return false
    const base = session.value
    const other = incoming.value
    const left = base.report
    const right = other.report
    return !!base.unsignedHex && base.unsignedHex === other.unsignedHex && !!base.reviewId && base.reviewId === other.reviewId &&
      left.chainId === right.chainId && left.genesisHash === right.genesisHash && left.profile === right.profile &&
      (!left.draftId || !right.draftId || left.draftId === right.draftId)
  })
  const mergeUnbound = computed(() => !session.value?.report.draftId || !incoming.value?.report.draftId)

  function clearOutput() {
    exportedHex.value = ''
    copied.value = false
  }

  async function run(action: () => Promise<void>) {
    if (pending.value) return false
    pending.value = true
    error.value = ''
    try {
      await action()
      return true
    } catch (cause) {
      const code = walletErrorCode(cause)
      if (code !== 'cancelled') error.value = code
      return false
    } finally {
      pending.value = false
    }
  }

  // §5.3 pipeline: file or manual input → original bytes → decode. Loading a
  // session always replaces the previous one (Rust revokes the old sessions);
  // every entry re-inspects.
  function inspectFile(locale: Locale) {
    return run(async () => {
      const outcome = walletNative
        ? await offlineTxApi.inspectFile(locale, utcOffsetSeconds())
        : mockOutcome(false)
      session.value = outcome
      rawSource.value = outcome.report.sourceIsFile === false
      incoming.value = null
      clearOutput()
    })
  }

  function inspectRaw(rawHex: string) {
    return run(async () => {
      session.value = walletNative
        ? await offlineTxApi.inspectHex(rawHex, utcOffsetSeconds())
        : mockOutcome(true)
      rawSource.value = true
      incoming.value = null
      clearOutput()
    })
  }

  function create(params: Parameters<typeof offlineTxApi.create>[0]) {
    return run(async () => {
      if (!walletNative) throw 'unavailable'
      session.value = await offlineTxApi.create(params, utcOffsetSeconds())
      rawSource.value = true
      incoming.value = null
      clearOutput()
    })
  }

  function cancel() {
    if (pending.value) return Promise.resolve(false)
    const token = session.value?.reviewToken ?? null
    const other = incoming.value?.reviewToken ?? null
    session.value = null
    incoming.value = null
    rawSource.value = false
    clearOutput()
    return run(async () => {
      if (walletNative && token) await offlineTxApi.cancel(token)
      if (walletNative && other) await offlineTxApi.cancel(other)
    })
  }

  // §6.2: Rust authorizes the one-time token, shows the native full-payment
  // window, then appends exactly one verified signature — all inside
  // wallet_tx_append, which returns the updated public snapshot. The
  // browser preview has no token (null) and only mutates the mock snapshot.
  function appendWith(reviewToken: string | null, accountId: string, _locale: Locale) {
    return run(async () => {
      if (walletNative) {
        if (!reviewToken) throw 'expired_preview'
        // p2/d2-e2e fix: the command answers the full InspectOutcome; only
        // its report replaces the shown snapshot (the wrapper object used to
        // land as `session.report` and crashed the review panel).
        const outcome = await offlineTxApi.append(reviewToken, accountId)
        session.value = outcome
        clearOutput()
      } else {
        throw 'unavailable'
      }
    })
  }

  // §6.3 merge on B: no private key involved, base order kept. The incoming
  // file is inspected WITHOUT revoking the base session (keepExisting), then
  // Rust merges into the base and consumes the incoming session — also on
  // failure, so no orphan session can sign.
  function inspectIncoming(locale: Locale, rawHex?: string) {
    return run(async () => {
      if (walletNative) {
        const baseToken = session.value?.reviewToken ?? null
        if (!baseToken) throw 'expired_preview'
        const previous = incoming.value?.reviewToken
        if (previous) await offlineTxApi.cancel(previous)
        incoming.value = null
        incoming.value = rawHex
          ? await offlineTxApi.inspectHex(rawHex, utcOffsetSeconds(), true)
          : await offlineTxApi.inspectFile(locale, utcOffsetSeconds(), true)
      } else incoming.value = mockOutcome(!!rawHex)
    })
  }

  function discardIncoming() {
    const token = incoming.value?.reviewToken
    incoming.value = null
    return run(async () => { if (walletNative && token) await offlineTxApi.cancel(token) })
  }

  function mergeIncoming(confirmUnbound: boolean) {
    if (!matchingIncoming.value || (mergeUnbound.value && !confirmUnbound)) return Promise.resolve(false)
    return run(async () => {
      const baseToken = session.value?.reviewToken
      const otherToken = incoming.value?.reviewToken
      if (!walletNative || !baseToken || !otherToken) throw 'expired_preview'
      try {
        session.value = await offlineTxApi.merge(baseToken, otherToken, confirmUnbound)
        clearOutput()
      } finally {
        incoming.value = null
        await offlineTxApi.cancel(otherToken).catch(() => {})
      }
    })
  }

  // §6.2 output page: export the current-stage file through the native save
  // picker (Rust recomputes the stage and picks the §5.1 suffix); the
  // browser preview only reaches the flow states without writing files.
  function exportResult() {
    const token = session.value?.reviewToken ?? null
    return run(async () => {
      if (!walletNative || !token) throw 'unavailable'
      await offlineTxApi.exportResult(token)
    })
  }

  function copyHex() {
    return run(async () => {
      const token = session.value?.reviewToken
      if (!walletNative || !token) throw 'unavailable'
      exportedHex.value = await offlineTxApi.exportResult(token, 'hex')
      copied.value = await copyWalletText(exportedHex.value)
    })
  }

  // Merge picks up a second file only after a base session is loaded.
  const needsBaseSession = computed(() => !session.value)

  return {
    session, pending, error, rawSource, needsBaseSession, incoming, matchingIncoming, mergeUnbound, exportedHex, copied, clearOutput,
    inspectFile, inspectRaw, create, cancel, appendWith, inspectIncoming, discardIncoming, mergeIncoming, exportResult, copyHex,
  }
}

export type OfflineSignState = ReturnType<typeof useOfflineSign>
