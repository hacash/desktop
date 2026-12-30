import { computed, ref } from 'vue'
import type { Locale } from './messages'
import {
  walletErrorCode, walletNative, walletFixture, txApi,
  type BalanceReport, type DraftCreated, type DraftParams, type FeeQuote,
  type ImportResult, type LookupReport, type SourceStatus, type SourceStatusReport,
  type SubmitOutcome, type TxDetail, type TxStatus, type TxStatusEvent,
} from './wallet'

// Browser-preview mocks (same approach as watchWallet.ts / node.ts): the data
// below is a static local sample so the P2 UI is fully browsable without
// Tauri. Mocks never touch a network and never claim a real broadcast; native
// mode calls the real commands from plan §7.2, which land with the Rust tasks.

const MOCK_CHAIN_ID = '56832'
const MOCK_GENESIS = '9f2d4e6b8a0c1e3f5a7b9d1f3e5c7a9b1d3f5e7c9a1b3d5f7e9c1a3b5d7f9e1c'
const MOCK_TIP_HASH = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
const MOCK_PAYER = '1HacWatchDemoPayerAddrQrsTuvWxYzAbCdEf'
const MOCK_RECIPIENT = '1HacWatchDemoRcptrAddrHjKlMnPqRsTuVw'
const MOCK_OTHER = '1HacWatchDemoThirdAddrXyZaBcDeFgHiJk'
const FEE_ZHU = '100000' // 0.001 HAC, the §3.2 worked example

function nowSec() {
  return Math.floor(Date.now() / 1000)
}

function randomHex(chars: number): string {
  const bytes = new Uint8Array(Math.ceil(chars / 2))
  crypto.getRandomValues(bytes)
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('').slice(0, chars)
}

function event(status: TxStatus, at: number, source: string, note: string | null = null): TxStatusEvent {
  return { status, at, source, note }
}

function mockSource(): SourceStatus {
  const t = nowSec()
  return {
    sourceId: 'sample-local',
    generation: 1,
    chainId: MOCK_CHAIN_ID,
    genesisHash: MOCK_GENESIS,
    tipHeight: 4211,
    tipHash: MOCK_TIP_HASH,
    tipTime: t - 12,
    synced: true,
    // No "address_history": the sample source has no index, which keeps the
    // transaction center "no index" empty state reachable in the preview.
    capabilities: ['balance', 'fee_quote', 'submit', 'lookup'],
  }
}

// p2/d1-source: the browser preview mirrors the SourceStatusReport shape so
// the source line renders the same way natively and in the preview.
function mockSourceReport(): SourceStatusReport {
  return {
    sources: [{ id: 'sample-local', kind: 'embedded-devkit', label: 'sample-local', createdAt: nowSec() - 600 }],
    activeId: 'sample-local',
    snapshot: mockSource(),
  }
}

function mockBalance(address: string): BalanceReport {
  const t = nowSec()
  return address === MOCK_PAYER
    ? { address, amountZhu: '1000000000', state: 'value', height: 4211, readAt: t } // 10 HAC
    : { address, amountZhu: '0', state: 'unknown', height: null, readAt: null }
}

function mockFeeQuote(): FeeQuote {
  return {
    floorZhu: '10000', // 0.0001 HAC
    suggestedZhu: FEE_ZHU,
    unit: 'zhu',
    applicableHeight: 4212,
    absoluteMaxZhu: '100000000', // local cap: 1 HAC
  }
}

function mockRecords(): TxDetail[] {
  const t = nowSec()
  const unsignedHex = randomHex(246)
  return [
    {
      draftId: 'a44ee2819d0c4f0e8b1a2c3d4e5f6071', parentDraftId: null,
      account: MOCK_PAYER, recipient: MOCK_RECIPIENT,
      amountZhu: '125000000', feeZhu: FEE_ZHU, status: 'awaitingSignature',
      createdAt: t - 3600, txId: randomHex(64), txHash: randomHex(64), reviewShortCode: '5f3a9c1d2e47',
      confirmations: null, includedHeight: null, lastError: null,
      unsignedHex, reviewId: randomHex(64),
      history: [
        event('draft', t - 3602, 'local', null),
        event('awaitingSignature', t - 3600, 'local', '.hacunsigned'),
      ],
    },
    {
      draftId: 'b55ff3920e1d5019c2b3d4e5f6071826', parentDraftId: null,
      account: MOCK_PAYER, recipient: MOCK_OTHER,
      amountZhu: '50000000', feeZhu: FEE_ZHU, status: 'confirmed',
      createdAt: t - 86400, txId: randomHex(64), txHash: randomHex(64), reviewShortCode: '0a1b2c3d4e5f',
      confirmations: 13, includedHeight: 4198, lastError: null,
      unsignedHex: randomHex(246), reviewId: randomHex(64),
      history: [
        event('draft', t - 87000, 'local', null),
        event('awaitingSignature', t - 86900, 'local', null),
        event('ready', t - 86500, 'local', null),
        event('submitting', t - 86460, 'local', null),
        event('submitted', t - 86458, 'node:sample-local', null),
        event('confirmed', t - 86200, 'node:sample-local', null),
      ],
    },
    {
      draftId: 'c66aa4131f2e6120d3c4e5f607182937', parentDraftId: null,
      account: MOCK_PAYER, recipient: MOCK_OTHER,
      amountZhu: '900000000', feeZhu: FEE_ZHU, status: 'rejected',
      createdAt: t - 172800, txId: randomHex(64), txHash: randomHex(64), reviewShortCode: 'b7c8d9e0f1a2',
      confirmations: null, includedHeight: null, lastError: 'insufficient_balance',
      unsignedHex: randomHex(246), reviewId: randomHex(64),
      history: [
        event('draft', t - 172900, 'local', null),
        event('ready', t - 172850, 'local', null),
        event('submitting', t - 172840, 'local', null),
        event('rejected', t - 172838, 'node:sample-local', 'insufficient_balance'),
      ],
    },
    {
      draftId: 'd77bb5242a3f7231e4d5f607182930418', parentDraftId: null,
      account: MOCK_PAYER, recipient: MOCK_RECIPIENT,
      amountZhu: '7500000', feeZhu: FEE_ZHU, status: 'ready',
      createdAt: t - 600, txId: randomHex(64), txHash: randomHex(64), reviewShortCode: 'c8d9e0f1a2b3',
      confirmations: null, includedHeight: null, lastError: null,
      unsignedHex: randomHex(246), reviewId: randomHex(64),
      history: [
        event('draft', t - 610, 'local', null),
        event('awaitingSignature', t - 605, 'local', '.hacunsigned'),
        event('partial', t - 400, 'local', '.hacpartial'),
        event('ready', t - 390, 'local', '.hacsigned'),
      ],
    },
  ]
}

export function useTxCenter() {
  // p2/d1-source: the full wallet_source_status report (sources, active id,
  // live snapshot); `source` stays the live-snapshot view other components
  // already consume.
  const sourceReport = ref<SourceStatusReport | null>(null)
  const source = computed<SourceStatus | null>(() => sourceReport.value?.snapshot ?? null)
  const feeQuote = ref<FeeQuote | null>(null)
  const balances = ref<Record<string, BalanceReport>>({})
  const records = ref<TxDetail[]>([])
  const contacts = ref<string[]>([])
  const damaged = ref(0)
  const pending = ref(0)
  const loaded = ref(!walletNative)
  const error = ref('')
  const importResult = ref<ImportResult | null>(null)
  const retryable = ref(new Set<string>())
  let sourceRequest = 0
  let selectionEpoch = 0
  let recordsRequest = 0
  let feeRequest = 0
  const balanceRequests = new Map<string, number>()

  function sourceIdentity() {
    const current = source.value
    return current ? `${current.sourceId}:${current.chainId}:${current.genesisHash}` : ''
  }

  function sourceStamp() {
    return `${selectionEpoch}:${sourceIdentity()}`
  }

  function replaceSource(report: SourceStatusReport, selected = false) {
    const previous = sourceIdentity()
    const previousTip = source.value?.tipHash ?? null
    const previousHeight = source.value?.tipHeight ?? null
    sourceReport.value = report
    if (selected || previous !== sourceIdentity()) {
      // Native snapshot generations advance on every read. Only a source
      // selection or a chain identity change invalidates the request scope.
      selectionEpoch++
      balances.value = {}
      feeQuote.value = null
      retryable.value = new Set()
      feeRequest++
    } else if (source.value?.chainIdentityVerified !== false && source.value) {
      const head = source.value.tipHeight
      const replacedTip = previousHeight === head && previousTip !== source.value.tipHash
      balances.value = Object.fromEntries(Object.entries(balances.value).map(([address, balance]) => [address,
        (balance.state === 'value' || balance.state === 'zero') &&
        (!source.value?.synced || replacedTip || (head !== null && balance.height !== null && balance.height !== head))
          ? { ...balance, state: 'stale' as const } : balance,
      ]))
    }
  }

  function recordById(draftId: string) {
    return records.value.find(record => record.draftId === draftId) ?? null
  }

  // Native mode keeps the rows in sync with the journal after a command
  // changed them (create/export). Best-effort: the command already succeeded,
  // so a listing failure must not turn it into a UI error; the next full
  // loadRecords surfaces it.
  async function refreshRecords() {
    if (!walletNative) return
    const request = ++recordsRequest
    try {
      const report = await txApi.txList()
      if (request === recordsRequest) {
        records.value = report.records
        contacts.value = report.contacts
        damaged.value = report.damaged?.length ?? 0
        loaded.value = true
      }
    } catch { /* keep the current rows */ }
  }

  function upsertRecord(record: TxDetail) {
    const index = records.value.findIndex(item => item.draftId === record.draftId)
    if (index >= 0) records.value[index] = record
    else records.value = [record, ...records.value]
  }

  function setStatus(draftId: string, status: TxStatus, sourceLabel: string, note: string | null) {
    const record = recordById(draftId)
    if (!record || record.status === status) return
    record.status = status
    record.history = [...record.history, event(status, nowSec(), sourceLabel, note)]
  }

  // pending is a counter so the initial loads can run concurrently; the UI
  // just treats any non-zero value as busy.
  async function run(action: () => Promise<void>, background = false) {
    pending.value += 1
    if (!background) error.value = ''
    try {
      await action()
      return true
    } catch (cause) {
      const code = walletErrorCode(cause)
      if (code !== 'cancelled') error.value = code
      return false
    } finally {
      pending.value = Math.max(pending.value - 1, 0)
    }
  }

  function loadSource(background = false) {
    const request = ++sourceRequest
    return run(async () => {
      const report = walletNative ? await txApi.sourceStatus() : mockSourceReport()
      if (request === sourceRequest) replaceSource(report)
    }, background)
  }

  // Dedicated debug harness only. A normal wallet never selects a fallback.
  async function enableEmbeddedSource(): Promise<boolean> {
    if (!walletFixture) return false
    const request = ++sourceRequest
    return run(async () => {
      const id = sourceReport.value?.sources.find(entry => entry.kind === 'embedded-devkit')?.id
      const report = await txApi.sourceSave(id ? { id } : { kind: 'embedded-devkit' })
      if (request === sourceRequest) replaceSource(report, true)
    })
  }

  function selectSource(config: Parameters<typeof txApi.sourceSave>[0]) {
    const request = ++sourceRequest
    return run(async () => {
      if (!walletNative) throw 'unavailable'
      const report = await txApi.sourceSave(config)
      if (request === sourceRequest) replaceSource(report, true)
    })
  }

  function loadFeeQuote(profile = 'hac-v1') {
    const request = ++feeRequest
    const stamp = sourceStamp()
    feeQuote.value = null
    return run(async () => {
      const quote = walletNative ? await txApi.feeQuote(profile) : mockFeeQuote()
      if (request === feeRequest && stamp === sourceStamp()) feeQuote.value = quote
    })
  }

  function refreshBalance(address: string, explicit = false) {
    const stamp = sourceStamp()
    const requestedTip = source.value?.tipHash ?? null
    const requestedHeight = source.value?.tipHeight ?? null
    const request = (balanceRequests.get(address) ?? 0) + 1
    balanceRequests.set(address, request)
    return run(async () => {
      try {
        const report = walletNative ? await txApi.balance(address, explicit) : mockBalance(address)
        if (stamp === sourceStamp() && request === balanceRequests.get(address) && report.address === address) {
          const current = source.value
          const known = report.state === 'value' || report.state === 'zero'
          const stale = known && current?.chainIdentityVerified !== false && !!current &&
            (!current.synced || (current.tipHeight !== null && report.height !== current.tipHeight) ||
             (current.tipHeight === requestedHeight && current.tipHash !== requestedTip))
          balances.value = { ...balances.value, [address]: stale ? { ...report, state: 'stale' } : report }
        }
      } catch (cause) {
        const old = balances.value[address]
        if (old && stamp === sourceStamp() && request === balanceRequests.get(address)) {
          balances.value = { ...balances.value, [address]: { ...old, state: old.state === 'unknown' ? 'unknown' : 'stale' } }
        }
        throw cause
      }
    })
  }

  function loadRecords(background = false) {
    const request = ++recordsRequest
    return run(async () => {
      const report: import('./wallet').TxListReport = walletNative
        ? await txApi.txList()
        : (() => {
            const records = mockRecords()
            return { records, contacts: [...new Set(records.map(record => record.recipient))] }
          })()
      if (request === recordsRequest) {
        records.value = report.records
        contacts.value = report.contacts
        damaged.value = report.damaged?.length ?? 0
        loaded.value = true
      }
    }, background)
  }

  // §4.3 three-stage flow, save+export stage. Steps are separate so an export
  // failure keeps the draft (§7.1: draft → awaiting signature only after export succeeded).
  async function createDraft(params: DraftParams): Promise<DraftCreated | null> {
    if (pending.value) return null
    pending.value += 1
    error.value = ''
    try {
      if (walletNative) {
        // Reload the transaction ID, fee-inclusive hash and history from the journal.
        const created = await txApi.draftCreate(params)
        await refreshRecords()
        return created
      }
      const created: DraftCreated = {
        draftId: randomHex(32),
        unsignedHex: randomHex(246),
        reviewId: randomHex(64),
        reviewShortCode: randomHex(12),
        chainId: source.value?.chainId ?? MOCK_CHAIN_ID,
        genesisHash: source.value?.genesisHash ?? MOCK_GENESIS,
        balanceUnverified: false,
      }
      const t = nowSec()
      upsertRecord({
        draftId: created.draftId, parentDraftId: null,
        account: params.address, recipient: params.recipient,
        amountZhu: params.amountZhu, feeZhu: params.feeZhu, status: 'draft',
        createdAt: params.timestampSec, txId: randomHex(64), txHash: randomHex(64),
        reviewShortCode: created.reviewShortCode,
        confirmations: null, includedHeight: null, lastError: null,
        unsignedHex: created.unsignedHex, reviewId: created.reviewId,
        history: [event('draft', t, 'local', null)],
      })
      return created
    } catch (cause) {
      error.value = walletErrorCode(cause)
      return null
    } finally {
      pending.value = Math.max(pending.value - 1, 0)
    }
  }

  async function exportDraft(draftId: string, locale: Locale): Promise<boolean> {
    const record = recordById(draftId)
    if (!record && !walletNative) return false
    return run(async () => {
      if (walletNative) {
        // §7.1: the journal moves draft → awaiting signature only after the file is on
        // disk; the refreshed rows carry the new state and evidence.
        await txApi.txExport(draftId, locale)
        await refreshRecords()
      } else {
        // Mock: local state only. The file name is the evidence note.
        setStatus(draftId, 'awaitingSignature', 'local', '.hacunsigned')
      }
    })
  }

  async function exportHex(draftId: string, locale: Locale): Promise<string | null> {
    let result: string | null = null
    const ok = await run(async () => {
      if (walletNative) {
        result = await txApi.txExport(draftId, locale, 'hex')
        await refreshRecords()
      }
    })
    return ok ? result : null
  }

  async function intakeExternal(locale: Locale, rawHex?: string): Promise<TxDetail | null> {
    let draftId: string | null = null
    const ok = await run(async () => {
      if (!walletNative) throw 'unavailable'
      const record = await txApi.txIntake(locale, rawHex)
      draftId = record.draftId
      await refreshRecords()
    })
    return ok && draftId ? recordById(draftId) : null
  }

  // Re-import of a returned signature file (§5.2). Native uses the native
  // file picker; the mock resolves the newest awaiting/partial record.
  function importReturned(locale: Locale, rawHex?: string, chooseDraftId?: string) {
    importResult.value = null
    return run(async () => {
      let result: ImportResult
      if (walletNative) {
        result = await txApi.txImport(locale, rawHex, chooseDraftId)
        // p2/d2-e2e fix: the command answers the AUTHORITATIVE record —
        // the journal either advanced (Applied) or stayed locate-only
        // (Idempotent, e.g. an unsigned shell). The previous code forced
        // the row to 'partial' on every 'exact' answer, so an unsigned
        // locate-only return was SHOWN as partially signed, and a
        // successful unbound apply left the row stale. The summary is the
        // narrow TxRecord shape: merge its fields into the known row and
        // keep the local history/unsigned bytes.
        await refreshRecords()
      } else {
        const candidate = records.value.find(record => record.status === 'awaitingSignature' || record.status === 'partial')
        result = candidate
          ? { matched: 'exact', draftId: candidate.draftId, summary: candidate }
          : { matched: 'none', draftId: null, summary: null }
        if (result.matched === 'exact' && result.draftId) {
          const complete = records.value.some(record => record.status === 'partial' && record.draftId === result.draftId)
          setStatus(result.draftId, complete ? 'ready' : 'partial', 'local', '.hacpartial')
        }
      }
      importResult.value = result
      if (!result.requiresSelection && (result.matched === 'conflict' || result.matched === 'none')) {
        error.value = result.matched === 'conflict' ? 'unsigned_mismatch' : 'draft_not_found'
      }
    })
  }

  // §6.3 parallel merge on A: base order kept, missing signatures appended.
  function mergeDrafts(baseDraftId: string, incomingDraftId: string) {
    return run(async () => {
      if (walletNative) {
        await txApi.txMerge(baseDraftId, incomingDraftId)
        await refreshRecords()
      } else {
        const base = recordById(baseDraftId)
        const incoming = recordById(incomingDraftId)
        if (!base || !incoming || base.status !== 'partial' || incoming.status !== 'partial') {
          error.value = 'unsigned_mismatch'
          return
        }
        setStatus(baseDraftId, 'ready', 'local', 'merge')
        setStatus(incomingDraftId, 'replaced', 'local', 'merge')
      }
    })
  }

  // §7.1 broadcast. Never auto-fires: only the explicit UI action calls this,
  // and only for records whose preconditions are met.
  async function submitDraft(draftId: string, locale: Locale): Promise<SubmitOutcome | null> {
    const record = recordById(draftId)
    if (!record || (record.status !== 'ready' && record.status !== 'unknown')) return null
    if (record.status === 'unknown' && !retryable.value.has(draftId)) return null
    let result: SubmitOutcome | null = null
    if (!await run(async () => {
      if (walletNative) {
        retryable.value = new Set([...retryable.value].filter(id => id !== draftId))
        try {
          result = await txApi.txSubmit({ draftId, confirmation: null }, locale)
        } finally {
          await refreshRecords()
        }
      } else {
        setStatus(draftId, 'submitted', 'node:sample-local', null)
        result = { outcome: 'accepted', reason: null }
      }
    })) return null
    return result
  }

  // §7.1 lookup. Updates inclusion evidence; pool/none leaves the status.
  function lookupRecord(draftId: string) {
    return run(async () => {
      const record = recordById(draftId)
      if (!record) return
      if (walletNative) {
        const stamp = sourceStamp()
        retryable.value = new Set([...retryable.value].filter(id => id !== draftId))
        try {
          const report = await txApi.txLookup(record.txId, draftId)
          if (report.state === 'notSeen' && source.value?.synced && stamp === sourceStamp()) {
            retryable.value = new Set([...retryable.value, draftId])
          }
        } finally {
          await refreshRecords()
        }
        return
      }
      const report: LookupReport = (() => {
        if (record.status === 'submitting' || record.status === 'submitted' || record.status === 'unknown') {
          return { state: 'confirmed', height: source.value?.tipHeight ?? 4211, blockHash: MOCK_TIP_HASH, headHeight: source.value?.tipHeight ?? 4211 }
        }
        return { state: record.status === 'ready' ? 'notSeen' : 'pool', height: null, blockHash: null, headHeight: source.value?.tipHeight ?? 4211 }
      })()
      if (report.state === 'confirmed' && report.height !== null) {
        record.includedHeight = report.height
        record.confirmations = Math.max((report.headHeight ?? report.height) - report.height + 1, 0)
        setStatus(draftId, 'confirmed', `node:${source.value?.sourceId ?? 'node'}`, null)
      } else if (report.state === 'notSeen') {
        record.lastError = record.lastError ?? null
      }
    })
  }

  function archiveDraft(draftId: string) {
    return run(async () => {
      if (walletNative) {
        await txApi.txArchive(draftId)
        await refreshRecords()
      } else setStatus(draftId, 'archived', 'local', null)
    })
  }

  // §4.3 local contacts: the journal-derived list (distinct recipients,
  // most recent first) when the backend provided one; otherwise derived
  // from the loaded rows (browser preview).
  const recipients = computed(() =>
    contacts.value.length
      ? contacts.value
      : [...new Set(records.value.map(record => record.recipient))])
  const partialRecords = computed(() => records.value.filter(record => record.status === 'partial'))

  return {
    source, sourceReport, feeQuote, balances, records, contacts, damaged, pending, loaded, error, recipients, partialRecords, importResult, retryable,
    loadSource, enableEmbeddedSource, selectSource, loadFeeQuote, refreshBalance, loadRecords,
    createDraft, exportDraft, exportHex, intakeExternal, importReturned, mergeDrafts, submitDraft, lookupRecord, archiveDraft,
  }
}

export type TxCenterState = ReturnType<typeof useTxCenter>
