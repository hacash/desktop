import { invoke, isTauri } from '@tauri-apps/api/core'
import type { Locale } from './messages'

export interface PublicAccount {
  id: string
  address: string
  label: string
  kind: 'signing' | 'watch'
}

export interface WatchSnapshot {
  accounts: PublicAccount[]
}

export interface WalletSnapshot extends WatchSnapshot {
  status: 'missing' | 'locked' | 'unlocked'
  revision?: string
  backupRevision?: string
}

export interface WalletPreview {
  previewId: string
  kind: 'generate' | 'import' | 'restore'
  accounts: PublicAccount[]
  expiresInSeconds: number
  source?: 'password' | 'private_key' | 'mnemonic' | 'random'
  passwordLooksLikeMnemonic?: boolean
}

export const walletNative = isTauri()
// Display flags only. Rust independently enforces the build and launch policy.
const walletFlags = new URLSearchParams(window.location.search)
export const walletFixture = walletNative && walletFlags.get('fixture') === 'true'
export const mainnetPayments = walletNative && walletFlags.get('payments') === 'true'
export const signingEnabled = !walletNative || walletFixture || mainnetPayments

export const watchApi = {
  status: () => invoke<WatchSnapshot>('watch_status'),
  add: (address: string, label: string) => invoke<WatchSnapshot>('watch_add', { address, label }),
  remove: (address: string) => invoke<WatchSnapshot>('watch_remove', { address }),
  rename: (address: string, label: string) => invoke<WatchSnapshot>('watch_rename', { address, label }),
  importPublic: (locale: Locale) => invoke<WatchSnapshot>('watch_import_public', { locale }),
  exportPublic: (accountIds: string[], locale: Locale) => invoke('watch_export_public', { accountIds, locale }),
}

export const offlineApi = {
  setLocale: (locale: Locale) => invoke('wallet_set_locale', { locale }),
  status: () => invoke<WalletSnapshot>('wallet_status'),
  create: () => invoke<WalletSnapshot>('wallet_create'),
  lock: () => invoke<WalletSnapshot>('wallet_lock'),
  unlock: () => invoke<WalletSnapshot>('wallet_unlock'),
  generate: (label: string) => invoke<WalletPreview>('wallet_preview_generate', { label }),
  import: (label: string) => invoke<WalletPreview>('wallet_preview_import', { label }),
  restore: () => invoke<WalletPreview>('wallet_preview_restore'),
  confirm: (previewId: string) => invoke<WalletSnapshot>('wallet_confirm_preview', { previewId }),
  cancel: (previewId: string) => invoke('wallet_cancel_preview', { previewId }),
  addWatch: (address: string, label: string) => invoke<WalletSnapshot>('wallet_add_watch', { address, label }),
  removeWatch: (id: string) => invoke<WalletSnapshot>('wallet_remove_watch', { id }),
  rename: (id: string, label: string) => invoke<WalletSnapshot>('wallet_rename_account', { id, label }),
  exportBackup: () => invoke('wallet_export_backup'),
  verifyBackup: () => invoke<{accounts:string[];missing:string[];changed:string[]}>("wallet_verify_backup"),
  exportPublic: (accountIds: string[]) => invoke('wallet_export_public', { accountIds }),
}

export function walletErrorCode(error: unknown): string {
  if (typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string') return error.code
  return typeof error === 'string' ? error : 'unavailable'
}

// ---------------------------------------------------------------------------
// P2 transaction surface (plan §7.2). The commands are being implemented in
// app/src/wallet/tx/; the shapes below are the agreed DTO contract. Vue only
// ever receives these public DTOs — no key material, no protocol parsing.
// Amounts are decimal strings in zhu (1 HAC = 10^8 zhu, §3.2); byte strings
// are lowercase hex; heights and timestamps are numbers.
// ---------------------------------------------------------------------------

/** §4.2 snapshot(): identity and capabilities of the selected node source. */
export interface SourceStatus {
  sourceId: string
  generation: number
  chainId: string // decimal string, e.g. "56832"
  genesisHash: string // 64 lowercase hex chars
  tipHeight: number | null
  tipHash: string | null
  tipTime: number | null
  synced: boolean
  chainIdentityVerified?: boolean
  capabilities: string[] // "balance"|"fee_quote"|"submit"|"lookup"; "address_history" only with an index
}

/** One user-confirmed source in the registry (§4.2: only the dedicated
 * configuration command writes here). Production sources are explicit HTTP(S) endpoints. */
export interface SourceEntry {
  id: string
  kind: string // next-http, legacy-http-readonly or embedded-devkit
  label: string
  createdAt: number // unix seconds
  url?: string | null
}

/** §7.2 wallet_source_status / wallet_source_save report (p2/d1-source):
 * the persisted list, the active selection, and the live stamped snapshot
 * when a source is started. `snapshot` is null with no started source. */
export interface SourceStatusReport {
  sources: SourceEntry[]
  activeId: string | null
  snapshot: SourceStatus | null
}

/** §4.2 balance(): exact balance with provenance; never a silent zero. */
export interface BalanceReport {
 holdings?:{satoshi:string;diamond_count:number;diamonds:string;assets:{serial:string;amount:string;decimal:number|null;ticket:string|null;name:string|null}[]}|null
  address: string
  amountZhu: string // decimal string, may be "0"
  state: 'value' | 'zero' | 'stale' | 'unknown'
  height: number | null // height the read is proven against
  readAt: number | null // unix seconds of the read
  zhuFraction?: string // digits below one zhu, preserved after integer debits
  wireAmount?: string // exact node unit when it cannot be represented in integer zhu
}

/** §3.2/§4.2 fee_quote(): policy floor, optional suggestion, local absolute cap. */
export interface FeeQuote {
  floorZhu: string | null
  suggestedZhu: string | null
  unit: string // fee unit label, e.g. "zhu"
  applicableHeight: number | null
  absoluteMaxZhu: string // local configured cap; files cannot raise it
}

/** §4.3/§5.2 draft creation input. amountZhu/feeZhu are decimal strings. */
export interface DraftParams {
  accountId?: string // local watch account id when known
  address: string // payer address
  recipient: string
  amountZhu: string
  feeZhu: string
  timestampSec: number
  profile?: 'hac-v1' | 'hac-sponsored-v1' | 'hac-mainnet-v1'
  feePayer?: string
}

/** §5.2/§7.2 watch_draft_create result. */
export interface DraftCreated {
  draftId: string // 32 lowercase hex chars
  unsignedHex: string // canonical unsigned transaction
  reviewId: string // 64 lowercase hex chars, SHA-256 review fingerprint (§5.1)
  reviewShortCode: string // first 12 hex chars of reviewId
  chainId: string
  genesisHash: string
  /** True when no verified balance was available at draft time (§4.3:
   * unknown balance may still save a draft, shown as "unverified"). Never
   * bypasses the broadcast-time balance check (§3.2). */
  balanceUnverified: boolean
}

export type TxStatus =
  | 'draft' | 'awaitingSignature' | 'partial' | 'ready' | 'submitting'
  | 'submitted' | 'unknown' | 'confirmed' | 'rejected' | 'replaced' | 'archived'

/** §7.1 journal row: one status migration with its evidence source. */
export interface TxStatusEvent {
  status: TxStatus
  at: number // unix seconds
  source: string // evidence source label, e.g. "local" or "node:<sourceId>"
  note: string | null
}

/** §7.2 watch_tx_list list-item contract (TxRecord); the command returns
 * TxDetail rows = TxRecord + journal evidence for the detail drawer. */
export interface TxRecord {
  draftId: string
  parentDraftId: string | null // replaced-by chain per §5.2
  account: string // payer address
  recipient: string
  amountZhu: string
  feeZhu: string
  status: TxStatus
  createdAt: number // unix seconds
  txId: string // protocol id(); defined for unsigned bytes too (§3.3)
  txHash: string // fee-inclusive transaction hash
  reviewShortCode: string
  stable?:boolean|null
  confirmations: number | null
  includedHeight: number | null
  lastError: string | null
  profile?: 'hac-v1' | 'hac-sponsored-v1' | 'hac-mainnet-v1'
  feePayer?: string
  confirmationStale?: boolean
  includedBlockHash?: string | null
}

export interface TxDetail extends TxRecord {
  unsignedHex: string | null // served for evidence views; null until journaled
  reviewId: string | null
  history: TxStatusEvent[]
}

/** §7.2 watch_tx_list request filter; omitted fields match everything. */
export interface TxListFilter {
  account?: string // payer address
  statuses?: TxStatus[]
}

/** §7.2 watch_tx_list payload: the filtered rows plus the local contact
 * list (distinct recipients of the listed records, most recent first,
 * max 20). */
export interface TxListReport {
  records: TxDetail[]
  contacts: string[]
  damaged?: { draftId: string; reason: string }[]
}

/** §5.2/§7.2 watch_tx_import result for returned signature files. */
export interface ImportResult {
  matched: 'exact' | 'unbound' | 'none' | 'conflict'
  draftId: string | null
  summary: TxRecord | null
  // p2/c2-submit additions (§5.3): an unbound return with MULTIPLE candidate
  // drafts stops for an explicit user selection; the command then runs again
  // with the chosen draft id (chooseDraftId) and re-verifies every field.
  matches?: TxRecord[]
  requiresSelection?: boolean
}

/** §7.1/§7.2 watch_tx_submit: only the local record id and the native
 * confirmation credential cross IPC; Rust runs the one-time confirmation. */
export interface SubmitRequest {
  draftId: string
  confirmation: string | null // native confirmation credential, later wave
  // p2/c2-submit addition (§7.1): explicit user consent to hand the signed
  // bytes to the preflight interface. Absent/false = no preflight this call.
  preflightAck?: boolean
}

export interface SubmitOutcome {
  outcome: 'accepted' | 'duplicate' | 'rejected' | 'unknown'
  reason: string | null
}

/** §4.2/§7.1 lookup(): provenance-checked status of a known tx identity. */
export interface LookupReport {
  state: 'pool' | 'confirmed' | 'notSeen' | 'unavailable'
  height: number | null // inclusion height when confirmed
  blockHash: string | null
  headHeight: number | null
}

/** §6.1/§6.2 wallet_tx_inspect: public decode snapshot for the offline window. */
export interface InspectReport {
  reviewShortCode: string
  chainId: string
  genesisHash: string
  payer: string
  feePayer: string
  recipient: string
  amountZhu: string
  feeZhu: string
  timestampSec: number
  signaturesDone: string[] // addresses of verified signatures, in file order
  signaturesMissing: string[] // required signers still missing
  stage: 'unsigned' | 'partial' | 'signed'
  coversFee: boolean // true when the shown authorization binds the fee (hac-v1)
  warnings: string[]
  /** Full CURRENT transaction hex including all verified signatures
   * (§5.3 output form). Added by T06 for the explicit copy-to-clipboard
   * action after signing; see docs/status/c1-signer.md. */
  txHex: string
  draftId?: string | null
  profile?: string
  sourceIsFile?: boolean
  createdLocally?: boolean
}

/** wallet_tx_inspect payload: the InspectReport plus the §6.2 one-time review
 * token (null in browser preview) and the evidence fields behind
 * "View original and full fingerprint". Components render public fields only. */
export interface InspectOutcome {
  report: InspectReport
  reviewToken: string | null
  unsignedHex: string | null
  reviewId: string | null
}

/** Main-window commands (plan §7.2, `main` row). Rust re-checks source
 * identity on every call; business commands only take configured sources. */
// Saving a new endpoint or selecting a stored id both require native consent.
export const txApi = {
  sourceStatus: () => invoke<SourceStatusReport>('wallet_source_status'),
  sourceSave: (config: { id?: string; label?: string; kind?: 'embedded-devkit' | 'legacy-http-readonly' | 'next-http'; url?: string; locale?: Locale }) =>
    invoke<SourceStatusReport>('wallet_source_save', { config }),
  balance: (address: string, explicit = false) => invoke<BalanceReport>('watch_balance', { address, explicit }),
  feeQuote: (profile: string, signedSize?: number) =>
    invoke<FeeQuote>('watch_fee_quote', signedSize === undefined ? { profile } : { profile, signedSize }),
  draftCreate: (params: DraftParams) => invoke<DraftCreated>('watch_draft_create', { params }),
  txExport: (draftId: string, locale: Locale, format: 'file' | 'hex' = 'file') =>
    invoke<string | null>('watch_tx_export', { draftId, locale, format }),
  txArchive: (draftId: string) => invoke('watch_tx_archive', { draftId }),
  txIntake: (locale: Locale, rawHex?: string) => invoke<TxRecord>('watch_tx_intake', { locale, rawHex }),
  // p2/c2-submit: watch_tx_import also accepts the advanced raw-hex entry
  // (§5.3) and the §5.3 explicit selection follow-up. The picker path used
  // by TxCenter passes only { locale }.
  txImport: (locale: Locale, rawHex?: string, chooseDraftId?: string) =>
    invoke<ImportResult>('watch_tx_import', rawHex ? { locale, rawHex, chooseDraftId } : { locale, chooseDraftId }),
  txMerge: (baseDraftId: string, incomingDraftId: string) => invoke<TxRecord>('watch_tx_merge', { baseDraftId, incomingDraftId }),
  txSubmit: (request: SubmitRequest, locale: Locale) => invoke<SubmitOutcome>('watch_tx_submit', { request, locale }),
  txLookup: (txId: string, draftId?: string) =>
    invoke<LookupReport>('watch_tx_lookup', draftId ? { txId, draftId } : { txId }),
  txList: (filter?: TxListFilter) => invoke<TxListReport>('watch_tx_list', { filter }),
}

/** Offline-window commands (plan §7.2, `offline` row; T06). Rust runs the
 * whole authorize → native confirm → append sequence inside
 * wallet_tx_append (the §6.2.3 confirmation never crosses IPC); the
 * `reviewToken` field carries the opaque signing-session id. utcOffsetSeconds
 * lets the offline machine render UTC and local transaction times without
 * its own timezone database (§3.1.5). */
export const offlineTxApi = {
  create: (params: { sender: string; recipient: string; feePayer?: string; amountHac: string; feeHac: string }, utcOffsetSeconds: number) =>
    invoke<InspectOutcome>('wallet_tx_create', { params, utcOffsetSeconds }),
  inspectFile: (locale: Locale, utcOffsetSeconds: number, keepExisting?: boolean) =>
    invoke<InspectOutcome>('wallet_tx_inspect', { locale, utcOffsetSeconds, keepExisting }),
  // §5.3 dedicated limited channel for pasted raw transaction hex.
  inspectHex: (rawHex: string, utcOffsetSeconds: number, keepExisting?: boolean) =>
    invoke<InspectOutcome>('wallet_tx_inspect', { rawHex, utcOffsetSeconds, keepExisting }),
  // p2/d2-e2e fix: wallet_tx_append / wallet_tx_merge return the FULL
  // InspectOutcome (Rust `signer::InspectOutcome`), not just the report —
  // the previous InspectReport annotation made the signed snapshot land as
  // `session.report = outcome`, so the review panel crashed on
  // `report.genesisHash` right after every append (T09 harness found this).
  append: (sessionId: string, accountId: string) =>
    invoke<InspectOutcome>('wallet_tx_append', { sessionId, accountId }),
  merge: (baseSessionId: string, incomingSessionId: string, confirmUnbound: boolean) =>
    invoke<InspectOutcome>('wallet_tx_merge', { baseSessionId, incomingSessionId, confirmUnbound }),
  exportResult: (sessionId: string, format: 'file' | 'hex' = 'file') => invoke<string>('wallet_tx_export', { sessionId, format }),
  cancel: (sessionId: string) => invoke('wallet_tx_cancel', { sessionId }),
}

// §5.3 raw-hex pre-check mirroring the Rust rules: trim outer ASCII
// whitespace only, no prefix, no internal whitespace, hex digits only, even
// length, non-empty, at most 32 KiB hex characters. The character check also
// rejects JSON and arbitrary hashes; Rust re-validates the decoded bytes.
const TX_HEX_MAX_CHARS = 32 * 1024

export function normalizeTxHex(input: string): string | null {
  const value = input.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, '')
  if (!value || value.length > TX_HEX_MAX_CHARS) return null
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(value)) return null
  return value.toLowerCase()
}

// Only call from an explicit user copy action. Custom WebKit schemes may
// not expose the async Clipboard API, so a selectable text area is also kept
// in the calling view for manual copying.
export async function copyWalletText(value: string): Promise<boolean> {
  if (!value) return false
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(value)
      return true
    }
  } catch { /* Try the WebKit fallback below. */ }
  const input = document.createElement('textarea')
  input.value = value
  input.style.position = 'fixed'
  input.style.opacity = '0'
  document.body.appendChild(input)
  input.select()
  try { return document.execCommand('copy') }
  finally { input.remove() }
}
