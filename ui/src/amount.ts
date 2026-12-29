// Exact decimal helpers for the P2 transfer form and transaction center.
// Plan §3.2: amounts cross IPC and storage as decimal strings; the form
// accepts unsigned decimals with at most 8 fraction digits, ASCII digits and
// a single dot only. All arithmetic below uses BigInt — JavaScript Number is
// never applied to amounts. Heights and timestamps may use Number.

export const HAC_DECIMALS = 8

// field::Amount parses into u128 zhu; reject anything wider before BigInt.
const U128_MAX = (1n << 128n) - 1n
const MAX_INPUT_CHARS = 40

const DECIMAL_PATTERN = new RegExp(`^\\d+(\\.\\d{1,${HAC_DECIMALS}})?$`)

/**
 * Client-side pre-validation mirroring the plan §3.2 form policy: unsigned
 * decimal HAC, at most 8 fraction digits, ASCII digits plus a single dot,
 * rejects empty, zero, signs, exponents, group separators and extra
 * precision. Returns the exact zhu value, or null when invalid. The regex is
 * only a pre-check; Rust re-validates with field::Amount.
 */
export function zhuFromHacInput(input: string): bigint | null {
  const value = input.trim()
  if (!value || value.length > MAX_INPUT_CHARS || !DECIMAL_PATTERN.test(value)) return null
  const [int = '', frac = ''] = value.split('.')
  const digits = int.replace(/^0+(?=\d)/, '') + frac.padEnd(HAC_DECIMALS, '0')
  const zhu = BigInt(digits)
  return zhu > 0n && zhu <= U128_MAX ? zhu : null
}

/** Parse a DTO decimal string (zhu). ASCII digits only, no sign or whitespace. */
export function parseZhu(value: string): bigint | null {
  if (!/^\d+$/.test(value) || value.length > MAX_INPUT_CHARS) return null
  const zhu = BigInt(value)
  return zhu <= U128_MAX ? zhu : null
}

/** Exact zhu → canonical decimal HAC string; no floats, trailing zeros trimmed. */
export function formatZhu(zhu: bigint, zhuFraction = ''): string {
  const negative = zhu < 0n
  const digits = (negative ? -zhu : zhu).toString().padStart(HAC_DECIMALS + 1, '0')
  const int = digits.slice(0, -HAC_DECIMALS).replace(/^0+(?=\d)/, '')
  const frac = (digits.slice(-HAC_DECIMALS) + zhuFraction).replace(/0+$/, '')
  return (negative ? '-' : '') + (frac ? `${int}.${frac}` : int)
}

/** Exact decimal-string addition of two zhu values. */
export function addZhu(a: bigint, b: bigint): bigint {
  return a + b
}

/** Exact subtraction; null when it would go negative (caller shows a shortfall). */
export function subtractZhu(a: bigint, b: bigint): bigint | null {
  return a >= b ? a - b : null
}

/** fee > 1% of amount ⇔ fee * 100 > amount — an exact integer test (§3.2). */
export function feeExceedsOnePercent(amountZhu: bigint, feeZhu: bigint): boolean {
  return feeZhu * 100n > amountZhu
}

/** Integer percent for the prominent ratio warning, rounded down. */
export function feeRatioPercentText(amountZhu: bigint, feeZhu: bigint): string {
  return (feeZhu * 100n / amountZhu).toString()
}
