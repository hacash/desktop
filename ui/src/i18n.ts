import { invoke } from '@tauri-apps/api/core'
import { computed, inject, ref, watchEffect, type InjectionKey } from 'vue'
import { messages, type Locale } from './messages'

const DEFAULT_LOCALE: Locale = 'en-US'
const ONLINE_KEY = 'hacash.desktop.locale'
const OFFLINE_KEY = 'hacash.desktop.offline.locale'

export const languages: ReadonlyArray<{ locale: Locale; label: string }> = [
  { locale: 'en-US', label: 'English' },
  { locale: 'zh-CN', label: '简体中文' },
]

function knownLocale(value: unknown): value is Locale {
  return value === 'zh-CN' || value === 'en-US'
}

function savedLocale(key: string): Locale | undefined {
  try {
    const value = localStorage.getItem(key)
    return knownLocale(value) ? value : undefined
  } catch {
    return undefined
  }
}

export function interpolate(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (match, key: string) => String(values[key] ?? match))
}

export async function createI18n(native: boolean, offline: boolean, initial: string | null) {
  const key = offline ? OFFLINE_KEY : ONLINE_KEY
  const nativePreference = native && !offline
  const locale = ref(savedLocale(key) ?? (knownLocale(initial) ? initial : DEFAULT_LOCALE))
  if (nativePreference) {
    try {
      const stored = await invoke<unknown>('desktop_locale')
      if (knownLocale(stored)) locale.value = stored
    } catch {
      // A preference read failure leaves the initial locale available for the current session.
    }
  }
  const m = computed(() => messages[locale.value])
  const formatter = computed(() => new Intl.NumberFormat(locale.value))
  const pending = ref(false)
  const failed = ref(false)

  watchEffect(() => {
    document.documentElement.lang = locale.value
    document.title = offline ? m.value.offlineTitle : m.value.onlineTitle
  })

  async function setLocale(next: Locale) {
    if (locale.value === next || pending.value) return
    pending.value = true
    failed.value = false
    try {
      if (nativePreference) {
        const saved = await invoke<unknown>('set_desktop_locale', { locale: next })
        if (!knownLocale(saved)) throw new Error('invalid desktop locale')
        locale.value = saved
      } else {
        localStorage.setItem(key, next)
        locale.value = next
      }
    } catch {
      failed.value = true
    } finally {
      pending.value = false
    }
  }
  return { locale, m, pending, failed, setLocale, number: (value: number) => formatter.value.format(value) }
}

type I18n = Awaited<ReturnType<typeof createI18n>>
export const i18nKey: InjectionKey<I18n> = Symbol('desktop language')

export function useI18n(): I18n {
  const i18n = inject(i18nKey)
  if (!i18n) throw new Error('desktop language is not installed')
  return i18n
}
