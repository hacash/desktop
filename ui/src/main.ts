import { isTauri } from '@tauri-apps/api/core'
import { createApp } from 'vue'
import { createI18n, i18nKey } from './i18n'
import './styles.css'

async function mount() {
  const params = new URLSearchParams(window.location.search)
  const offline = params.get('mode') === 'offline'
  const [{ default: App }, i18n] = await Promise.all([
    offline ? import('./OfflineWallet.vue') : import('./App.vue'),
    createI18n(isTauri(), offline, params.get('lang')),
  ])
  createApp(App).provide(i18nKey, i18n).mount('#app')
}

void mount()
