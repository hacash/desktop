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
  if (isTauri() && params.get('check_ui') === '1') {
    requestAnimationFrame(() => {
      const root = document.querySelector<HTMLElement>('#app')
      if (root?.innerText.trim() && root.offsetHeight > 0) {
        document.title = offline ? 'hacash-ready-offline' : 'hacash-ready-main'
      }
    })
  }
}

void mount()
