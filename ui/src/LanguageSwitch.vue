<script setup lang="ts">
import { Check, Languages } from 'lucide-vue-next'
import { nextTick, ref, useId, watch } from 'vue'
import { languages, useI18n } from './i18n'
import type { Locale } from './messages'

const { locale, m, pending, failed, setLocale } = useI18n()
withDefaults(defineProps<{ showError?: boolean }>(), { showError: true })

const id = useId()
const control = ref<HTMLElement>()
const trigger = ref<HTMLButtonElement>()
const menu = ref<HTMLElement>()
const open = ref(false)

function focusChoice(index: number) {
  const items = menu.value?.querySelectorAll('button')
  if (items?.length) items[(index + items.length) % items.length].focus()
}

async function expand(index = languages.findIndex(choice => choice.locale === locale.value)) {
  if (pending.value) return
  open.value = true
  await nextTick()
  focusChoice(index)
}

function dismiss() {
  open.value = false
  trigger.value?.focus()
}

function choose(language: Locale) {
  dismiss()
  void setLocale(language)
}

function navigate(event: KeyboardEvent, index: number) {
  switch (event.key) {
    case 'ArrowDown': focusChoice(index + 1); break
    case 'ArrowUp': focusChoice(index - 1); break
    case 'Home': focusChoice(0); break
    case 'End': focusChoice(languages.length - 1); break
    case 'Tab':
      if (!event.shiftKey) return
      dismiss()
      break
    case 'Escape': dismiss(); break
    default: return
  }
  event.preventDefault()
  event.stopPropagation()
}

watch(open, (visible, _, cleanup) => {
  if (!visible) return
  function outside(event: Event) {
    if (!control.value?.contains(event.target as Node)) open.value = false
  }
  document.addEventListener('pointerdown', outside, true)
  document.addEventListener('focusin', outside, true)
  cleanup(() => {
    document.removeEventListener('pointerdown', outside, true)
    document.removeEventListener('focusin', outside, true)
  })
})
</script>

<template>
  <div ref="control" class="language-control" :aria-busy="pending">
    <button ref="trigger" class="language-trigger" type="button" :title="m.shared.language"
            :aria-label="m.shared.language" aria-haspopup="menu" :aria-expanded="open"
            :aria-controls="open ? id : undefined" :aria-disabled="pending"
            @click="open ? dismiss() : expand()" @keydown.down.prevent="expand(0)"
            @keydown.up.prevent="expand(languages.length - 1)">
      <Languages :size="19" aria-hidden="true" />
    </button>
    <div v-if="open" :id="id" ref="menu" class="language-menu" role="menu" :aria-label="m.shared.language">
      <button v-for="(choice, index) in languages" :key="choice.locale" type="button"
              role="menuitemradio" :lang="choice.locale" tabindex="-1" :aria-checked="locale === choice.locale"
              @keydown="navigate($event, index)" @click="choose(choice.locale)">
        <Check v-if="locale === choice.locale" :size="16" :stroke-width="2.5" aria-hidden="true" />
        <span>{{ choice.label }}</span>
      </button>
    </div>
    <p v-if="failed && !open && showError" class="language-error" role="alert">{{ m.shared.languageError }}</p>
  </div>
</template>
