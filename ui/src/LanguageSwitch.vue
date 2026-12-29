<script setup lang="ts">
import { Languages } from 'lucide-vue-next'
import { languages, useI18n } from './i18n'

const { locale, m, pending, failed, setLocale } = useI18n()
withDefaults(defineProps<{ showError?: boolean }>(), { showError: true })
</script>

<template>
  <div class="language-control">
    <div class="language-switch" role="group" :aria-label="m.shared.language" :aria-busy="pending">
      <Languages :size="15" aria-hidden="true" />
      <button v-for="choice in languages" :key="choice.locale" type="button" :lang="choice.locale"
              :aria-pressed="locale === choice.locale" :disabled="pending" @click="setLocale(choice.locale)">
        {{ choice.label }}
      </button>
    </div>
    <p v-if="failed && showError" class="language-error" role="alert">{{ m.shared.languageError }}</p>
  </div>
</template>
