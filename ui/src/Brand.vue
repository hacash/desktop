<script setup lang="ts">
import { useI18n } from './i18n'

const { m } = useI18n()
</script>

<template>
  <div class="brand" :aria-label="m.onlineTitle">
    <span class="brand-symbol" aria-hidden="true"><i></i><i></i><i></i></span>
    <div class="brand-copy">
      <strong>Hacash</strong>
      <span>DESKTOP</span>
    </div>
  </div>
</template>
