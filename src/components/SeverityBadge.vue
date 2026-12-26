<script setup lang="ts">
import { SEVERITY_LABELS } from "../utils/severity";
import type { SeverityLevel } from "../types/osv";

defineProps<{ level: SeverityLevel; score?: number | null }>();
</script>

<template>
  <span class="severity-badge" :class="'sev-' + level.toLowerCase()" data-testid="severity-badge">
    {{ SEVERITY_LABELS[level] }}<template v-if="score !== null && score !== undefined"> · {{ score.toFixed(1) }}</template>
  </span>
</template>
