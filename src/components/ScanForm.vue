<script setup lang="ts">
import { computed, ref } from "vue";
import { ECOSYSTEMS, looksLikeVulnId } from "../services/osvApi";
import type { Ecosystem, ScanQuery } from "../types/osv";

defineProps<{ loading: boolean }>();
const emit = defineEmits<{ scan: [query: ScanQuery]; lookup: [id: string] }>();

const ecosystem = ref<Ecosystem>("npm");
const name = ref("");
const version = ref("");
const formError = ref("");

const EXAMPLES: ScanQuery[] = [
  { ecosystem: "npm", name: "lodash", version: "4.17.15" },
  { ecosystem: "PyPI", name: "django", version: "2.2.0" },
  { ecosystem: "Go", name: "github.com/gin-gonic/gin", version: "1.6.0" },
  { ecosystem: "crates.io", name: "time", version: "0.1.42" },
];

const placeholder = computed(() => ECOSYSTEMS.find((e) => e.value === ecosystem.value)?.example ?? "nome-do-pacote");

function submit() {
  const value = name.value.trim();
  if (!value) {
    formError.value = "Informe o nome do pacote ou um ID de vulnerabilidade (CVE/GHSA).";
    return;
  }
  formError.value = "";
  if (looksLikeVulnId(value)) {
    emit("lookup", value.toUpperCase().startsWith("GHSA") ? value : value.toUpperCase());
    return;
  }
  emit("scan", { ecosystem: ecosystem.value, name: value, version: version.value.trim() });
}

function useExample(example: ScanQuery) {
  ecosystem.value = example.ecosystem;
  name.value = example.name;
  version.value = example.version;
  submit();
}

function setQuery(query: ScanQuery) {
  ecosystem.value = query.ecosystem;
  name.value = query.name;
  version.value = query.version;
}
defineExpose({ setQuery });
</script>

<template>
  <form class="panel scan-form" aria-label="Consulta de vulnerabilidades" data-testid="scan-form" @submit.prevent="submit">
    <div class="field">
      <label for="ecosystem-select">Ecossistema</label>
      <select id="ecosystem-select" v-model="ecosystem" data-testid="ecosystem-select">
        <option v-for="e in ECOSYSTEMS" :key="e.value" :value="e.value">{{ e.label }}</option>
      </select>
    </div>
    <div class="field grow">
      <label for="package-input">Pacote ou ID (CVE / GHSA)</label>
      <input
        id="package-input"
        v-model="name"
        type="text"
        :placeholder="'Ex.: ' + placeholder + ' ou CVE-2021-23337'"
        autocomplete="off"
        spellcheck="false"
        data-testid="package-input"
      />
    </div>
    <div class="field version">
      <label for="version-input">Versão (opcional)</label>
      <input id="version-input" v-model="version" type="text" placeholder="Ex.: 4.17.15" autocomplete="off" spellcheck="false" data-testid="version-input" />
    </div>
    <button type="submit" class="btn btn-primary" :disabled="loading" data-testid="scan-button">
      {{ loading ? "Analisando…" : "Analisar" }}
    </button>
    <p v-if="formError" class="inline-error full-row" role="alert" data-testid="form-error">{{ formError }}</p>
    <div class="examples full-row">
      <span class="muted small">Exemplos:</span>
      <button v-for="ex in EXAMPLES" :key="ex.name" type="button" class="chip" @click="useExample(ex)">
        {{ ex.ecosystem }} · {{ ex.name }}@{{ ex.version }}
      </button>
    </div>
  </form>
</template>
