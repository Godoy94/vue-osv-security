<script setup lang="ts">
import { computed, ref } from "vue";
import ScanForm from "./components/ScanForm.vue";
import SeverityBadge from "./components/SeverityBadge.vue";
import StatePanel from "./components/StatePanel.vue";
import VulnerabilityCard from "./components/VulnerabilityCard.vue";
import { useAuditHistory } from "./composables/useAuditHistory";
import { fetchVulnerability, queryVulnerabilities } from "./services/osvApi";
import { countSeverities, getSeverity, SEVERITY_LABELS, SEVERITY_ORDER, sortBySeverity } from "./utils/severity";
import type { AuditRecord, Ecosystem, OsvVulnerability, ScanQuery, SeverityLevel } from "./types/osv";

type Mode = "idle" | "package" | "id";

const mode = ref<Mode>("idle");
const lastQuery = ref<ScanQuery | null>(null);
const lastId = ref("");
const vulns = ref<OsvVulnerability[]>([]);
const loading = ref(false);
const error = ref("");
const severityFilter = ref<SeverityLevel | "ALL">("ALL");
const hideWithdrawn = ref(true);

const formRef = ref<InstanceType<typeof ScanForm> | null>(null);
const audits = useAuditHistory();

const activeVulns = computed(() => (hideWithdrawn.value ? vulns.value.filter((v) => !v.withdrawn) : vulns.value));
const counts = computed(() => countSeverities(activeVulns.value));
const sorted = computed(() => sortBySeverity(activeVulns.value));
const visible = computed(() =>
  severityFilter.value === "ALL" ? sorted.value : sorted.value.filter((v) => severityOf(v) === severityFilter.value),
);

function severityOf(v: OsvVulnerability): SeverityLevel {
  return getSeverity(v).level;
}

const resultTitle = computed(() => {
  if (mode.value === "id") return `Vulnerabilidade ${lastId.value}`;
  if (!lastQuery.value) return "";
  const q = lastQuery.value;
  return `${q.name}${q.version ? "@" + q.version : ""} · ${q.ecosystem}`;
});

const packageName = computed(() => lastQuery.value?.name ?? vulns.value[0]?.affected?.[0]?.package?.name ?? "");
const ecosystem = computed(() => lastQuery.value?.ecosystem ?? vulns.value[0]?.affected?.[0]?.package?.ecosystem ?? "");

let requestId = 0;

async function runScan(query: ScanQuery) {
  const id = ++requestId;
  mode.value = "package";
  lastQuery.value = query;
  severityFilter.value = "ALL";
  loading.value = true;
  error.value = "";
  try {
    const data = await queryVulnerabilities(query);
    if (id !== requestId) return;
    vulns.value = data;
    audits.record(query, data);
  } catch (err) {
    if (id !== requestId) return;
    vulns.value = [];
    error.value = err instanceof Error ? err.message : "Erro inesperado ao consultar o OSV.dev.";
  } finally {
    if (id === requestId) loading.value = false;
  }
}

async function runLookup(vulnId: string) {
  const id = ++requestId;
  mode.value = "id";
  lastId.value = vulnId;
  lastQuery.value = null;
  severityFilter.value = "ALL";
  loading.value = true;
  error.value = "";
  try {
    const data = await fetchVulnerability(vulnId);
    if (id !== requestId) return;
    vulns.value = [data];
  } catch (err) {
    if (id !== requestId) return;
    vulns.value = [];
    error.value = err instanceof Error ? err.message : "Erro inesperado ao consultar o OSV.dev.";
  } finally {
    if (id === requestId) loading.value = false;
  }
}

function retry() {
  if (mode.value === "id") void runLookup(lastId.value);
  else if (lastQuery.value) void runScan(lastQuery.value);
}

function rerunAudit(audit: AuditRecord) {
  formRef.value?.setQuery({ ecosystem: audit.ecosystem as Ecosystem, name: audit.name, version: audit.version });
  void runScan({ ecosystem: audit.ecosystem, name: audit.name, version: audit.version });
}

function formatWhen(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleString("pt-BR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function toggleFilter(level: SeverityLevel) {
  severityFilter.value = severityFilter.value === level ? "ALL" : level;
}
</script>

<template>
  <div class="app-shell">
    <header class="hero">
      <div class="container hero-inner">
        <div class="brand">
          <span class="brand-mark" aria-hidden="true">🛡️</span>
          <div>
            <p class="eyebrow">OSV.dev · Open Source Vulnerabilities</p>
            <h1>OSV Security Scanner</h1>
          </div>
        </div>
        <p class="hero-text">
          Verifique se um pacote open-source (npm, PyPI, Go, Crates.io e outros) possui vulnerabilidades conhecidas.
          Consulte CVEs e GHSAs, veja severidade CVSS, versões afetadas e correções, e mantenha um histórico de auditorias.
        </p>
      </div>
    </header>

    <main class="container content">
      <ScanForm ref="formRef" :loading="loading" @scan="runScan" @lookup="runLookup" />

      <div class="layout">
        <section class="results" aria-live="polite">
          <StatePanel
            v-if="mode === 'idle'"
            kind="empty"
            message="Informe um pacote e, opcionalmente, uma versão para iniciar a análise, ou busque diretamente por um ID como CVE-2021-23337."
            data-testid="idle-state"
          />
          <StatePanel v-else-if="loading" kind="loading" message="Consultando a base do OSV.dev…" />
          <StatePanel v-else-if="error" kind="error" :message="error" data-testid="error-state" @retry="retry" />
          <template v-else>
            <div class="results-head panel">
              <div>
                <h2 data-testid="result-title">{{ resultTitle }}</h2>
                <p class="muted small" data-testid="result-summary">
                  <template v-if="activeVulns.length === 0">Nenhuma vulnerabilidade conhecida encontrada.</template>
                  <template v-else>{{ activeVulns.length }} vulnerabilidade(s) encontrada(s)</template>
                </p>
              </div>
              <div v-if="activeVulns.length" class="severity-filters" aria-label="Filtrar por severidade">
                <button
                  v-for="level in SEVERITY_ORDER"
                  :key="level"
                  type="button"
                  class="sev-filter"
                  :class="{ active: severityFilter === level }"
                  :disabled="counts[level] === 0"
                  :aria-pressed="severityFilter === level"
                  :data-testid="'filter-' + level"
                  @click="toggleFilter(level)"
                >
                  <SeverityBadge :level="level" /> <strong>{{ counts[level] }}</strong>
                </button>
              </div>
            </div>

            <label v-if="vulns.some((v) => v.withdrawn)" class="check">
              <input v-model="hideWithdrawn" type="checkbox" /> Ocultar vulnerabilidades retiradas
            </label>

            <StatePanel
              v-if="activeVulns.length === 0"
              kind="empty"
              message="✅ Nenhuma vulnerabilidade conhecida para esta consulta. Continue mantendo as dependências atualizadas."
              data-testid="clean-state"
            />
            <StatePanel
              v-else-if="visible.length === 0"
              kind="empty"
              :message="'Nenhuma vulnerabilidade com severidade ' + (severityFilter !== 'ALL' ? SEVERITY_LABELS[severityFilter].toLowerCase() : '') + '.'"
              data-testid="filter-empty"
            />
            <div v-else class="vuln-list" data-testid="vuln-list">
              <VulnerabilityCard
                v-for="vuln in visible"
                :key="vuln.id"
                :vuln="vuln"
                :package-name="packageName"
                :ecosystem="ecosystem"
              />
            </div>
          </template>
        </section>

        <aside class="panel history" aria-label="Histórico de auditorias">
          <div class="history-head">
            <h2>Histórico de auditorias</h2>
            <button v-if="audits.history.value.length" type="button" class="link-btn" data-testid="clear-history" @click="audits.clear">Limpar</button>
          </div>
          <p v-if="!audits.history.value.length" class="muted small" data-testid="history-empty">As análises de pacotes ficam salvas aqui.</p>
          <ul v-else data-testid="history-list">
            <li v-for="audit in audits.history.value" :key="audit.id">
              <button type="button" class="history-item" @click="rerunAudit(audit)">
                <span class="history-name">{{ audit.name }}<template v-if="audit.version">@{{ audit.version }}</template></span>
                <span class="muted small">{{ audit.ecosystem }} · {{ formatWhen(audit.scannedAt) }}</span>
                <span class="history-counts">
                  <span v-if="audit.total === 0" class="ok">✔ sem falhas</span>
                  <template v-else>
                    <span v-for="level in SEVERITY_ORDER" :key="level">
                      <span v-if="audit.counts[level]" class="mini" :class="'sev-' + level.toLowerCase()">{{ audit.counts[level] }} {{ SEVERITY_LABELS[level].toLowerCase() }}</span>
                    </span>
                  </template>
                </span>
              </button>
              <button type="button" class="remove-btn" :aria-label="'Remover ' + audit.name + ' do histórico'" @click="audits.remove(audit.id)">✕</button>
            </li>
          </ul>
        </aside>
      </div>
    </main>

    <footer class="footer">
      <div class="container">
        Dados fornecidos pelo
        <a href="https://osv.dev" target="_blank" rel="noopener noreferrer">OSV.dev</a> (Google), agregando CVE, GHSA e outras bases.
        Use como apoio; confirme sempre nos avisos oficiais.
      </div>
    </footer>
  </div>
</template>
