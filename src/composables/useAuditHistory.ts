import { computed } from "vue";
import type { AuditRecord, OsvVulnerability, ScanQuery } from "../types/osv";
import { countSeverities } from "../utils/severity";
import { useLocalStorage } from "./useLocalStorage";

export const HISTORY_KEY = "vue-osv-security:history";
export const MAX_HISTORY = 20;

export function auditKey(query: ScanQuery): string {
  return `${query.ecosystem}|${query.name.trim().toLowerCase()}|${query.version.trim()}`;
}

export function useAuditHistory() {
  const stored = useLocalStorage<AuditRecord[]>(HISTORY_KEY, []);
  const history = computed(() => (Array.isArray(stored.value) ? stored.value.filter((h) => h && typeof h.name === "string") : []));

  function record(query: ScanQuery, vulns: OsvVulnerability[], now = new Date()): void {
    const key = auditKey(query);
    const entry: AuditRecord = {
      id: key,
      ecosystem: query.ecosystem,
      name: query.name.trim(),
      version: query.version.trim(),
      scannedAt: now.toISOString(),
      total: vulns.length,
      counts: countSeverities(vulns),
    };
    stored.value = [entry, ...history.value.filter((h) => h.id !== key)].slice(0, MAX_HISTORY);
  }

  function remove(id: string): void {
    stored.value = history.value.filter((h) => h.id !== id);
  }

  function clear(): void {
    stored.value = [];
  }

  return { history, record, remove, clear };
}
