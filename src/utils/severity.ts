import type { OsvAffected, OsvVulnerability, SeverityLevel } from "../types/osv";

export const SEVERITY_ORDER: SeverityLevel[] = ["CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"];

export const SEVERITY_LABELS: Record<SeverityLevel, string> = {
  CRITICAL: "Crítica",
  HIGH: "Alta",
  MODERATE: "Média",
  LOW: "Baixa",
  UNKNOWN: "Desconhecida",
};

export function normalizeSeverity(value: unknown): SeverityLevel | null {
  if (typeof value !== "string") return null;
  const v = value.trim().toUpperCase();
  if (v === "MEDIUM") return "MODERATE";
  if (v === "CRITICAL" || v === "HIGH" || v === "MODERATE" || v === "LOW") return v;
  return null;
}

export function severityFromScore(score: number): SeverityLevel {
  if (!Number.isFinite(score) || score <= 0) return score === 0 ? "LOW" : "UNKNOWN";
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MODERATE";
  return "LOW";
}

function roundUp1(value: number): number {
  const int = Math.round(value * 100000);
  if (int % 10000 === 0) return int / 100000;
  return (Math.floor(int / 10000) + 1) / 10;
}

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

/** Calcula a nota base CVSS v3.0/v3.1 a partir do vetor (ex.: CVSS:3.1/AV:N/...). */
export function cvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics: Record<string, string> = {};
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) metrics[k] = v;
  }
  const scopeChanged = metrics.S === "C";
  const av = AV[metrics.AV];
  const ac = AC[metrics.AC];
  const pr = (scopeChanged ? PR_C : PR_U)[metrics.PR];
  const ui = UI[metrics.UI];
  const c = CIA[metrics.C];
  const i = CIA[metrics.I];
  const a = CIA[metrics.A];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined) || !metrics.S) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  const raw = scopeChanged ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  return roundUp1(raw);
}

export interface SeverityInfo {
  level: SeverityLevel;
  score: number | null;
  vector: string | null;
}

export function getSeverity(vuln: OsvVulnerability): SeverityInfo {
  const cvss = vuln.severity?.find((s) => s.type === "CVSS_V3" || s.type === "CVSS_V4" || s.type === "CVSS_V2");
  const vector = cvss?.score ?? null;
  let score = vector ? cvss3BaseScore(vector) : null;
  if (score === null && vector && /^\d+(\.\d+)?$/.test(vector)) score = Number(vector);

  const dbLevel =
    normalizeSeverity(vuln.database_specific?.severity) ??
    vuln.affected?.map((a) => normalizeSeverity(a.database_specific?.severity) ?? normalizeSeverity(a.ecosystem_specific?.severity)).find(Boolean) ??
    null;

  if (dbLevel) return { level: dbLevel, score, vector };
  if (score !== null) return { level: severityFromScore(score), score, vector };
  return { level: "UNKNOWN", score: null, vector };
}

export function countSeverities(vulns: OsvVulnerability[]): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0, UNKNOWN: 0 };
  for (const v of vulns) counts[getSeverity(v).level]++;
  return counts;
}

export function sortBySeverity(vulns: OsvVulnerability[]): OsvVulnerability[] {
  return [...vulns].sort((a, b) => {
    const diff = SEVERITY_ORDER.indexOf(getSeverity(a).level) - SEVERITY_ORDER.indexOf(getSeverity(b).level);
    if (diff !== 0) return diff;
    return (b.published ?? "").localeCompare(a.published ?? "");
  });
}

export function cveAlias(vuln: OsvVulnerability): string | null {
  if (vuln.id.startsWith("CVE-")) return vuln.id;
  return vuln.aliases?.find((a) => a.startsWith("CVE-")) ?? null;
}

export function affectedForPackage(vuln: OsvVulnerability, name: string, ecosystem: string): OsvAffected[] {
  const list = vuln.affected ?? [];
  const matches = list.filter(
    (a) => a.package?.name?.toLowerCase() === name.trim().toLowerCase() && (!a.package?.ecosystem || a.package.ecosystem.split(":")[0] === ecosystem),
  );
  return matches.length ? matches : list;
}

export interface AffectedRangeSummary {
  introduced: string | null;
  fixed: string | null;
  lastAffected: string | null;
}

export function summarizeRanges(affected: OsvAffected[]): AffectedRangeSummary[] {
  const result: AffectedRangeSummary[] = [];
  for (const a of affected) {
    for (const range of a.ranges ?? []) {
      let introduced: string | null = null;
      for (const ev of range.events ?? []) {
        if (ev.introduced !== undefined) {
          introduced = ev.introduced;
        } else if (ev.fixed !== undefined) {
          result.push({ introduced, fixed: ev.fixed, lastAffected: null });
          introduced = null;
        } else if (ev.last_affected !== undefined) {
          result.push({ introduced, fixed: null, lastAffected: ev.last_affected });
          introduced = null;
        }
      }
      if (introduced !== null) result.push({ introduced, fixed: null, lastAffected: null });
    }
  }
  return result;
}

export function fixedVersions(vuln: OsvVulnerability, name: string, ecosystem: string): string[] {
  const ranges = summarizeRanges(affectedForPackage(vuln, name, ecosystem));
  return [...new Set(ranges.map((r) => r.fixed).filter((v): v is string => !!v))];
}

export function formatRange(r: AffectedRangeSummary): string {
  const start = r.introduced === "0" || r.introduced === null ? "todas as versões desde o início" : `a partir de ${r.introduced}`;
  if (r.fixed) return `${start}, corrigido em ${r.fixed}`;
  if (r.lastAffected) return `${start}, até ${r.lastAffected} (inclusive)`;
  return `${start}, sem correção publicada`;
}

export function formatDateBR(value: string | undefined): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit", year: "numeric" });
}
