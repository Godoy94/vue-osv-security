import { describe, expect, it } from "vitest";
import type { OsvVulnerability } from "../types/osv";
import {
  affectedForPackage,
  countSeverities,
  cveAlias,
  cvss3BaseScore,
  fixedVersions,
  formatRange,
  getSeverity,
  normalizeSeverity,
  severityFromScore,
  sortBySeverity,
  summarizeRanges,
} from "./severity";

describe("CVSS", () => {
  it("calcula a nota base de vetores conhecidos", () => {
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")).toBe(7.2);
    expect(cvss3BaseScore("CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N")).toBe(3.9);
  });

  it("retorna nulo para vetores inválidos ou de outra versão", () => {
    expect(cvss3BaseScore("CVSS:4.0/AV:N")).toBeNull();
    expect(cvss3BaseScore("CVSS:3.1/AV:N")).toBeNull();
  });

  it("classifica notas em níveis", () => {
    expect(severityFromScore(9.8)).toBe("CRITICAL");
    expect(severityFromScore(7.2)).toBe("HIGH");
    expect(severityFromScore(5)).toBe("MODERATE");
    expect(severityFromScore(2)).toBe("LOW");
  });

  it("normaliza rótulos de severidade", () => {
    expect(normalizeSeverity("medium")).toBe("MODERATE");
    expect(normalizeSeverity("HIGH")).toBe("HIGH");
    expect(normalizeSeverity("weird")).toBeNull();
  });
});

describe("getSeverity", () => {
  it("usa a severidade do banco quando existe", () => {
    const info = getSeverity({ id: "A", database_specific: { severity: "MODERATE" }, severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] });
    expect(info.level).toBe("MODERATE");
    expect(info.score).toBe(9.8);
  });

  it("calcula pelo CVSS quando não há severidade do banco", () => {
    expect(getSeverity({ id: "B", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] }).level).toBe("CRITICAL");
  });

  it("usa severidade específica do ecossistema", () => {
    expect(getSeverity({ id: "C", affected: [{ ecosystem_specific: { severity: "LOW" } }] }).level).toBe("LOW");
  });

  it("retorna desconhecida sem informação", () => {
    expect(getSeverity({ id: "D" })).toEqual({ level: "UNKNOWN", score: null, vector: null });
  });
});

describe("listas", () => {
  const vulns: OsvVulnerability[] = [
    { id: "low", database_specific: { severity: "LOW" }, published: "2020-01-01" },
    { id: "crit", database_specific: { severity: "CRITICAL" }, published: "2021-01-01" },
    { id: "high", database_specific: { severity: "HIGH" }, published: "2022-01-01" },
  ];

  it("conta severidades", () => {
    expect(countSeverities(vulns)).toEqual({ CRITICAL: 1, HIGH: 1, MODERATE: 0, LOW: 1, UNKNOWN: 0 });
  });

  it("ordena da mais grave para a menos grave", () => {
    expect(sortBySeverity(vulns).map((v) => v.id)).toEqual(["crit", "high", "low"]);
    expect(vulns[0].id).toBe("low");
  });

  it("encontra o alias CVE", () => {
    expect(cveAlias({ id: "GHSA-x", aliases: ["PYSEC-1", "CVE-2020-1"] })).toBe("CVE-2020-1");
    expect(cveAlias({ id: "CVE-2020-2" })).toBe("CVE-2020-2");
    expect(cveAlias({ id: "GHSA-y" })).toBeNull();
  });
});

describe("versões afetadas", () => {
  const vuln: OsvVulnerability = {
    id: "GHSA-1",
    affected: [
      { package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] },
      { package: { name: "outro", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { last_affected: "1.5.0" }] }, { type: "SEMVER", events: [{ introduced: "2.0.0" }] }] },
    ],
  };

  it("filtra os pacotes afetados pelo nome consultado", () => {
    expect(affectedForPackage(vuln, "Lodash", "npm")).toHaveLength(1);
    expect(affectedForPackage(vuln, "inexistente", "npm")).toHaveLength(2);
  });

  it("resume intervalos introduced/fixed/last_affected", () => {
    expect(summarizeRanges(vuln.affected!)).toEqual([
      { introduced: "0", fixed: "4.17.21", lastAffected: null },
      { introduced: "1.0.0", fixed: null, lastAffected: "1.5.0" },
      { introduced: "2.0.0", fixed: null, lastAffected: null },
    ]);
  });

  it("lista versões corrigidas", () => {
    expect(fixedVersions(vuln, "lodash", "npm")).toEqual(["4.17.21"]);
    expect(fixedVersions(vuln, "outro", "npm")).toEqual([]);
  });

  it("formata intervalos em português", () => {
    expect(formatRange({ introduced: "0", fixed: "4.17.21", lastAffected: null })).toBe("todas as versões desde o início, corrigido em 4.17.21");
    expect(formatRange({ introduced: "1.0.0", fixed: null, lastAffected: "1.5.0" })).toContain("até 1.5.0");
    expect(formatRange({ introduced: "2.0.0", fixed: null, lastAffected: null })).toContain("sem correção");
  });
});
