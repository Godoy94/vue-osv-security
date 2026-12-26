import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, buildQueryBody, fetchVulnerability, looksLikeVulnId, queryVulnerabilities } from "./osvApi";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => vi.unstubAllGlobals());

describe("buildQueryBody e IDs", () => {
  it("inclui versão apenas quando informada", () => {
    expect(buildQueryBody({ ecosystem: "npm", name: " lodash ", version: "4.17.15" })).toEqual({ package: { name: "lodash", ecosystem: "npm" }, version: "4.17.15" });
    expect(buildQueryBody({ ecosystem: "PyPI", name: "django", version: "" })).toEqual({ package: { name: "django", ecosystem: "PyPI" } });
  });

  it("reconhece IDs de vulnerabilidade", () => {
    expect(looksLikeVulnId("CVE-2021-23337")).toBe(true);
    expect(looksLikeVulnId("GHSA-35jh-r3h4-6jhm")).toBe(true);
    expect(looksLikeVulnId("PYSEC-2020-1")).toBe(true);
    expect(looksLikeVulnId("lodash")).toBe(false);
    expect(looksLikeVulnId("github.com/gin-gonic/gin")).toBe(false);
  });
});

describe("queryVulnerabilities", () => {
  it("faz POST para /v1/query e retorna as vulnerabilidades", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ vulns: [{ id: "GHSA-1" }] }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await queryVulnerabilities({ ecosystem: "npm", name: "lodash", version: "4.17.15" });
    expect(result).toHaveLength(1);
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.osv.dev/v1/query");
    expect(fetchMock.mock.calls[0][1].method).toBe("POST");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ package: { name: "lodash", ecosystem: "npm" }, version: "4.17.15" });
  });

  it("retorna lista vazia quando não há vulnerabilidades", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({})));
    expect(await queryVulnerabilities({ ecosystem: "npm", name: "vue", version: "" })).toEqual([]);
  });

  it("segue a paginação", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ vulns: [{ id: "A" }], next_page_token: "t1" }))
      .mockResolvedValueOnce(jsonResponse({ vulns: [{ id: "B" }] }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await queryVulnerabilities({ ecosystem: "npm", name: "x", version: "" });
    expect(result.map((v) => v.id)).toEqual(["A", "B"]);
    expect(JSON.parse(fetchMock.mock.calls[1][1].body).page_token).toBe("t1");
  });

  it("trata consulta inválida (400)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ message: "invalid version" }, 400)));
    await expect(queryVulnerabilities({ ecosystem: "npm", name: "x", version: "??" })).rejects.toThrow(/invalid version/);
  });

  it("trata erro do servidor", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({}, 500)));
    await expect(queryVulnerabilities({ ecosystem: "npm", name: "x", version: "" })).rejects.toThrow(/500/);
  });

  it("traduz falha de rede", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(queryVulnerabilities({ ecosystem: "npm", name: "x", version: "" })).rejects.toBeInstanceOf(ApiError);
  });
});

describe("fetchVulnerability", () => {
  it("busca por ID", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ id: "CVE-2021-23337" }));
    vi.stubGlobal("fetch", fetchMock);
    const v = await fetchVulnerability("CVE-2021-23337");
    expect(v.id).toBe("CVE-2021-23337");
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.osv.dev/v1/vulns/CVE-2021-23337");
  });

  it("trata ID inexistente", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({}, 404)));
    await expect(fetchVulnerability("CVE-0000-0000")).rejects.toThrow(/Nenhuma vulnerabilidade/);
  });
});
